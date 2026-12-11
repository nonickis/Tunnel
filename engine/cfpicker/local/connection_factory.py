"""Turn a verified local node into a client profile for the future VPN engine.

The connection spec is reused unchanged; only the address/port of the verified
edge are applied.  A profile is never silently rewritten to another transport,
security or identity.
"""

from __future__ import annotations

from typing import Any

from ..clients.connection import ConnectionSpec, UnsupportedConnection
from ..clients.models import ClientIdentity, ClientProfile, ProfileSource
from ..clients.serializer import ProfileSerializer
from ..clients.store import ClientProfileStore
from .pools import LocalNode, LocalNodePool, LocalPickerStore, PoolError
from .results import ResultError


class LocalProfileError(RuntimeError):
    def __init__(self, message: str, *, kind: str = "invalid", node_id: str = "") -> None:
        self.kind = kind
        self.node_id = node_id
        super().__init__(message)


class LocalProfileService:
    def __init__(self, store: LocalPickerStore, profiles: ClientProfileStore) -> None:
        self.store = store
        self.profiles = profiles

    def _pool(self, profile_id: str, transport: str | None = None) -> tuple[ClientProfile, LocalNodePool]:
        try:
            profile = self.profiles.get(profile_id)
        except KeyError:
            raise LocalProfileError("profile is not stored locally", kind="unknown_profile") from None
        return profile, self.store.pool(profile, transport=transport)

    def _node(self, pool: LocalNodePool, node_id: str) -> LocalNode:
        node = pool.get(node_id)
        if node is None:
            raise LocalProfileError("node is not in this pool", kind="unknown_node", node_id=node_id)
        return node

    # ---------------------------------------------------------------- queries
    def suitable_nodes(self, profile_id: str, *, transport: str | None = None) -> list[LocalNode]:
        _, pool = self._pool(profile_id, transport)
        return pool.usable_nodes()

    def best_node(self, profile_id: str, *, transport: str | None = None) -> LocalNode | None:
        _, pool = self._pool(profile_id, transport)
        return pool.best()

    # ------------------------------------------------------------------ build
    def build(self, profile_id: str, node_id: str, *, transport: str | None = None) -> tuple[ClientProfile, ClientIdentity]:
        """Return a ready-to-hand-off profile and its identity.

        The identity stays out of ``ClientProfile.to_dict()``; callers that
        persist or log only the profile never leak the UUID/password.
        """
        profile, pool = self._pool(profile_id, transport)
        node = self._node(pool, node_id)
        if not node.usable():
            raise LocalProfileError(
                f"node is {node.state}, not usable", kind="node_not_usable", node_id=node_id
            )
        if node.protocol and node.protocol != profile.protocol:
            raise LocalProfileError("node protocol differs from the profile", kind="protocol_mismatch", node_id=node_id)
        if node.transport != profile.transport:
            raise LocalProfileError("node transport differs from the profile", kind="transport_mismatch", node_id=node_id)
        try:
            identity = self.profiles.identity(profile_id)
        except KeyError:
            raise LocalProfileError("profile identity is missing", kind="missing_identity") from None
        if not identity.kind or not identity.value:
            raise LocalProfileError("profile identity is empty", kind="missing_identity")

        connection: ConnectionSpec = profile.connection
        if not connection.supported:
            raise LocalProfileError(
                "connection has no supportable client representation",
                kind="unsupported_connection",
                node_id=node_id,
            )
        try:
            local = ProfileSerializer.from_connection(
                connection,
                identity,
                address=node.ip,
                port=node.port,
                name=f"{profile.name} @ {node.ip}",
                description=profile.description,
                source=ProfileSource(
                    kind="local",
                    label=profile.source.label or "local-picker",
                    server_id=profile.source.server_id,
                    inbound_id=profile.source.inbound_id,
                    imported_from="local-picker",
                ),
                groups=list(profile.groups),
                tags=list(profile.tags),
                metadata={
                    "local_node_id": node.node_id,
                    "local_result_id": node.result_id,
                    "origin_profile_id": profile.profile_id,
                    "local_pool_key": pool.key,
                },
            )
            ProfileSerializer.uri(local, identity)
        except UnsupportedConnection as exc:
            raise LocalProfileError(str(exc), kind="unsupported_connection", node_id=node_id) from None
        except (ResultError, PoolError) as exc:
            raise LocalProfileError(str(exc), kind="invalid_connection", node_id=node_id) from None
        return local, identity

    def build_uri(self, profile_id: str, node_id: str, *, transport: str | None = None) -> str:
        local, identity = self.build(profile_id, node_id, transport=transport)
        return ProfileSerializer.uri(local, identity)

    def native_outbound(self, profile_id: str, node_id: str, *, transport: str | None = None) -> dict[str, Any]:
        local, identity = self.build(profile_id, node_id, transport=transport)
        return ProfileSerializer.native_outbound(local, identity)

    def handoff(self, profile_id: str, node_id: str, *, transport: str | None = None) -> dict[str, Any]:
        """Secret-bearing payload for a future in-process Xray engine."""
        local, identity = self.build(profile_id, node_id, transport=transport)
        return {
            "profile": local.to_dict(),
            "identity": identity.secret_payload(),
            "connection": local.connection.to_dict(),
            "native_outbound": ProfileSerializer.native_outbound(local, identity),
        }

    def chain_link(self, profile_id: str, node_id: str, *, order: int = 0, transport: str | None = None) -> dict[str, Any]:
        """Metadata-only link for a future proxy chain (no secret, no execution)."""
        profile, pool = self._pool(profile_id, transport)
        node = self._node(pool, node_id)
        if not node.usable():
            raise LocalProfileError("node is not usable", kind="node_not_usable", node_id=node_id)
        return {
            "order": int(order),
            "node_id": node.node_id,
            "profile_id": profile.profile_id,
            "transport": profile.transport,
            "protocol": profile.protocol,
            "address": node.ip,
            "port": node.port,
            "connection": profile.connection.to_dict(),
            "identity_ref": f"profile:{profile.profile_id}",
            "pool_key": pool.key,
        }


__all__ = ["LocalProfileError", "LocalProfileService"]
