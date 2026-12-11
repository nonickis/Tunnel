"""Resolve a profile id into a ready-to-run profile + identity.

The resolver is the only place that knows where a connection comes from:

* a plain stored profile (server subscription, imported config, manual entry);
* the local Picker pool, whose *current* node must come from the active
  configuration version of :class:`LocalConfigRefreshManager`.

The last rule matters: after a local rotation, a node that only exists in an old
cache is stale and is refused instead of being dialled "because it is cached".
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ..clients.models import ClientIdentity, ClientProfile
from ..clients.store import ClientProfileStore
from ..local.config_refresh import LocalConfigRefreshManager, RefreshError
from ..local.connection_factory import LocalProfileError, LocalProfileService
from ..local.pools import LocalPickerStore
from .errors import ProfileResolutionError

ORIGINS = ("store", "local-pool")


@dataclass
class ResolvedProfile:
    """Connection material for one connect attempt (contains the identity)."""

    profile: ClientProfile
    identity: ClientIdentity
    origin: str = "store"
    node_id: str = ""
    version: str = ""
    pool_key: str = ""
    warnings: tuple[str, ...] = ()

    def summary(self) -> dict[str, Any]:
        """Secret-free description for status, logs and diagnostics."""
        return {
            "profile_id": self.profile.profile_id,
            "profile_name": self.profile.name,
            "origin": self.origin,
            "node_id": self.node_id,
            "version": self.version,
            "pool_key": self.pool_key,
            "address": self.profile.address,
            "port": self.profile.port,
            "protocol": self.profile.protocol,
            "transport": self.profile.transport,
            "security": self.profile.security,
            "warnings": list(self.warnings),
        }


class ProfileResolver:
    def __init__(
        self,
        profiles: ClientProfileStore,
        *,
        refresh: LocalConfigRefreshManager | None = None,
        local: LocalProfileService | None = None,
    ) -> None:
        self.profiles = profiles
        self.refresh = refresh
        self.local = local or (LocalProfileService(refresh.store, profiles) if refresh else None)

    # ------------------------------------------------------------------ lookup
    def _profile(self, profile_id: str) -> ClientProfile:
        try:
            return self.profiles.get(profile_id)
        except KeyError:
            raise ProfileResolutionError(
                "profile is not stored locally", kind="unknown_profile", details={"profile_id": profile_id}
            ) from None

    def _identity(self, profile_id: str) -> ClientIdentity:
        try:
            identity = self.profiles.identity(profile_id)
        except KeyError:
            raise ProfileResolutionError(
                "profile is not stored locally", kind="unknown_profile", details={"profile_id": profile_id}
            ) from None
        except Exception as exc:  # noqa: BLE001 - a broken secret container is a real failure
            raise ProfileResolutionError(
                "the identity could not be decrypted from the secure store",
                kind="identity_unreadable",
                details={"reason": type(exc).__name__},
            ) from exc
        if not identity.kind or not identity.value:
            raise ProfileResolutionError(
                "the profile has no identity in the secure store", kind="missing_identity"
            )
        return identity

    # ----------------------------------------------------------------- resolve
    def resolve(
        self,
        profile_id: str,
        *,
        node_id: str | None = None,
        transport: str | None = None,
        prefer_version_node: bool = True,
    ) -> ResolvedProfile:
        profile = self._profile(profile_id)
        if self.refresh is not None and self.local is not None and prefer_version_node:
            version = self._active_version(profile_id, transport)
            if version is not None and version.get("nodes"):
                return self._from_version(profile, version, node_id=node_id, transport=transport)
        identity = self._identity(profile_id)
        if not profile.address or profile.port in (None, ""):
            raise ProfileResolutionError(
                "the profile has no address/port and no active local version",
                kind="incomplete_profile",
                details={"profile_id": profile_id},
            )
        return ResolvedProfile(profile=profile, identity=identity, origin="store")

    def _active_version(self, profile_id: str, transport: str | None) -> dict[str, Any] | None:
        assert self.refresh is not None
        try:
            return self.refresh.active_version(profile_id, transport)
        except RefreshError as exc:
            if exc.kind == "unknown_profile":
                raise ProfileResolutionError(
                    "profile is not stored locally", kind="unknown_profile"
                ) from None
            return None
        except (OSError, ValueError):
            return None

    def _from_version(
        self,
        profile: ClientProfile,
        version: dict[str, Any],
        *,
        node_id: str | None,
        transport: str | None,
    ) -> ResolvedProfile:
        assert self.local is not None
        rows = [row for row in version.get("nodes") or [] if isinstance(row, dict)]
        known = {str(row.get("node_id") or ""): row for row in rows}
        if node_id:
            if node_id not in known:
                raise ProfileResolutionError(
                    "the requested node is not part of the active version",
                    kind="stale_node",
                    details={
                        "profile_id": profile.profile_id,
                        "node_id": node_id,
                        "version": version.get("version") or "",
                    },
                )
            chosen = node_id
        else:
            chosen = self._pick(rows)
            if not chosen:
                raise ProfileResolutionError(
                    "the active version has no usable node", kind="no_usable_node"
                )
        try:
            built, identity = self.local.build(profile.profile_id, chosen, transport=transport)
        except LocalProfileError as exc:
            raise ProfileResolutionError(
                str(exc), kind=exc.kind or "invalid_local_node", details={"node_id": chosen}
            ) from None
        return ResolvedProfile(
            profile=built,
            identity=identity,
            origin="local-pool",
            node_id=chosen,
            version=str(version.get("version") or ""),
            pool_key=str(version.get("pool_key") or ""),
            warnings=tuple(
                f"{row.get('node_id')}: unusable" for row in rows if row.get("state") not in (None, "active")
            ),
        )

    @staticmethod
    def _pick(rows: list[dict[str, Any]]) -> str:
        usable = [row for row in rows if str(row.get("state") or "active") == "active"]
        pool = usable or rows
        if not pool:
            return ""
        pool = sorted(
            pool,
            key=lambda row: (
                float(row.get("latency_ms") or 1e9),
                -int(row.get("rating") or 0),
                str(row.get("node_id") or ""),
            ),
        )
        return str(pool[0].get("node_id") or "")

    # ------------------------------------------------------------- helpers
    def store(self) -> LocalPickerStore | None:
        return self.refresh.store if self.refresh is not None else None


__all__ = ["ORIGINS", "ProfileResolver", "ResolvedProfile"]
