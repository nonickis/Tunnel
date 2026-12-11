"""Client profile serialisation: URI, native Xray outbound, safe export.

Everything here consumes :class:`ConnectionSpec`; raw panel JSON is never
re-parsed at this stage.
"""

from __future__ import annotations

import copy
from typing import Any

from .connection import ConnectionSpec, UnsupportedConnection, share_uri
from .models import (
    ClientIdentity,
    ClientProfile,
    ProfileSource,
    ProfileValidation,
    now_iso,
)

EXPORT_KIND = "cfpicker.client-profile"


class ProfileSerializer:
    """Generate client representations from a normalised connection."""

    @staticmethod
    def validate(profile: ClientProfile, identity: ClientIdentity | None = None) -> ProfileValidation:
        issues: list[dict[str, Any]] = [
            issue.to_dict() for issue in profile.connection.issues
        ]
        if not profile.address:
            issues.append({"code": "missing_address", "message": "address is missing", "field": "address"})
        if profile.port in (None, ""):
            issues.append({"code": "missing_port", "message": "port is missing", "field": "port"})
        if identity is not None:
            for message in identity.validate():
                issues.append({"code": "invalid_identity", "message": message, "field": "identity"})
        # A representable protocol/transport/security is ``supported`` even when
        # some options cannot fit a URI: those are ``incomplete`` with omissions.
        supported = not any(item.get("code") in _BLOCKING_CODES for item in issues)
        complete = supported and not issues
        status = "unsupported" if not supported else ("ok" if complete else "incomplete")
        return ProfileValidation(
            status=status,
            issues=issues,
            checked_at=now_iso(),
            complete=complete,
            supported=supported,
        )

    @staticmethod
    def from_connection(
        connection: ConnectionSpec | dict[str, Any],
        identity: ClientIdentity,
        *,
        address: str,
        port: Any,
        name: str = "",
        description: str = "",
        source: ProfileSource | None = None,
        flow: str = "",
        groups: list[str] | None = None,
        tags: list[str] | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> ClientProfile:
        spec = (
            connection
            if isinstance(connection, ConnectionSpec)
            else ConnectionSpec.from_dict(connection)
        )
        profile = ClientProfile(
            name=name or spec.remark or f"{spec.protocol or 'profile'}-{spec.transport or 'tcp'}",
            description=description,
            connection=spec,
            address=str(address or ""),
            port=port if port is not None else spec.port,
            flow=flow,
            source=source or ProfileSource(kind="local"),
            groups=list(groups or []),
            tags=list(tags or []),
            metadata=dict(metadata or {}),
        )
        profile.validation = ProfileSerializer.validate(profile, identity)
        return profile

    @staticmethod
    def uri(profile: ClientProfile, identity: ClientIdentity, *, port: Any = None) -> str:
        """Share URI; raises UnsupportedConnection instead of downgrading."""
        validation = ProfileSerializer.validate(profile, identity)
        blocking = [item for item in validation.issues if item.get("code") in _BLOCKING_CODES]
        if blocking:
            raise UnsupportedConnection(
                [_issue(item) for item in blocking],
                inbound_id=profile.source.inbound_id,
            )
        return share_uri(
            profile.connection,
            identity.value,
            profile.address,
            port=port if port is not None else profile.port,
            remark=profile.name,
            flow=profile.flow or None,
            allow_incomplete=True,
        )

    @staticmethod
    def native_outbound(profile: ClientProfile, identity: ClientIdentity) -> dict[str, Any]:
        """A complete Xray client outbound (contains the identity!)."""
        spec = profile.connection
        protocol = spec.protocol
        settings: dict[str, Any]
        if protocol == "vless":
            settings = {
                "vnext": [
                    {
                        "address": profile.address,
                        "port": int(profile.port),
                        "users": [
                            {
                                "id": identity.value,
                                "encryption": "none",
                                "flow": profile.flow or "",
                            }
                        ],
                    }
                ]
            }
        elif protocol == "vmess":
            settings = {
                "vnext": [
                    {
                        "address": profile.address,
                        "port": int(profile.port),
                        "users": [
                            {
                                "id": identity.value,
                                "alterId": 0,
                                "security": "auto",
                            }
                        ],
                    }
                ]
            }
        elif protocol == "trojan":
            settings = {
                "servers": [
                    {
                        "address": profile.address,
                        "port": int(profile.port),
                        "password": identity.value,
                    }
                ]
            }
        elif protocol == "shadowsocks":
            settings = {
                "servers": [
                    {
                        "address": profile.address,
                        "port": int(profile.port),
                        "method": identity.extra.get("method", ""),
                        "password": identity.value,
                    }
                ]
            }
        else:
            raise UnsupportedConnection(
                [{"code": "unsupported_protocol", "message": f"{protocol!r} has no native outbound", "field": "protocol"}],
                inbound_id=profile.source.inbound_id,
            )
        return {
            "tag": profile.name or profile.profile_id[:8],
            "protocol": protocol,
            "settings": settings,
            "streamSettings": spec.to_stream_settings(),
            "mux": {"enabled": False},
        }

    @staticmethod
    def export(
        profile: ClientProfile,
        identity: ClientIdentity | None = None,
        *,
        include_identity: bool = False,
        include_uri: bool = False,
        include_native: bool = False,
    ) -> dict[str, Any]:
        document: dict[str, Any] = {
            "kind": EXPORT_KIND,
            "schema_version": 1,
            "profile": profile.to_dict(),
            "identity": (identity.public() if identity else {"kind": "", "present": False}),
        }
        if include_identity:
            if identity is None:
                raise ValueError("include_identity requires an identity")
            document["identity_secret"] = identity.secret_payload()
        if include_uri:
            if identity is None:
                raise ValueError("include_uri requires an identity")
            document["uri"] = ProfileSerializer.uri(profile, identity)
        if include_native:
            if identity is None:
                raise ValueError("include_native requires an identity")
            document["native_outbound"] = ProfileSerializer.native_outbound(profile, identity)
        return document


_BLOCKING_CODES = {
    "unsupported_protocol",
    "unsupported_transport",
    "unsupported_security",
    "transport_missing",
    "missing_reality_public_key",
    "missing_address",
    "missing_port",
    "invalid_identity",
}


def _issue(item: dict[str, Any]):
    from .connection import Issue

    return Issue(
        str(item.get("code") or "unsupported"),
        str(item.get("message") or ""),
        str(item.get("field") or ""),
    )


__all__ = ["EXPORT_KIND", "ProfileSerializer"]
