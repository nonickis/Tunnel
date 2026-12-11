"""Client profile model: connection, identity, provenance and validation.

Secrets never live in the profile JSON: :class:`ClientIdentity` is written to
the project's :mod:`cfpicker.secure_store` container separately from metadata.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .connection import ConnectionSpec

SCHEMA_VERSION = 1

SOURCE_KINDS = ("local", "xui", "subscription", "manual", "picker")
SYNC_STATES = ("LOCAL_ONLY", "PENDING", "SYNCED", "FAILED")
VALIDATION_STATUSES = ("ok", "incomplete", "unsupported", "unknown")


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def new_profile_id() -> str:
    return secrets.token_hex(16)


@dataclass
class ClientIdentity:
    """One user's credentials for one connection.

    ``kind`` is ``uuid`` (VLESS/VMess), ``password`` (Trojan/Shadowsocks) or
    ``method`` (Shadowsocks method is stored in ``extra`` together with the
    password).  Two profiles may share a connection and still use different
    identities.
    """

    kind: str = ""
    value: str = ""
    extra: dict[str, str] = field(default_factory=dict)

    def public(self) -> dict[str, Any]:
        return {"kind": self.kind, "present": bool(self.value or self.extra)}

    def secret_payload(self) -> dict[str, str]:
        payload = {"kind": self.kind, "value": self.value}
        for key, item in self.extra.items():
            payload[str(key)] = str(item)
        return payload

    @classmethod
    def from_payload(cls, payload: dict[str, str]) -> "ClientIdentity":
        data = dict(payload or {})
        return cls(
            kind=str(data.pop("kind", "")),
            value=str(data.pop("value", "")),
            extra={str(k): str(v) for k, v in data.items()},
        )

    def validate(self) -> list[str]:
        errors: list[str] = []
        if not self.kind:
            errors.append("identity kind is missing")
        if not self.value:
            errors.append("identity value is missing")
        return errors


@dataclass
class ProfileSource:
    kind: str = "local"
    label: str = ""
    server_id: str = ""
    inbound_id: Any = None
    subscription_id: str = ""
    imported_from: str = ""
    imported_at: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "label": self.label,
            "server_id": self.server_id,
            "inbound_id": self.inbound_id,
            "subscription_id": self.subscription_id,
            "imported_from": self.imported_from,
            "imported_at": self.imported_at,
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ProfileSource":
        data = data or {}
        return cls(
            kind=str(data.get("kind") or "local"),
            label=str(data.get("label") or ""),
            server_id=str(data.get("server_id") or ""),
            inbound_id=data.get("inbound_id"),
            subscription_id=str(data.get("subscription_id") or ""),
            imported_from=str(data.get("imported_from") or ""),
            imported_at=str(data.get("imported_at") or ""),
            metadata=dict(data.get("metadata") or {}),
        )


@dataclass
class ProfileValidation:
    status: str = "unknown"
    issues: list[dict[str, Any]] = field(default_factory=list)
    checked_at: str = ""
    complete: bool = False
    supported: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "issues": [dict(item) for item in self.issues],
            "checked_at": self.checked_at,
            "complete": self.complete,
            "supported": self.supported,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ProfileValidation":
        data = data or {}
        return cls(
            status=str(data.get("status") or "unknown"),
            issues=[dict(item) for item in data.get("issues") or [] if isinstance(item, dict)],
            checked_at=str(data.get("checked_at") or ""),
            complete=bool(data.get("complete")),
            supported=bool(data.get("supported")),
        )


@dataclass
class ClientProfile:
    """Connection parameters + provenance; the identity is stored separately."""

    profile_id: str = field(default_factory=new_profile_id)
    name: str = ""
    description: str = ""
    connection: ConnectionSpec = field(default_factory=ConnectionSpec)
    address: str = ""
    port: Any = None
    flow: str = ""
    source: ProfileSource = field(default_factory=ProfileSource)
    validation: ProfileValidation = field(default_factory=ProfileValidation)
    created_at: str = field(default_factory=now_iso)
    updated_at: str = field(default_factory=now_iso)
    sync_state: str = "LOCAL_ONLY"
    groups: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    #: Reserved for proxy chains (#21.12.10): profiles are independent links.
    chain: dict[str, Any] = field(default_factory=dict)
    #: Free-form fields that a future engine/GUI may need; never secrets.
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def protocol(self) -> str:
        return self.connection.protocol

    @property
    def transport(self) -> str:
        return self.connection.transport

    @property
    def security(self) -> str:
        return self.connection.security

    def to_dict(self) -> dict[str, Any]:
        """Metadata only; never includes identity or native client JSON."""
        return {
            "schema_version": SCHEMA_VERSION,
            "profile_id": self.profile_id,
            "name": self.name,
            "description": self.description,
            "connection": self.connection.to_dict(),
            "address": self.address,
            "port": self.port,
            "flow": self.flow,
            "source": self.source.to_dict(),
            "validation": self.validation.to_dict(),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "sync_state": self.sync_state,
            "groups": list(self.groups),
            "tags": list(self.tags),
            "chain": dict(self.chain),
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ClientProfile":
        data = data or {}
        sync_state = str(data.get("sync_state") or "LOCAL_ONLY")
        return cls(
            profile_id=str(data.get("profile_id") or new_profile_id()),
            name=str(data.get("name") or ""),
            description=str(data.get("description") or ""),
            connection=ConnectionSpec.from_dict(data.get("connection") or {}),
            address=str(data.get("address") or ""),
            port=data.get("port"),
            flow=str(data.get("flow") or ""),
            source=ProfileSource.from_dict(data.get("source") or {}),
            validation=ProfileValidation.from_dict(data.get("validation") or {}),
            created_at=str(data.get("created_at") or now_iso()),
            updated_at=str(data.get("updated_at") or now_iso()),
            sync_state=sync_state if sync_state in SYNC_STATES else "LOCAL_ONLY",
            groups=[str(item) for item in data.get("groups") or []],
            tags=[str(item) for item in data.get("tags") or []],
            chain=dict(data.get("chain") or {}),
            metadata=dict(data.get("metadata") or {}),
        )

    def touch(self) -> None:
        self.updated_at = now_iso()


def profile_fingerprint(
    connection: ConnectionSpec,
    identity: ClientIdentity,
    address: str,
    port: Any,
    flow: str = "",
) -> str:
    """Stable dedupe key: same connection + same identity = one profile."""
    material = {
        "connection": connection.to_dict(),
        "identity": {"kind": identity.kind, "value": identity.value},
        "address": str(address or ""),
        "port": port,
        "flow": flow or "",
    }
    encoded = json.dumps(material, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


__all__ = [
    "ClientIdentity",
    "ClientProfile",
    "ProfileSource",
    "ProfileValidation",
    "SCHEMA_VERSION",
    "SOURCE_KINDS",
    "SYNC_STATES",
    "VALIDATION_STATUSES",
    "new_profile_id",
    "now_iso",
    "profile_fingerprint",
]
