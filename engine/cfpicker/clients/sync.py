"""Sync interfaces for future Local Picker / Server Sync.

No background synchronisation is implemented here: adapters only turn a source
into imported profiles, and :func:`apply_sync` merges them without overwriting
user-owned fields (name, description, groups, tags).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

from .importer import ImportResult, ProfileImporter, fetch_subscription
from .models import ClientProfile, ProfileSource, now_iso, profile_fingerprint
from .serializer import ProfileSerializer
from .store import ClientProfileStore

SYNC_STATES = ("LOCAL_ONLY", "PENDING", "SYNCED", "FAILED")


class ProfileSourceAdapter(Protocol):
    source_id: str
    kind: str

    def fetch(self) -> ImportResult: ...


@dataclass
class SubscriptionSource:
    """A server subscription (the importer never executes its contents)."""

    url: str
    source_id: str = ""
    label: str = ""
    fetch_text: Any = fetch_subscription

    kind: str = "subscription"

    def __post_init__(self) -> None:
        self.source_id = self.source_id or self.label or "subscription"

    def fetch(self) -> ImportResult:
        source = ProfileSource(
            kind="subscription",
            label=self.label or self.source_id,
            subscription_id=self.source_id,
            imported_from=self.url,
            imported_at=now_iso(),
        )
        importer: ProfileImporter = ProfileImporter(fetch_text=self.fetch_text)
        return importer.import_subscription_url(self.url, source=source)


@dataclass
class LocalPickerSource:
    """A local Auto-Picker source that yields already parsed profiles."""

    source_id: str
    loader: Any
    label: str = ""
    kind: str = "picker"

    def fetch(self) -> ImportResult:
        items = self.loader()
        result = ImportResult()
        for index, item in enumerate(items):
            item.index = index
            result.items.append(item)
        return result


@dataclass
class SyncReport:
    source_id: str
    added: list[str] = field(default_factory=list)
    updated: list[str] = field(default_factory=list)
    unchanged: list[str] = field(default_factory=list)
    failed: list[dict[str, Any]] = field(default_factory=list)
    state: str = "LOCAL_ONLY"

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "state": self.state,
            "added": list(self.added),
            "updated": list(self.updated),
            "unchanged": list(self.unchanged),
            "failed": list(self.failed),
        }


def mark_sync_state(store: ClientProfileStore, profile_ids: list[str], state: str) -> list[str]:
    if state not in SYNC_STATES:
        raise ValueError(f"unknown sync state {state!r}")
    changed: list[str] = []
    for profile_id in profile_ids:
        try:
            profile = store.get(profile_id)
        except KeyError:
            continue
        profile.sync_state = state
        profile.touch()
        store.save(profile, None)
        changed.append(profile_id)
    return changed


def apply_sync(store: ClientProfileStore, adapter: ProfileSourceAdapter) -> SyncReport:
    """Merge one source into the local store, preserving user-owned fields."""
    try:
        result = adapter.fetch()
    except Exception as exc:  # noqa: BLE001 - a failed source must not break others
        return SyncReport(
            source_id=getattr(adapter, "source_id", ""),
            failed=[{"kind": "source", "message": f"{type(exc).__name__}"}],
            state="FAILED",
        )
    existing = store.fingerprints()
    by_fingerprint = {value: key for key, value in existing.items()}
    report = SyncReport(source_id=getattr(adapter, "source_id", ""))
    for item in result.items:
        profile_id = by_fingerprint.get(item.fingerprint)
        if profile_id:
            current = store.get(profile_id)
            user_fields = {
                "name": current.name,
                "description": current.description,
                "groups": list(current.groups),
                "tags": list(current.tags),
            }
            pulled = item.profile
            same = (
                pulled.connection.to_dict() == current.connection.to_dict()
                and pulled.address == current.address
                and pulled.port == current.port
                and pulled.flow == current.flow
            )
            current.connection = pulled.connection
            current.address = pulled.address
            current.port = pulled.port
            current.flow = pulled.flow
            current.source = item.profile.source
            current.validation = ProfileSerializer.validate(current, item.identity)
            current.sync_state = "SYNCED"
            current.touch()
            for key, value in user_fields.items():
                setattr(current, key, value)
            store.save(current, item.identity)
            (report.unchanged if same else report.updated).append(profile_id)
        else:
            item.profile.sync_state = "SYNCED"
            store.add(item)
            report.added.append(item.profile.profile_id)
    report.failed = [failure.to_dict() for failure in result.failures]
    report.state = "FAILED" if report.failed and not (report.added or report.updated or report.unchanged) else "SYNCED"
    return report


def profile_source_for(profile: ClientProfile) -> str:
    return profile.source.kind or "local"


def fingerprint(profile: ClientProfile, identity) -> str:
    return profile_fingerprint(
        profile.connection, identity, profile.address, profile.port, profile.flow
    )


__all__ = [
    "LocalPickerSource",
    "ProfileSourceAdapter",
    "SYNC_STATES",
    "SubscriptionSource",
    "SyncReport",
    "apply_sync",
    "fingerprint",
    "mark_sync_state",
    "profile_source_for",
]
