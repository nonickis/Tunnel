"""Local client-profile store.

Metadata lives in ``index.json``; each identity lives in its own
``secure_store`` container (DPAPI on Windows, 0600 file elsewhere).  Profiles
are usable offline: nothing here contacts a VPS.
"""

from __future__ import annotations

import json
import os
import shutil
import threading
import zipfile
from pathlib import Path
from typing import Any, Iterable

from .. import secure_store
from .importer import ImportResult, ImportedItem
from .models import (
    ClientIdentity,
    ClientProfile,
    SCHEMA_VERSION,
    new_profile_id,
    now_iso,
    profile_fingerprint,
)
from .serializer import ProfileSerializer

INDEX_NAME = "index.json"
SECRETS_DIR = "secrets"
BACKUP_DIR = "backups"


class ClientProfileStoreError(RuntimeError):
    pass


def default_root() -> Path:
    override = os.environ.get("CFP_CLIENT_PROFILES_DIR")
    if override:
        return Path(override)
    from ..paths import app_data_dir

    return app_data_dir() / "client-profiles"


class ClientProfileStore:
    def __init__(self, root: Path | str | None = None) -> None:
        self.root = Path(root) if root else default_root()
        self._lock = threading.RLock()
        self.root.mkdir(parents=True, exist_ok=True)
        (self.root / SECRETS_DIR).mkdir(parents=True, exist_ok=True)
        self._document = self._load()

    # ------------------------------------------------------------- documents
    def _index_path(self) -> Path:
        return self.root / INDEX_NAME

    def _load(self) -> dict[str, Any]:
        path = self._index_path()
        if not path.exists():
            document = {"schema_version": SCHEMA_VERSION, "profiles": []}
            self._write(document)
            return document
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ClientProfileStoreError("profile store is unreadable; restore a backup") from exc
        return self._migrate(raw)

    def _migrate(self, raw: Any) -> dict[str, Any]:
        """Forward-only migration; unknown metadata is preserved."""
        if isinstance(raw, list):  # very early prototype format
            raw = {"profiles": raw}
        if not isinstance(raw, dict):
            raise ClientProfileStoreError("profile store is malformed")
        version = int(raw.get("schema_version") or 0)
        profiles = raw.get("profiles") if isinstance(raw.get("profiles"), list) else []
        if version < 1:
            for item in profiles:
                if isinstance(item, dict):
                    item.setdefault("sync_state", "LOCAL_ONLY")
                    item.setdefault("groups", [])
                    item.setdefault("tags", [])
                    item.setdefault("chain", {})
            version = 1
        document = {**raw, "schema_version": SCHEMA_VERSION, "profiles": profiles}
        if document != raw:
            self._write(document)
        return document

    def _write(self, document: dict[str, Any]) -> None:
        path = self._index_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(f".{path.name}.tmp")
        temporary.write_text(
            json.dumps(document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        os.replace(temporary, path)

    def _persist(self) -> None:
        self._document["schema_version"] = SCHEMA_VERSION
        self._write(self._document)

    # --------------------------------------------------------------- secrets
    def _secret_path(self, profile_id: str) -> Path:
        return self.root / SECRETS_DIR / f"{profile_id}.enc"

    def _save_identity(self, profile_id: str, identity: ClientIdentity) -> None:
        secure_store.save_payload(self._secret_path(profile_id), identity.secret_payload())

    def _load_identity(self, profile_id: str) -> ClientIdentity:
        path = self._secret_path(profile_id)
        if not path.exists():
            return ClientIdentity()
        return ClientIdentity.from_payload(secure_store.load_payload(path))

    # ------------------------------------------------------------------- CRUD
    def list(
        self,
        *,
        search: str = "",
        group: str = "",
        tag: str = "",
        protocol: str = "",
    ) -> list[dict[str, Any]]:
        with self._lock:
            rows = [dict(item) for item in self._document.get("profiles") or []]
        needle = search.casefold().strip()
        result = []
        for row in rows:
            if group and group not in (row.get("groups") or []):
                continue
            if tag and tag not in (row.get("tags") or []):
                continue
            if protocol and str(row.get("connection", {}).get("protocol") or "") != protocol:
                continue
            if needle:
                haystack = " ".join(
                    [
                        str(row.get("name") or ""),
                        str(row.get("description") or ""),
                        str(row.get("address") or ""),
                        str(row.get("connection", {}).get("protocol") or ""),
                        str(row.get("connection", {}).get("transport") or ""),
                        json.dumps(row.get("connection", {}).get("params") or {}, ensure_ascii=False),
                        *[str(item) for item in row.get("tags") or []],
                        *[str(item) for item in row.get("groups") or []],
                    ]
                ).casefold()
                if needle not in haystack:
                    continue
            result.append(row)
        return sorted(result, key=lambda item: str(item.get("name") or "").casefold())

    def get(self, profile_id: str) -> ClientProfile:
        with self._lock:
            for row in self._document.get("profiles") or []:
                if row.get("profile_id") == profile_id:
                    return ClientProfile.from_dict(row)
        raise KeyError(profile_id)

    def identity(self, profile_id: str) -> ClientIdentity:
        with self._lock:
            self.get(profile_id)  # existence
            return self._load_identity(profile_id)

    def save(
        self,
        profile: ClientProfile,
        identity: ClientIdentity | None = None,
    ) -> ClientProfile:
        """Insert or replace metadata; ``identity=None`` keeps the old secret."""
        with self._lock:
            if not profile.profile_id:
                profile.profile_id = new_profile_id()
            profile.validation = ProfileSerializer.validate(profile, identity)
            profile.updated_at = now_iso()
            document = profile.to_dict()
            profiles = self._document.setdefault("profiles", [])
            for index, row in enumerate(profiles):
                if row.get("profile_id") == profile.profile_id:
                    profile.created_at = str(row.get("created_at") or profile.created_at)
                    document["created_at"] = profile.created_at
                    profiles[index] = document
                    break
            else:
                profiles.append(document)
            if identity is not None:
                problems = identity.validate()
                if problems:
                    raise ClientProfileStoreError("; ".join(problems))
                self._save_identity(profile.profile_id, identity)
            self._persist()
            return profile

    def add(self, item: ImportedItem) -> ClientProfile:
        return self.save(item.profile, item.identity)

    def update(self, profile_id: str, **fields: Any) -> ClientProfile:
        with self._lock:
            profile = self.get(profile_id)
            for key, value in fields.items():
                if key in {"profile_id", "created_at", "validation"}:
                    continue
                if hasattr(profile, key):
                    setattr(profile, key, value)
            profile.touch()
            return self.save(profile, None)

    def delete(self, profile_id: str) -> bool:
        with self._lock:
            profiles = self._document.get("profiles") or []
            remaining = [row for row in profiles if row.get("profile_id") != profile_id]
            if len(remaining) == len(profiles):
                return False
            self._document["profiles"] = remaining
            self._persist()
            self._secret_path(profile_id).unlink(missing_ok=True)
            return True

    def duplicate(self, profile_id: str, name: str = "") -> ClientProfile:
        with self._lock:
            source = self.get(profile_id)
            identity = self._load_identity(profile_id)
            clone = ClientProfile.from_dict(source.to_dict())
            clone.profile_id = new_profile_id()
            clone.name = name or f"{source.name} copy"
            clone.created_at = now_iso()
            clone.updated_at = clone.created_at
            return self.save(clone, identity)

    def add_to_group(self, profile_id: str, group: str) -> ClientProfile:
        profile = self.get(profile_id)
        if group and group not in profile.groups:
            profile.groups.append(group)
        return self.save(profile, None)

    def remove_from_group(self, profile_id: str, group: str) -> ClientProfile:
        profile = self.get(profile_id)
        profile.groups = [item for item in profile.groups if item != group]
        return self.save(profile, None)

    def groups(self) -> list[str]:
        found: set[str] = set()
        for row in self._document.get("profiles") or []:
            found.update(str(item) for item in row.get("groups") or [])
        return sorted(found)

    def fingerprints(self) -> dict[str, str]:
        result: dict[str, str] = {}
        for row in self._document.get("profiles") or []:
            try:
                identity = self._load_identity(str(row.get("profile_id") or ""))
                profile = ClientProfile.from_dict(row)
                result[profile.profile_id] = profile_fingerprint(
                    profile.connection, identity, profile.address, profile.port, profile.flow
                )
            except Exception:  # noqa: BLE001 - a broken secret must not break listing
                continue
        return result

    # ---------------------------------------------------------- import/export
    def import_result(self, result: ImportResult) -> list[ClientProfile]:
        added: list[ClientProfile] = []
        for item in result.items:
            added.append(self.add(item))
        return added

    def export_profile(
        self,
        profile_id: str,
        *,
        include_identity: bool = False,
        include_uri: bool = False,
        include_native: bool = False,
    ) -> dict[str, Any]:
        profile = self.get(profile_id)
        identity = self._load_identity(profile_id)
        return ProfileSerializer.export(
            profile,
            identity,
            include_identity=include_identity,
            include_uri=include_uri,
            include_native=include_native,
        )

    def import_document(self, document: dict[str, Any]) -> ImportResult:
        from .importer import ProfileImporter

        importer = ProfileImporter(known_fingerprints=self.fingerprints().values())
        result = importer.import_json(document)
        self.import_result(result)
        return result

    # --------------------------------------------------------------- backups
    def backup(self, destination: Path | str | None = None) -> Path:
        """Zip metadata and encrypted identities; never plaintext secrets."""
        with self._lock:
            directory = self.root / BACKUP_DIR
            directory.mkdir(parents=True, exist_ok=True)
            target = Path(destination) if destination else directory / f"profiles-{now_iso().replace(':', '')}.zip"
            target.parent.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.write(self._index_path(), INDEX_NAME)
                for path in sorted((self.root / SECRETS_DIR).glob("*.enc")):
                    archive.write(path, f"{SECRETS_DIR}/{path.name}")
            return target

    def restore(self, archive_path: Path | str, *, merge: bool = False) -> int:
        source = Path(archive_path)
        if not source.is_file():
            raise ClientProfileStoreError("backup file not found")
        with zipfile.ZipFile(source) as archive:
            names = set(archive.namelist())
            if INDEX_NAME not in names:
                raise ClientProfileStoreError("backup has no profile index")
            data = json.loads(archive.read(INDEX_NAME).decode("utf-8"))
            document = self._migrate(data)
            if merge:
                existing = {row.get("profile_id") for row in self._document.get("profiles") or []}
                document["profiles"] = [
                    row for row in document.get("profiles") or [] if row.get("profile_id") not in existing
                ] + (self._document.get("profiles") or [])
            with self._lock:
                for name in names:
                    if not name.startswith(f"{SECRETS_DIR}/") or "/../" in name:
                        continue
                    filename = name.split("/", 1)[1]
                    if not filename.endswith(".enc") or "/" in filename:
                        continue
                    id_part = filename[: -len(".enc")]
                    if not id_part.isalnum():
                        continue
                    (self.root / SECRETS_DIR / filename).write_bytes(archive.read(name))
                self._document = document
                self._persist()
                return len(document.get("profiles") or [])


__all__ = [
    "ClientProfileStore",
    "ClientProfileStoreError",
    "default_root",
]
