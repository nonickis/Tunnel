"""Multiple scanner profiles with isolated source settings.

Each profile has its own ``<id>.json`` (public settings, including its embedded
provider configuration), its own OS-protected secrets file and therefore its
own ``<appdata>/profiles/<id>/sources`` provider store.  Switching profiles
never copies providers or generations between them.

The legacy single ``profile.json`` is untouched; a library profile is only
created when the user explicitly asks for one (or explicitly migrates the
legacy profile).
"""

from __future__ import annotations

import copy
import json
import os
import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import Profile
from .paths import app_data_dir
from .profiles import ProfileStore

INDEX_NAME = "index.json"
INDEX_VERSION = 1
CURRENT_PROFILE_SCHEMA = 1
_FORBIDDEN = {"api_token", "subscription_token", "vless_uuid", "secrets", "uuid"}


def _nested_forbidden(value: Any, found: set[str] | None = None) -> set[str]:
    """Find secret-looking keys anywhere in a profile document."""
    result = found if found is not None else set()
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key) in _FORBIDDEN:
                result.add(str(key))
            _nested_forbidden(item, result)
    elif isinstance(value, list):
        for item in value:
            _nested_forbidden(item, result)
    return result


def _without_forbidden(value: Any) -> Any:
    """Recursively drop secret keys from an exported profile."""
    if isinstance(value, dict):
        return {
            key: _without_forbidden(item)
            for key, item in value.items()
            if str(key) not in _FORBIDDEN
        }
    if isinstance(value, list):
        return [_without_forbidden(item) for item in value]
    return value


class ProfileLibraryError(RuntimeError):
    """The requested profile operation cannot be completed."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class ProfileLibrary:
    def __init__(self, root: Path | str | None = None) -> None:
        self.root = Path(root) if root is not None else app_data_dir() / "profiles"
        self.index_path = self.root / INDEX_NAME

    # -------------------------------------------------------------------- index
    def _read_index(self) -> dict[str, Any]:
        try:
            data = json.loads(self.index_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {
                "schema_version": INDEX_VERSION,
                "active": "",
                "profiles": {},
            }
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            raise ProfileLibraryError(f"cannot read profile index: {exc}") from None
        if not isinstance(data, dict) or not isinstance(data.get("profiles"), dict):
            raise ProfileLibraryError("profile index is malformed")
        data.setdefault("active", "")
        data.setdefault("schema_version", INDEX_VERSION)
        return data

    def _write_index(self, index: dict[str, Any]) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        temporary = self.root / f".{INDEX_NAME}.{uuid.uuid4().hex}.tmp"
        try:
            temporary.write_text(
                json.dumps(index, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
            os.replace(temporary, self.index_path)
        finally:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass

    def _entry(
        self, profile_id: str, index: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        data = index if index is not None else self._read_index()
        entry = data["profiles"].get(profile_id)
        if not isinstance(entry, dict):
            raise ProfileLibraryError(f"profile {profile_id!r} not found")
        return entry

    def _check_name(
        self, name: str, index: dict[str, Any], *, exclude: str = ""
    ) -> str:
        label = (name or "").strip()
        if not label:
            raise ProfileLibraryError("profile name must not be empty")
        if len(label) > 80:
            raise ProfileLibraryError("profile name is too long (maximum 80)")
        lowered = label.casefold()
        for profile_id, entry in index["profiles"].items():
            if (
                profile_id != exclude
                and str(entry.get("name", "")).casefold() == lowered
            ):
                raise ProfileLibraryError(f"profile {label!r} already exists")
        return label

    def _store(self, profile_id: str) -> ProfileStore:
        return ProfileStore(
            self.root / f"{profile_id}.json",
            self.root / f"{profile_id}.secrets.enc",
        )

    def _store_dir(self, profile_id: str) -> Path:
        return self.root / profile_id / "sources"

    # --------------------------------------------------------------------- read
    def _summary(
        self, profile_id: str, entry: dict[str, Any], active: str
    ) -> dict[str, Any]:
        summary: dict[str, Any] = {
            "id": profile_id,
            "name": str(entry.get("name") or profile_id),
            "created_at": entry.get("created_at"),
            "updated_at": entry.get("updated_at") or entry.get("created_at"),
            "schema_version": entry.get("schema_version", CURRENT_PROFILE_SCHEMA),
            "active": profile_id == active,
            "exists": (self.root / f"{profile_id}.json").is_file(),
            "sources_count": 0,
            "mode": "",
            "offline": False,
            "configured": False,
            "error": None,
        }
        if not summary["exists"]:
            summary["error"] = "profile file is missing"
            return summary
        try:
            data = json.loads(
                (self.root / f"{profile_id}.json").read_text(encoding="utf-8")
            )
            profile = Profile.from_dict(data)
        except (OSError, ValueError, TypeError, KeyError) as exc:
            summary["error"] = f"{type(exc).__name__}: {exc}"
            return summary
        section = profile.sources
        summary["schema_version"] = profile.schema_version
        summary["configured"] = section.is_configured()
        summary["offline"] = bool(section.offline)
        summary["mode"] = str(section.config.get("mode") or "") if section.config else ""
        if section.config:
            providers = section.config.get("sources")
            summary["sources_count"] = len(providers) if isinstance(providers, list) else 0
        return summary

    def list(self) -> list[dict[str, Any]]:
        index = self._read_index()
        active = str(index.get("active") or "")
        result = [
            self._summary(profile_id, entry, active)
            for profile_id, entry in index["profiles"].items()
            if isinstance(entry, dict)
        ]
        result.sort(key=lambda item: item["name"].casefold())
        return result

    def load(self, profile_id: str) -> Profile:
        self._entry(profile_id)
        return self._store(profile_id).load()

    def active_id(self) -> str:
        return str(self._read_index().get("active") or "")

    def active(self) -> Profile | None:
        profile_id = self.active_id()
        return self.load(profile_id) if profile_id else None

    def validate(self, profile_id: str) -> list[str]:
        """Return every reason this profile cannot safely be activated."""
        problems: list[str] = []
        try:
            entry = self._entry(profile_id)
        except ProfileLibraryError as exc:
            return [str(exc)]
        path = self.root / f"{profile_id}.json"
        if not path.is_file():
            return ["profile file is missing"]
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            return [f"profile file is unreadable: {type(exc).__name__}: {exc}"]
        if not isinstance(raw, dict):
            return ["profile file is not a JSON object"]
        schema = raw.get("schema_version", 1)
        try:
            schema_number = int(schema)
        except (TypeError, ValueError):
            problems.append("profile schema_version is not a number")
            schema_number = 0
        if schema_number > CURRENT_PROFILE_SCHEMA:
            problems.append(
                f"profile schema {schema_number} is newer than this build "
                f"({CURRENT_PROFILE_SCHEMA})"
            )
        try:
            profile = Profile.from_dict(raw)
        except (TypeError, ValueError, KeyError) as exc:
            return problems + [f"invalid profile: {type(exc).__name__}: {exc}"]
        stored_id = str(raw.get("profile_id") or "")
        if stored_id and stored_id != profile_id:
            problems.append(
                f"profile id {stored_id!r} does not match library id {profile_id!r}"
            )
        if profile.sources.error:
            problems.append(str(profile.sources.error))
        if profile.sources.config is not None and not profile.sources.error:
            try:
                providers = profile.sources.sources_config().sources
            except (TypeError, ValueError, KeyError) as exc:
                problems.append(f"invalid provider configuration: {exc}")
            else:
                seen: set[str] = set()
                for provider in providers:
                    if provider.id in seen:
                        problems.append(f"duplicate provider id {provider.id!r}")
                    seen.add(provider.id)
        if not str(entry.get("name") or "").strip():
            problems.append("profile name is empty")
        return problems

    def switch(self, profile_id: str) -> Profile:
        """Validate and load first, then change the active pointer.

        A corrupt target never becomes active and the previous active id is
        left untouched when loading/validation fails.
        """
        problems = self.validate(profile_id)
        if problems:
            raise ProfileLibraryError(
                f"cannot activate profile {profile_id!r}: " + "; ".join(problems)
            )
        index = self._read_index()
        self._entry(profile_id, index)
        profile = self._store(profile_id).load()
        previous = index.get("active")
        index["active"] = profile_id
        try:
            self._write_index(index)
        except OSError as exc:
            # The atomic index replace either happened or did not; keep the
            # caller's current profile usable either way.
            if previous is not None:
                index["active"] = previous
            raise ProfileLibraryError(f"cannot switch profile: {exc}") from None
        return profile

    def set_active(self, profile_id: str) -> None:
        """Backward-compatible alias that now validates the target."""
        self.switch(profile_id)

    def clear_active(self) -> None:
        """Leave library mode without deleting or changing any profile."""
        index = self._read_index()
        index["active"] = ""
        self._write_index(index)

    # -------------------------------------------------------------------- write
    def create(self, name: str, source: Profile | None = None) -> Profile:
        index = self._read_index()
        label = self._check_name(name, index)
        profile_id = uuid.uuid4().hex
        profile = copy.deepcopy(source) if source is not None else Profile()
        if source is None:
            # A brand-new profile must not silently read the shared global
            # sources.json: give it the default provider in its own store.
            from .sources.registry import default_config

            profile.sources.set_config(default_config())
        profile.api_token = ""
        profile.subscription_token = ""
        profile.vless_uuid = ""
        profile.profile_id = profile_id
        profile.schema_version = CURRENT_PROFILE_SCHEMA
        store = self._store(profile_id)
        try:
            store.save(profile)
            index["profiles"][profile_id] = {
                "name": label,
                "created_at": _now(),
                "updated_at": _now(),
                "schema_version": CURRENT_PROFILE_SCHEMA,
            }
            self._write_index(index)
        except Exception:
            # Do not leave a half-created profile that never appears in the
            # index (and can therefore never be selected or deleted).
            for path in (store.config_path, store.secret_path):
                try:
                    path.unlink(missing_ok=True)
                except OSError:
                    pass
            shutil.rmtree(self.root / profile_id, ignore_errors=True)
            raise
        return profile

    def duplicate(self, profile_id: str, name: str) -> Profile:
        """Copy settings and provider files, but never secrets or identity.

        The store is copied after the new profile document exists.  If copying
        fails the new profile is removed again, so a duplicate never appears
        with a half-populated source store.
        """
        created = self.create(name, source=self.load(profile_id))
        source_root = self.root / profile_id
        target_root = self.root / created.profile_id
        if source_root.is_dir():
            try:
                shutil.copytree(source_root, target_root, dirs_exist_ok=False)
            except Exception:
                shutil.rmtree(target_root, ignore_errors=True)
                self.delete(created.profile_id, allow_active=True)
                raise
        return created

    def save(self, profile_id: str, profile: Profile) -> None:
        index = self._read_index()
        entry = self._entry(profile_id, index)
        profile.profile_id = profile_id
        profile.schema_version = max(
            int(profile.schema_version or 1), CURRENT_PROFILE_SCHEMA
        )
        self._store(profile_id).save(profile)
        entry["updated_at"] = _now()
        self._write_index(index)

    def rename(self, profile_id: str, name: str) -> None:
        index = self._read_index()
        entry = self._entry(profile_id, index)
        entry["name"] = self._check_name(name, index, exclude=profile_id)
        entry["renamed_at"] = _now()
        entry["updated_at"] = _now()
        self._write_index(index)

    def migrate(self, profile_id: str) -> Profile:
        """Bring an older profile document up to the current schema.

        Only the schema stamp changes; settings, secrets and provider files are
        left exactly as they are.  A profile newer than this build is refused.
        """
        problems = self.validate(profile_id)
        if problems:
            raise ProfileLibraryError(
                f"profile {profile_id!r} cannot be migrated: " + "; ".join(problems)
            )
        profile = self.load(profile_id)
        if profile.schema_version > CURRENT_PROFILE_SCHEMA:
            raise ProfileLibraryError("profile was written by a newer build")
        try:
            raw = json.loads(
                (self.root / f"{profile_id}.json").read_text(encoding="utf-8")
            )
            stored_schema = int(raw.get("schema_version") or 0)
        except (OSError, ValueError, TypeError):
            stored_schema = 0
        if stored_schema < CURRENT_PROFILE_SCHEMA:
            profile.schema_version = CURRENT_PROFILE_SCHEMA
            self.save(profile_id, profile)
        return profile

    def migrate_legacy(
        self, legacy: ProfileStore, *, name: str = "Default", activate: bool = True
    ) -> Profile:
        """Create a library profile from ``profile.json`` without changing it."""
        if not legacy.config_path.is_file():
            raise ProfileLibraryError("legacy profile.json does not exist")
        profile = legacy.load()
        existing = {item["name"].casefold() for item in self.list()}
        label = name
        suffix = 2
        while label.casefold() in existing:
            label = f"{name} ({suffix})"
            suffix += 1
        created = self.create(label, source=profile)
        if activate:
            self.switch(created.profile_id)
        return created

    # ------------------------------------------------------------ trash/restore
    def _trash_dir(self, trash_id: str) -> Path:
        if not trash_id or "/" in trash_id or "\\" in trash_id or ".." in trash_id:
            raise ProfileLibraryError("invalid trash id")
        return self.root / "trash" / trash_id

    def list_trash(self) -> list[dict[str, Any]]:
        trash_root = self.root / "trash"
        if not trash_root.is_dir():
            return []
        result: list[dict[str, Any]] = []
        for path in trash_root.iterdir():
            if not path.is_dir():
                continue
            try:
                meta = json.loads(
                    (path / "profile.json").read_text(encoding="utf-8")
                )
            except (OSError, ValueError):
                meta = {}
            result.append(
                {
                    "trash_id": path.name,
                    "id": str(meta.get("id") or path.name.split("-", 1)[0]),
                    "name": str(meta.get("name") or path.name),
                    "deleted_at": meta.get("deleted_at"),
                }
            )
        result.sort(key=lambda item: str(item.get("deleted_at") or ""), reverse=True)
        return result

    def delete(self, profile_id: str, *, allow_active: bool = False) -> None:
        index = self._read_index()
        entry = self._entry(profile_id, index)
        active = index.get("active")
        if active == profile_id and not allow_active:
            raise ProfileLibraryError(
                "switch to another profile before deleting the active profile"
            )
        trash_id = f"{profile_id}-{uuid.uuid4().hex[:8]}"
        trash = self._trash_dir(trash_id)
        trash.mkdir(parents=True, exist_ok=False)
        moved: list[tuple[Path, Path]] = []
        try:
            for source in (
                self.root / f"{profile_id}.json",
                self.root / f"{profile_id}.secrets.enc",
                self.root / profile_id,
            ):
                if source.exists():
                    target = trash / source.name
                    os.replace(source, target)
                    moved.append((source, target))
            (trash / "profile.json").write_text(
                json.dumps(
                    {
                        "id": profile_id,
                        "name": entry.get("name"),
                        "created_at": entry.get("created_at"),
                        "deleted_at": _now(),
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            del index["profiles"][profile_id]
            if active == profile_id:
                index["active"] = ""
            self._write_index(index)
        except Exception:
            # Put every file back so a failed delete is a no-op.
            for source, target in moved:
                try:
                    source.parent.mkdir(parents=True, exist_ok=True)
                    os.replace(target, source)
                except OSError:
                    pass
            shutil.rmtree(trash, ignore_errors=True)
            raise

    def restore(
        self, trash_id: str, *, name: str | None = None, activate: bool = False
    ) -> Profile:
        trash = self._trash_dir(trash_id)
        if not trash.is_dir():
            raise ProfileLibraryError(f"trash entry {trash_id!r} not found")
        try:
            meta = json.loads((trash / "profile.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            meta = {}
        profile_id = str(meta.get("id") or trash_id.split("-", 1)[0])
        if not profile_id:
            raise ProfileLibraryError("trash entry has no profile id")
        index = self._read_index()
        if profile_id in index["profiles"]:
            raise ProfileLibraryError(
                f"profile {profile_id!r} already exists; cannot restore"
            )
        label = self._check_name(
            name or str(meta.get("name") or profile_id), index
        )
        moved: list[tuple[Path, Path]] = []
        try:
            for filename, suffix in (
                (f"{profile_id}.json", ".json"),
                (f"{profile_id}.secrets.enc", ".secrets.enc"),
                (profile_id, ""),
            ):
                source = trash / filename
                if not source.exists():
                    continue
                target = (
                    self.root / f"{profile_id}{suffix}"
                    if suffix
                    else self.root / profile_id
                )
                os.replace(source, target)
                moved.append((target, source))
            if not (self.root / f"{profile_id}.json").is_file():
                raise ProfileLibraryError("trash entry has no profile file")
            index["profiles"][profile_id] = {
                "name": label,
                "created_at": meta.get("created_at") or _now(),
                "updated_at": _now(),
                "restored_at": _now(),
                "schema_version": CURRENT_PROFILE_SCHEMA,
            }
            self._write_index(index)
            if activate:
                self.switch(profile_id)
        except Exception:
            for target, source in moved:
                try:
                    os.replace(target, source)
                except OSError:
                    pass
            raise
        shutil.rmtree(trash, ignore_errors=True)
        return self._store(profile_id).load()

    # ------------------------------------------------------------ export/import
    def export_profile(self, profile_id: str) -> dict[str, Any]:
        document = self.load(profile_id).public_dict()
        document.pop("profile_id", None)  # a new machine gets its own store id
        document.pop("secrets", None)
        return _without_forbidden(document)

    def import_profile(
        self, document: Any, name: str, *, activate: bool = False
    ) -> Profile:
        if not isinstance(document, dict):
            raise ProfileLibraryError("profile document must be a JSON object")
        forbidden = sorted(_nested_forbidden(document))
        if forbidden:
            raise ProfileLibraryError(
                "profile document contains secret field(s): " + ", ".join(forbidden)
            )
        try:
            profile = Profile.from_dict(document)
        except (TypeError, ValueError, KeyError) as exc:
            raise ProfileLibraryError(f"invalid profile document: {exc}") from None
        if profile.schema_version > CURRENT_PROFILE_SCHEMA:
            raise ProfileLibraryError(
                f"profile schema {profile.schema_version} is newer than this build"
            )
        profile.api_token = ""
        profile.subscription_token = ""
        profile.vless_uuid = ""
        created = self.create(name, source=profile)
        if activate:
            self.switch(created.profile_id)
        return created

    def export_file(self, profile_id: str, target: Path | str) -> Path:
        path = Path(target)
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
        temporary.write_text(
            json.dumps(self.export_profile(profile_id), ensure_ascii=False, indent=2)
            + "\n",
            encoding="utf-8",
        )
        os.replace(temporary, path)
        return path

    def import_file(
        self,
        source: Path | str,
        name: str,
        *,
        activate: bool = False,
        max_bytes: int = 512 * 1024,
    ) -> Profile:
        path = Path(source)
        try:
            if path.stat().st_size > max_bytes:
                raise ProfileLibraryError("profile file is too large")
            document = json.loads(path.read_text(encoding="utf-8"))
        except OSError as exc:
            raise ProfileLibraryError(f"cannot read profile file: {exc}") from None
        except ValueError as exc:
            raise ProfileLibraryError(
                f"profile file is not valid JSON: {exc}"
            ) from None
        return self.import_profile(document, name, activate=activate)


__all__ = [
    "CURRENT_PROFILE_SCHEMA",
    "INDEX_NAME",
    "INDEX_VERSION",
    "ProfileLibrary",
    "ProfileLibraryError",
]
