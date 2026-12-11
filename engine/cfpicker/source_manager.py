"""Provider Management Core: validated, atomic CRUD over source providers.

This is the single place where provider configuration is changed.  The desktop
GUI, the Android GUI and the tests all go through :class:`SourceManager`; no UI
edits ``sources.json`` or the profile's source section itself.

Authoritative state:

* ``sources.json`` (or the profile's embedded copy) owns *configuration*:
  ids, names, URLs, enabled flags, priorities, TTL, minimum prefixes, timeout.
* the provider store owns *runtime data*: downloaded files, their SHA-256,
  prefix counts and metadata.  Runtime fields are never duplicated into the
  configuration document.

Every write reloads the configuration, validates the whole document and saves
atomically; an error leaves the previous file untouched.  A concurrent external
change is detected instead of being silently overwritten.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import uuid
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Protocol

from .paths import app_data_dir
from .source_db import inspect_source_file, is_source_update_due, load_source_metadata
from .source_diagnostics import DiagnosticReport, diagnose_provider
from .source_history import (
    PROVIDER_ADDED,
    PROVIDER_DELETED,
    PROVIDER_DISABLED,
    PROVIDER_EDITED,
    PROVIDER_ENABLED,
    SourceHistory,
)
from .sources.registry import (
    SCHEMA_VERSION,
    SOURCES_FILE_NAME,
    SourceConfigError,
    SourcesConfig,
    default_config,
    load_specs,
)
from .sources.spec import SourceSpec, SourceSpecError, is_valid_source_id
from .sources.store import bundled_file, provider_paths, resolve_provider_source

SOURCE_DOCUMENT_FIELDS = frozenset(
    {"schema_version", "mode", "active_ids", "sources"}
)
PROVIDER_FIELDS = (
    "id",
    "type",
    "title",
    "enabled",
    "url",
    "path",
    "ttl_hours",
    "min_prefixes",
    "priority",
    "timeout",
    "bundled",
)
_NUMERIC_FIELDS = ("ttl_hours", "min_prefixes", "priority", "timeout")

_SLUG_RE = re.compile(r"[^a-z0-9]+")


class SourceManagerError(RuntimeError):
    """A Source Manager operation cannot be completed."""


class SourceValidationError(SourceManagerError):
    """One or more fields are invalid; nothing was written."""

    def __init__(self, issues: list[dict[str, str]]) -> None:
        self.issues = issues
        super().__init__("; ".join(f"{issue['field']}: {issue['message']}" for issue in issues))


class ConcurrentSourceChange(SourceManagerError):
    """``sources.json`` changed on disk while this manager held a copy."""


class SourceRepository(Protocol):
    def load(self) -> SourcesConfig: ...

    def save(self, config: SourcesConfig) -> None: ...


# --------------------------------------------------------------------- helpers
def _atomic_write_json(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        with temporary.open("w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass


def slugify(value: str) -> str:
    text = _SLUG_RE.sub("-", (value or "").lower()).strip("-")
    return text[:48] or "provider"


def _timestamp_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _file_mtime(path: Path) -> str | None:
    try:
        return datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).isoformat(
            timespec="seconds"
        )
    except OSError:
        return None


def source_root_for_profile(profile: Any) -> Path | None:
    """Provider store root for a profile, or ``None`` for the shared default."""
    profile_id = getattr(profile, "profile_id", "") or ""
    if not profile_id:
        return None
    return app_data_dir() / "profiles" / profile_id


# ------------------------------------------------------------------ repository
class FileSourceRepository:
    """``sources.json`` with unknown-field preservation and change detection."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self._digest: str | None = None
        self._top_extras: dict[str, Any] = {}
        self._source_extras: dict[str, dict[str, Any]] = {}
        self._lock = threading.RLock()

    def _read_digest(self) -> str | None:
        try:
            return hashlib.sha256(self.path.read_bytes()).hexdigest()
        except OSError:
            return None

    def _load_raw(self) -> dict[str, Any]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            raise SourceConfigError(f"cannot read sources config {self.path}: {exc}") from exc
        if not isinstance(data, dict):
            raise SourceConfigError("sources config must be a JSON object")
        return data

    def load(self) -> SourcesConfig:
        with self._lock:
            if not self.path.exists():
                self._digest = None
                self._top_extras = {}
                self._source_extras = {}
                return default_config()
            raw = self._load_raw()
            self._digest = self._read_digest()
            self._top_extras = {
                key: value for key, value in raw.items() if key not in SOURCE_DOCUMENT_FIELDS
            }
            known_source_fields = set(PROVIDER_FIELDS)
            self._source_extras = {}
            sanitized = {
                key: value for key, value in raw.items() if key in SOURCE_DOCUMENT_FIELDS
            }
            sources = raw.get("sources")
            if isinstance(sources, list):
                cleaned: list[Any] = []
                for item in sources:
                    if not isinstance(item, dict):
                        cleaned.append(item)
                        continue
                    extras = {
                        key: value
                        for key, value in item.items()
                        if key not in known_source_fields
                    }
                    if extras and isinstance(item.get("id"), str):
                        self._source_extras[item["id"]] = extras
                    cleaned.append(
                        {k: v for k, v in item.items() if k in known_source_fields}
                    )
                sanitized["sources"] = cleaned
            return SourcesConfig.from_dict(sanitized)

    def save(self, config: SourcesConfig) -> None:
        with self._lock:
            current = self._read_digest()
            if current != self._digest:
                raise ConcurrentSourceChange(
                    "sources config changed on disk; reload before saving"
                )
            payload = config.to_dict()
            payload.update(self._top_extras)
            for item in payload["sources"]:
                extras = self._source_extras.get(item["id"])
                if extras:
                    item.update(extras)
            _atomic_write_json(self.path, payload)
            self._digest = self._read_digest()


class ProfileSourceRepository:
    """Source configuration embedded in a profile (isolated per profile id)."""

    def __init__(
        self,
        profile: Any,
        save: Callable[[], None] | None = None,
        *,
        fallback: SourceRepository | None = None,
    ) -> None:
        self.profile = profile
        self._save_profile = save
        self._fallback = fallback
        self._lock = threading.RLock()

    def load(self) -> SourcesConfig:
        with self._lock:
            if self.profile.sources.is_configured():
                config = self.profile.sources.sources_config()
                if config is None:  # pragma: no cover - defensive
                    raise SourceConfigError("profile sources are empty")
                return config
            if self._fallback is not None:
                return self._fallback.load()
            return default_config()

    def save(self, config: SourcesConfig) -> None:
        with self._lock:
            previous_config = self.profile.sources.config
            previous_error = self.profile.sources.error
            self.profile.sources.set_config(config)
            try:
                if self._save_profile is not None:
                    self._save_profile()
            except BaseException:
                # A failed profile write must not leave a newer configuration
                # only in memory: restore exactly what the caller saw before.
                self.profile.sources.config = previous_config
                self.profile.sources.error = previous_error
                raise


# ----------------------------------------------------------------------- views
@dataclass(frozen=True)
class ProviderView:
    """Configuration plus authoritative runtime state for one provider."""

    spec: SourceSpec
    health: str
    prefixes: int | None
    last_checked_at: str | None
    last_success_at: str | None
    last_error: str | None
    version: str | None
    sha256: str | None
    storage: str
    fallback: bool = False
    stale: bool = False

    @property
    def id(self) -> str:
        return self.spec.id

    @property
    def name(self) -> str:
        return self.spec.title or self.spec.id

    def to_dict(self) -> dict[str, Any]:
        return {
            **self.spec.to_dict(),
            "name": self.name,
            "health": self.health,
            "last_prefix_count": self.prefixes,
            "last_checked_at": self.last_checked_at,
            "last_success_at": self.last_success_at,
            "last_error": self.last_error,
            "last_version": self.version,
            "last_sha256": self.sha256,
            "storage": self.storage,
            "fallback": self.fallback,
            "stale": self.stale,
        }


@dataclass(frozen=True)
class ImportPreview:
    mode: str
    added: tuple[str, ...] = ()
    updated: tuple[str, ...] = ()
    removed: tuple[str, ...] = ()
    unchanged: tuple[str, ...] = ()
    strategy_changed: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "added": list(self.added),
            "updated": list(self.updated),
            "removed": list(self.removed),
            "unchanged": list(self.unchanged),
            "strategy_changed": self.strategy_changed,
        }


# --------------------------------------------------------------------- manager
class SourceManager:
    """Validated CRUD for providers plus diagnostics and import/export."""

    def __init__(
        self,
        repository: SourceRepository,
        *,
        root: Path | None = None,
        bundled_dir: Path | None = None,
        history: SourceHistory | None = None,
        profile_name: str = "",
    ) -> None:
        self.repository = repository
        self.root = Path(root) if root is not None else None
        self.bundled_dir = Path(bundled_dir) if bundled_dir is not None else None
        self.history = history
        self.profile_name = profile_name or ""
        self._lock = threading.RLock()
        self._config: SourcesConfig | None = None

    # ------------------------------------------------------------------ config
    def reload(self) -> SourcesConfig:
        with self._lock:
            self._config = self.repository.load()
            return self._config

    def config(self) -> SourcesConfig:
        return self._config if self._config is not None else self.reload()

    def _apply(self, callback: Callable[[SourcesConfig], SourcesConfig]) -> SourcesConfig:
        with self._lock:
            current = self.repository.load()
            updated = callback(current)
            if updated == current:
                self._config = current
                return current
            self.repository.save(updated)
            self._config = updated
            return updated

    def _record(self, action: str, *, provider_id: str | None = None, detail: str = "") -> None:
        if self.history is not None:
            self.history.record(
                action, profile=self.profile_name, provider_id=provider_id, detail=detail
            )

    # -------------------------------------------------------------- validation
    @staticmethod
    def _normalize(payload: Mapping[str, Any]) -> dict[str, Any]:
        data = {key: value for key, value in payload.items() if key in PROVIDER_FIELDS or key == "name"}
        if "name" in data:
            name = data.pop("name")
            data.setdefault("title", name)
        for field in _NUMERIC_FIELDS:
            value = data.get(field)
            if isinstance(value, str):
                text = value.strip()
                if not text:
                    data[field] = None
                else:
                    try:
                        data[field] = float(text) if field in {"ttl_hours", "timeout"} else int(text)
                    except ValueError:
                        # Keep the raw value: validation will report the field.
                        pass
        if "enabled" in data and isinstance(data["enabled"], int) and not isinstance(data["enabled"], bool):
            data["enabled"] = bool(data["enabled"])
        if data.get("timeout") in {"", None}:
            data["timeout"] = None
        return data

    def validate_provider(
        self,
        payload: Mapping[str, Any],
        *,
        existing_id: str | None = None,
        config: SourcesConfig | None = None,
    ) -> list[dict[str, str]]:
        """Return field errors; the caller shows them next to the fields."""
        data = self._normalize(payload)
        if not data.get("type"):
            data["type"] = "url" if data.get("url") else "file"
        issues: list[dict[str, str]] = []
        source_id = data.get("id") or existing_id
        if existing_id is not None:
            if data.get("id") not in (None, "", existing_id):
                issues.append({"field": "id", "message": "ID нельзя изменить"})
            source_id = existing_id
        if source_id in (None, ""):
            source_id = self._generate_id(str(data.get("title") or "provider"), config)
            data["id"] = source_id
        elif not is_valid_source_id(source_id):
            issues.append(
                {
                    "field": "id",
                    "message": "ID: только a-z, 0-9, ':', '_' и '-', до 64 символов",
                }
            )
        if not isinstance(data.get("priority", 100), int) or isinstance(data.get("priority"), bool):
            issues.append({"field": "priority", "message": "Приоритет должен быть целым числом"})
        elif int(data.get("priority", 100)) < 0:
            issues.append({"field": "priority", "message": "Приоритет не может быть отрицательным"})
        try:
            min_prefixes = int(data.get("min_prefixes", 100))
        except (TypeError, ValueError):
            issues.append({"field": "min_prefixes", "message": "Минимум CIDR должен быть целым числом"})
            min_prefixes = 100
        if min_prefixes < 0:
            issues.append({"field": "min_prefixes", "message": "Минимум CIDR не может быть отрицательным"})
        try:
            ttl = float(data.get("ttl_hours", 24.0))
        except (TypeError, ValueError):
            issues.append({"field": "ttl_hours", "message": "TTL должен быть числом"})
            ttl = 24.0
        if ttl <= 0:
            issues.append({"field": "ttl_hours", "message": "TTL должен быть больше 0"})
        timeout = data.get("timeout")
        if timeout is not None:
            try:
                timeout_value = float(timeout)
            except (TypeError, ValueError):
                issues.append({"field": "timeout", "message": "Timeout должен быть числом"})
            else:
                if timeout_value <= 0:
                    issues.append({"field": "timeout", "message": "Timeout должен быть больше 0"})
        if issues:
            return issues
        try:
            spec = SourceSpec(**data)
        except SourceSpecError as exc:
            message = str(exc)
            field = "url"
            for candidate in ("ttl_hours", "min_prefixes", "priority", "timeout", "bundled", "path", "id", "type", "title", "enabled"):
                if message.startswith(candidate):
                    field = candidate
                    break
            issues.append({"field": field, "message": message})
            return issues
        current = config if config is not None else self._safe_load()
        if current is not None:
            others = [item for item in current.sources if item.id != existing_id]
            if any(item.id == spec.id for item in others):
                issues.append({"field": "id", "message": f"Провайдер с ID {spec.id!r} уже существует"})
        return issues

    def _safe_load(self) -> SourcesConfig | None:
        try:
            return self.config()
        except SourceConfigError:
            return None

    def _generate_id(self, title: str, config: SourcesConfig | None) -> str:
        base = slugify(title)
        existing = {spec.id for spec in (config.sources if config else ())}
        if base not in existing:
            return base
        index = 2
        while f"{base}-{index}" in existing:
            index += 1
        return f"{base}-{index}"

    # -------------------------------------------------------------------- CRUD
    def list_views(self) -> list[ProviderView]:
        config = self.config()
        return [self.view(spec) for spec in config.sources]

    @staticmethod
    def _require(config: SourcesConfig, provider_id: str) -> SourceSpec:
        try:
            return config.by_id(provider_id)
        except KeyError:
            raise SourceManagerError(f"Провайдер {provider_id!r} не найден") from None

    def get_view(self, provider_id: str) -> ProviderView:
        return self.view(self._require(self.config(), provider_id))

    def view(self, spec: SourceSpec) -> ProviderView:
        paths = provider_paths(spec, self.root, self.bundled_dir)
        candidates = (
            [Path(spec.path or "")]
            if spec.type == "file"
            else [paths.bundled]
            if spec.type == "bundled"
            else [paths.active, paths.backup, paths.bundled]
        )
        chosen_path: Path | None = None
        inspection = None
        storage = "missing"
        for index, candidate in enumerate(candidates):
            current = inspect_source_file(candidate, 0)
            if current.valid:
                chosen_path = candidate
                inspection = current
                if spec.type == "file":
                    storage = "file"
                elif spec.type == "bundled":
                    storage = "bundled"
                else:
                    storage = ("active", "backup", "bundled")[index]
                break
        if inspection is None:
            inspection = inspect_source_file(candidates[0], 0)
        metadata = load_source_metadata(paths) if spec.type == "url" else {}
        status = str(metadata.get("status") or "")
        last_error = None
        if self.history is not None:
            failed = self.history.entries(action="update_failed")
            for entry in reversed(failed):
                if entry.get("provider_id") == spec.id:
                    last_error = entry.get("detail") or None
                    break
        if last_error is None and status == "failed":
            last_error = metadata.get("fallback_reason") or None
        if not spec.enabled:
            health = "disabled"
        elif not inspection.valid:
            health = "missing" if inspection.error == "missing" else "invalid"
        elif inspection.prefixes < spec.min_prefixes:
            health = "below_minimum"
        elif spec.type == "url" and is_source_update_due(metadata, ttl_hours=spec.ttl_hours):
            health = "stale"
        elif status == "failed":
            health = "error"
        else:
            health = "ok"
        return ProviderView(
            spec=spec,
            health=health,
            prefixes=inspection.prefixes if inspection.valid else None,
            last_checked_at=metadata.get("checked_at") or None,
            last_success_at=metadata.get("fetched_at") or _file_mtime(chosen_path) if chosen_path else None,
            last_error=last_error,
            version=inspection.version if inspection.valid else None,
            sha256=inspection.sha256 if inspection.valid else None,
            storage=storage,
            fallback=status == "failed" or (spec.type == "url" and storage in {"backup", "bundled"}),
            stale=health == "stale",
        )

    def add_provider(self, payload: Mapping[str, Any]) -> SourceSpec:
        data = self._normalize(payload)
        if not data.get("type"):
            data["type"] = "url" if data.get("url") else "file"
        config = self.config()
        data.setdefault("id", self._generate_id(str(data.get("title") or "provider"), config))
        issues = self.validate_provider(data, config=config)
        if issues:
            raise SourceValidationError(issues)
        spec = SourceSpec(**data)
        priority = data.get("priority")
        if priority is None:
            spec = replace(spec, priority=max((item.priority for item in config.sources), default=0) + 10)

        def apply(current: SourcesConfig) -> SourcesConfig:
            specs = list(current.sources) + [spec]
            active = list(current.active_ids)
            if spec.enabled and current.mode == "merge":
                active.append(spec.id)
            if not active:
                active = [spec.id]
            return SourcesConfig(
                mode=current.mode,
                active_ids=tuple(active),
                sources=tuple(specs),
            )

        self._apply(apply)
        self._record(PROVIDER_ADDED, provider_id=spec.id, detail=spec.title or spec.id)
        return spec

    def update_provider(self, provider_id: str, payload: Mapping[str, Any]) -> SourceSpec:
        config = self.config()
        existing = self._require(config, provider_id)
        normalized = self._normalize(payload)
        requested_id = normalized.get("id")
        if requested_id not in (None, "", provider_id):
            raise SourceValidationError(
                [{"field": "id", "message": "ID нельзя изменить"}]
            )
        data = existing.to_dict()
        data.update({key: value for key, value in normalized.items() if key != "id"})
        data["id"] = provider_id
        issues = self.validate_provider(data, existing_id=provider_id, config=config)
        if issues:
            raise SourceValidationError(issues)
        spec = SourceSpec(**data)

        def apply(current: SourcesConfig) -> SourcesConfig:
            if not spec.enabled and provider_id in current.active_ids:
                replacement = self._replacement_active(current, provider_id)
                active = (
                    [replacement.id]
                    if current.mode == "single" or len(current.active_ids) == 1
                    else [item for item in current.active_ids if item != provider_id]
                )
            else:
                active = list(current.active_ids)
            specs = [spec if item.id == provider_id else item for item in current.sources]
            return SourcesConfig(
                mode=current.mode, active_ids=tuple(active), sources=tuple(specs)
            )

        self._apply(apply)
        self._record(PROVIDER_EDITED, provider_id=provider_id, detail=spec.title or spec.id)
        return spec

    def set_enabled(self, provider_id: str, enabled: bool) -> SourceSpec:
        config = self.config()
        existing = self._require(config, provider_id)
        if existing.enabled == bool(enabled):
            return existing
        spec = replace(existing, enabled=bool(enabled))

        def apply(current: SourcesConfig) -> SourcesConfig:
            specs = [spec if item.id == provider_id else item for item in current.sources]
            active = list(current.active_ids)
            if not enabled and provider_id in active:
                replacement = self._replacement_active(current, provider_id)
                active = (
                    [replacement.id]
                    if current.mode == "single"
                    else [item for item in active if item != provider_id]
                )
            if enabled and current.mode == "merge" and provider_id not in active:
                active.append(provider_id)
            if not active:
                replacement = next((item for item in specs if item.enabled), None)
                if replacement is None:
                    raise SourceManagerError(
                        "Нельзя отключить последний включённый источник"
                    )
                active = [replacement.id]
            return SourcesConfig(
                mode=current.mode, active_ids=tuple(active), sources=tuple(specs)
            )

        self._apply(apply)
        self._record(
            PROVIDER_ENABLED if enabled else PROVIDER_DISABLED,
            provider_id=provider_id,
            detail=spec.title or spec.id,
        )
        return spec

    @staticmethod
    def _replacement_active(config: SourcesConfig, excluding: str) -> SourceSpec:
        for item in config.sources:
            if item.id != excluding and item.enabled:
                return item
        raise SourceManagerError(
            "Нельзя отключить или удалить последний включённый источник: "
            "сначала включите другой"
        )

    def delete_provider(self, provider_id: str) -> SourceSpec:
        config = self.config()
        existing = self._require(config, provider_id)
        if len(config.sources) == 1:
            raise SourceManagerError("Нельзя удалить единственный источник")
        replacement: SourceSpec | None = None
        if provider_id in config.active_ids:
            replacement = next(
                (
                    item
                    for item in config.sources
                    if item.id != provider_id and item.enabled
                ),
                None,
            )
            if replacement is None:
                raise SourceManagerError(
                    "Нельзя удалить активный источник: включите другой источник"
                )

        def apply(current: SourcesConfig) -> SourcesConfig:
            specs = [item for item in current.sources if item.id != provider_id]
            active = [item for item in current.active_ids if item != provider_id]
            if not active:
                if replacement is None:
                    raise SourceManagerError("Нет источника, который можно активировать")
                active = [replacement.id]
            return SourcesConfig(
                mode=current.mode, active_ids=tuple(active), sources=tuple(specs)
            )

        self._apply(apply)
        # The provider's downloaded copy and history are intentionally kept.
        self._record(PROVIDER_DELETED, provider_id=provider_id, detail=existing.title or provider_id)
        return existing

    def reorder(self, ordered_ids: Iterable[str]) -> SourcesConfig:
        config = self.config()
        ids = list(ordered_ids)
        if sorted(ids) != sorted(spec.id for spec in config.sources):
            raise SourceManagerError("Порядок должен содержать ровно все ID провайдеров")
        positions = {source_id: index for index, source_id in enumerate(ids)}

        def apply(current: SourcesConfig) -> SourcesConfig:
            specs = tuple(
                replace(spec, priority=(positions[spec.id] + 1) * 10)
                for spec in sorted(current.sources, key=lambda item: positions[item.id])
            )
            active = tuple(
                sorted(current.active_ids, key=lambda item: positions.get(item, len(ids)))
            )
            if not active:
                raise SourceManagerError("Нет активного источника")
            return SourcesConfig(mode=current.mode, active_ids=active, sources=specs)

        return self._apply(apply)

    def set_mode(self, mode: str, single_id: str | None = None) -> SourcesConfig:
        if mode not in {"single", "merge"}:
            raise SourceManagerError(f"Неизвестный режим {mode!r}")

        def apply(current: SourcesConfig) -> SourcesConfig:
            if mode == "single":
                if single_id is None:
                    raise SourceManagerError("Для режима Single выберите источник")
                spec = self._require(current, single_id)
                if not spec.enabled:
                    raise SourceManagerError("Выбранный источник отключён")
                active = (single_id,)
            else:
                active = tuple(spec.id for spec in current.sources if spec.enabled)
                if not active:
                    raise SourceManagerError("Нет включённых источников")
            return SourcesConfig(mode=mode, active_ids=active, sources=current.sources)

        return self._apply(apply)

    def refresh_provider(
        self,
        provider_id: str,
        *,
        offline: bool = False,
        client: Callable[..., Any] | None = None,
    ) -> Any:
        """Real refresh of one provider through the existing updater.

        This is the only Source Manager operation that may replace a provider's
        stored copy; diagnostics never do.  A failed refresh still returns the
        last usable copy (``stale=True``), exactly like a scan would.
        """
        spec = self._require(self.config(), provider_id)
        if not spec.enabled:
            raise SourceManagerError(
                f"Провайдер {provider_id!r} отключён; включите его для обновления"
            )
        return resolve_provider_source(
            spec,
            root=self.root,
            bundled_dir=self.bundled_dir,
            client=client,
            force=True,
            timeout=spec.timeout or 15.0,
            offline=offline,
        )

    # -------------------------------------------------------------- diagnostics
    def test_provider(
        self,
        provider_id: str,
        *,
        offline: bool = False,
        client: Callable[..., Any] | None = None,
    ) -> DiagnosticReport:
        spec = self._require(self.config(), provider_id)
        return diagnose_provider(
            spec,
            root=self.root,
            bundled_dir=self.bundled_dir,
            client=client,
            timeout=spec.timeout,
            offline=offline,
        )

    # ------------------------------------------------------------- import/export
    def export_document(
        self,
        *,
        selected: Iterable[str] | None = None,
        include_strategy: bool = True,
        profile_name: str = "",
    ) -> dict[str, Any]:
        from .source_transfer import export_document

        return export_document(
            self.config(),
            selected=selected,
            include_strategy=include_strategy,
            profile_name=profile_name,
        )

    def preview_import(self, document: Any, *, mode: str = "merge") -> ImportPreview:
        from .source_transfer import preview_import

        return preview_import(self.config(), document, mode=mode)

    def apply_import(self, document: Any, *, mode: str = "merge") -> SourcesConfig:
        from .source_transfer import apply_import

        config = apply_import(self.config(), document, mode=mode)
        result = self._apply(lambda _current: config)
        self._record(
            "config_imported",
            detail=f"{mode}: {len(config.sources)} provider(s)",
        )
        return result


def global_repository(profile: Any = None) -> SourceRepository:
    """Repository used when no profile-scoped source section exists."""
    if profile is not None and getattr(profile, "sources", None) is not None:
        return ProfileSourceRepository(
            profile, fallback=FileSourceRepository(app_data_dir() / "sources" / SOURCES_FILE_NAME)
        )
    return FileSourceRepository(app_data_dir() / "sources" / SOURCES_FILE_NAME)


__all__ = [
    "ConcurrentSourceChange",
    "FileSourceRepository",
    "ImportPreview",
    "PROVIDER_FIELDS",
    "ProfileSourceRepository",
    "ProviderView",
    "SourceManager",
    "SourceManagerError",
    "SourceRepository",
    "SourceValidationError",
    "global_repository",
    "load_specs",
    "slugify",
    "source_root_for_profile",
]
