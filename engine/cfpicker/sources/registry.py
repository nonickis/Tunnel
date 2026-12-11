"""The ``sources.json`` configuration: load, validate, normalise, save.

The file lives next to the managed provider directories so each VPS can keep its
own copy: ``<app data>/sources/sources.json``.  It never contains secrets or API
tokens and is never created just by reading it.

Nothing in this module is wired into Stage 1 yet; the default configuration
describes the existing DrunkLeen database with exactly its current URL, TTL and
minimum prefix count.
"""

from __future__ import annotations

import json
import os
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..paths import app_data_dir
from ..source_db import MIN_PREFIXES, SOURCE_URL, TTL_HOURS
from .spec import SourceSpec, SourceSpecError

#: Version of the ``sources.json`` document understood by this code.
SCHEMA_VERSION = 1
MODES = ("single", "merge")

_KNOWN_CONFIG_FIELDS = frozenset({"schema_version", "mode", "active_ids", "sources"})

SOURCES_FILE_NAME = "sources.json"


class SourceConfigError(ValueError):
    """The sources configuration is invalid; nothing is auto-corrected."""


def default_path() -> Path:
    """``<app data>/sources/sources.json`` - per-machine, never inside the app."""
    return app_data_dir() / "sources" / SOURCES_FILE_NAME


@dataclass(frozen=True)
class SourcesConfig:
    mode: str
    active_ids: tuple[str, ...]
    sources: tuple[SourceSpec, ...]
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if isinstance(self.schema_version, bool) or not isinstance(self.schema_version, int):
            raise SourceConfigError(f"schema_version must be an integer, got {self.schema_version!r}")
        if self.schema_version != SCHEMA_VERSION:
            raise SourceConfigError(
                f"unsupported schema_version {self.schema_version}; expected {SCHEMA_VERSION}"
            )
        if self.mode not in MODES:
            raise SourceConfigError(
                f"unknown mode {self.mode!r}; expected one of {list(MODES)}"
            )
        if not self.sources:
            raise SourceConfigError("at least one source is required")

        seen: set[str] = set()
        for spec in self.sources:
            if not isinstance(spec, SourceSpec):
                raise SourceConfigError(f"source entries must be SourceSpec, got {type(spec).__name__}")
            if spec.id in seen:
                raise SourceConfigError(f"duplicate source id: {spec.id}")
            seen.add(spec.id)

        if not self.active_ids:
            raise SourceConfigError("active_ids must not be empty")
        active_seen: set[str] = set()
        for source_id in self.active_ids:
            if not isinstance(source_id, str):
                raise SourceConfigError(f"active_ids entries must be strings, got {source_id!r}")
            if source_id in active_seen:
                raise SourceConfigError(f"duplicate id in active_ids: {source_id}")
            active_seen.add(source_id)
            if source_id not in seen:
                raise SourceConfigError(f"active_ids references unknown source: {source_id}")
        if len(self.active_ids) != 1 and self.mode == "single":
            raise SourceConfigError("mode 'single' requires exactly one active id")

        disabled_active = [
            source_id
            for source_id in self.active_ids
            if not self.by_id(source_id).enabled
        ]
        if disabled_active:
            raise SourceConfigError(
                "active_ids references disabled source(s): " + ", ".join(disabled_active)
            )

    # ------------------------------------------------------------------ views
    def by_id(self, source_id: str) -> SourceSpec:
        for spec in self.sources:
            if spec.id == source_id:
                return spec
        raise KeyError(source_id)

    def enabled_sources(self) -> tuple[SourceSpec, ...]:
        return tuple(spec for spec in self.sources if spec.enabled)

    def active_sources(self) -> tuple[SourceSpec, ...]:
        """Active sources in ``active_ids`` order (``single`` has exactly one).

        ``active_ids`` is the only ordering mechanism.  ``SourceSpec.priority``
        is metadata for future interfaces and is never used to re-sort here.
        """
        return tuple(self.by_id(source_id) for source_id in self.active_ids)

    # ---------------------------------------------------------------- format
    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "mode": self.mode,
            "active_ids": list(self.active_ids),
            "sources": [spec.to_dict() for spec in self.sources],
        }

    @classmethod
    def from_dict(cls, data: Any) -> "SourcesConfig":
        if not isinstance(data, dict):
            raise SourceConfigError(
                f"sources config must be a JSON object, got {type(data).__name__}"
            )
        unknown = sorted(set(data) - _KNOWN_CONFIG_FIELDS)
        if unknown:
            raise SourceConfigError(f"unknown config field(s): {', '.join(unknown)}")
        if "sources" not in data:
            raise SourceConfigError("sources config is missing 'sources'")
        raw_sources = data["sources"]
        if not isinstance(raw_sources, list):
            raise SourceConfigError("'sources' must be a list")

        specs: list[SourceSpec] = []
        seen: set[str] = set()
        for index, item in enumerate(raw_sources):
            try:
                spec = SourceSpec.from_dict(item)
            except SourceSpecError as exc:
                raise SourceConfigError(f"sources[{index}]: {exc}") from exc
            if spec.id in seen:
                raise SourceConfigError(f"duplicate source id: {spec.id}")
            seen.add(spec.id)
            specs.append(spec)

        active = data.get("active_ids")
        if not isinstance(active, list):
            raise SourceConfigError("'active_ids' must be a list")
        mode = data.get("mode", "single")
        schema = data.get("schema_version", SCHEMA_VERSION)
        return cls(
            mode=mode,
            active_ids=tuple(active),
            sources=tuple(specs),
            schema_version=schema,
        )


def ordered_active_specs(config: SourcesConfig) -> tuple[SourceSpec, ...]:
    """Active providers in ``active_ids`` order; ``priority`` is ignored."""
    return config.active_sources()


def default_config() -> SourcesConfig:
    """The current behaviour: one enabled DrunkLeen database."""
    drunkleen = SourceSpec(
        id="drunkleen",
        type="url",
        title="DrunkLeen",
        enabled=True,
        url=SOURCE_URL,
        ttl_hours=float(TTL_HOURS),
        min_prefixes=int(MIN_PREFIXES),
        priority=0,
        bundled="drunkleen_ipv4.txt",
    )
    return SourcesConfig(mode="single", active_ids=("drunkleen",), sources=(drunkleen,))


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        with tmp.open("w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    finally:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass


def load_specs(path: Path | str | None = None) -> SourcesConfig:
    """Read ``sources.json``; a missing file yields :func:`default_config`.

    A missing file is never created.  Corrupt JSON, an unsupported schema or any
    invalid spec raises :class:`SourceConfigError` (or its ``spec`` subclass
    wrapped) instead of falling back to defaults.
    """
    target = Path(path) if path is not None else default_path()
    if not target.exists():
        return default_config()
    if not target.is_file():
        raise SourceConfigError(f"not a file: {target}")
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        raise SourceConfigError(f"cannot read sources config {target}: {exc}") from exc
    return SourcesConfig.from_dict(data)


def save_specs(path: Path | str | None, config: SourcesConfig | dict[str, Any]) -> Path:
    """Validate and atomically write the configuration.

    The old file stays intact when validation or writing fails: content goes to
    a temporary file in the same directory and is moved with ``os.replace``
    only after a successful ``fsync``.
    """
    target = Path(path) if path is not None else default_path()
    document = config if isinstance(config, SourcesConfig) else SourcesConfig.from_dict(config)
    payload = document.to_dict()
    _atomic_write_json(target, payload)
    return target


__all__ = [
    "MODES",
    "SCHEMA_VERSION",
    "SOURCES_FILE_NAME",
    "SourceConfigError",
    "SourcesConfig",
    "default_config",
    "default_path",
    "load_specs",
    "ordered_active_specs",
    "save_specs",
]
