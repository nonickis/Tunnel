"""Import/export of Source Manager configurations.

The document contains provider definitions and the strategy only.  It never
contains profile secrets (API token, subscription token, VLESS UUID), local
paths or the private ``profile_id``.  Import validates the complete document
before anything is written and then hands a fully built
:class:`~cfpicker.sources.registry.SourcesConfig` to the caller, which saves it
atomically.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

from .sources.registry import MODES, SCHEMA_VERSION, SourceConfigError, SourcesConfig
from .sources.spec import SourceSpec, SourceSpecError

DOCUMENT_KIND = "cfpicker-source-manager"
DOCUMENT_VERSION = 1
MAX_IMPORT_BYTES = 256 * 1024
MAX_PROVIDERS = 200
IMPORT_MODES = ("replace", "merge")

FORBIDDEN_TOP_LEVEL = frozenset(
    {
        "api_token",
        "subscription_token",
        "vless_uuid",
        "subscription_url",
        "secrets",
        "uuid",
    }
)


class TransferError(ValueError):
    """The document is invalid; the current configuration is untouched."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def export_document(
    config: SourcesConfig,
    *,
    selected: Iterable[str] | None = None,
    include_strategy: bool = True,
    profile_name: str = "",
) -> dict[str, Any]:
    """Build a portable document.  Provider URLs are kept: they are the source."""
    ids = list(selected) if selected is not None else [spec.id for spec in config.sources]
    by_id = {spec.id: spec for spec in config.sources}
    missing = [source_id for source_id in ids if source_id not in by_id]
    if missing:
        raise TransferError("unknown provider id(s): " + ", ".join(missing))
    document: dict[str, Any] = {
        "kind": DOCUMENT_KIND,
        "schema_version": DOCUMENT_VERSION,
        "exported_at": _now(),
        "providers": [by_id[source_id].to_dict() for source_id in ids],
    }
    if profile_name:
        document["profile_name"] = profile_name
    if include_strategy:
        document["strategy"] = {
            "mode": config.mode,
            "active_ids": [source_id for source_id in config.active_ids if source_id in ids],
        }
    return document


def dumps(document: Mapping[str, Any]) -> str:
    return json.dumps(document, ensure_ascii=False, indent=2) + "\n"


def write_export(path: Path | str, document: Mapping[str, Any]) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(dumps(document), encoding="utf-8")
    return target


def read_import(path: Path | str, *, max_bytes: int = MAX_IMPORT_BYTES) -> dict[str, Any]:
    source = Path(path)
    try:
        size = source.stat().st_size
    except OSError as exc:
        raise TransferError(f"cannot read import file: {exc}") from None
    if size > max_bytes:
        raise TransferError(f"import file is too large ({size} > {max_bytes} bytes)")
    try:
        text = source.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise TransferError(f"cannot read import file: {exc}") from None
    return loads(text, max_bytes=max_bytes)


def loads(text: str, *, max_bytes: int = MAX_IMPORT_BYTES) -> dict[str, Any]:
    if len(text.encode("utf-8")) > max_bytes:
        raise TransferError(f"import document is too large (> {max_bytes} bytes)")
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise TransferError(f"import document is not valid JSON: {exc}") from None
    if not isinstance(data, dict):
        raise TransferError("import document must be a JSON object")
    return data


def validate_document(document: Any) -> tuple[list[SourceSpec], str, list[str], dict[str, Any]]:
    """Return ``(specs, mode, active_ids, strategy)`` or raise TransferError."""
    if not isinstance(document, dict):
        raise TransferError("import document must be a JSON object")
    forbidden = sorted(FORBIDDEN_TOP_LEVEL & set(document))
    if forbidden:
        raise TransferError(
            "import document contains secret field(s): " + ", ".join(forbidden)
        )
    if document.get("kind") != DOCUMENT_KIND:
        raise TransferError(f"unknown document kind: {document.get('kind')!r}")
    version = document.get("schema_version")
    if isinstance(version, bool) or not isinstance(version, int):
        raise TransferError("schema_version must be an integer")
    if version != DOCUMENT_VERSION:
        raise TransferError(
            f"unsupported document schema_version {version}; expected {DOCUMENT_VERSION}"
        )
    raw_providers = document.get("providers")
    if not isinstance(raw_providers, list) or not raw_providers:
        raise TransferError("'providers' must be a non-empty list")
    if len(raw_providers) > MAX_PROVIDERS:
        raise TransferError(f"too many providers (maximum {MAX_PROVIDERS})")
    specs: list[SourceSpec] = []
    seen: set[str] = set()
    for index, item in enumerate(raw_providers):
        try:
            spec = SourceSpec.from_dict(item)
        except SourceSpecError as exc:
            raise TransferError(f"providers[{index}]: {exc}") from None
        if spec.id in seen:
            raise TransferError(f"duplicate provider id: {spec.id}")
        seen.add(spec.id)
        specs.append(spec)

    strategy = document.get("strategy") or {}
    if not isinstance(strategy, dict):
        raise TransferError("'strategy' must be a JSON object")
    mode = strategy.get("mode", "single")
    if mode not in MODES:
        raise TransferError(f"unknown strategy mode {mode!r}")
    active = strategy.get("active_ids")
    if active is None:
        active = [spec.id for spec in specs if spec.enabled][:1]
        if not active:
            active = [specs[0].id]
    if not isinstance(active, list) or not active:
        raise TransferError("strategy.active_ids must be a non-empty list")
    active_ids = list(active)
    if len(set(active_ids)) != len(active_ids):
        raise TransferError("strategy.active_ids contains duplicates")
    for source_id in active_ids:
        if source_id not in seen:
            raise TransferError(f"strategy.active_ids references unknown provider {source_id!r}")
    if mode == "single" and len(active_ids) != 1:
        raise TransferError("mode 'single' requires exactly one active id")
    disabled = [
        source_id
        for source_id in active_ids
        if next(spec for spec in specs if spec.id == source_id).enabled is False
    ]
    if disabled:
        raise TransferError(
            "strategy references disabled provider(s): " + ", ".join(disabled)
        )
    return specs, mode, active_ids, dict(strategy)


def _spec_dicts(specs: Iterable[SourceSpec]) -> dict[str, dict[str, Any]]:
    return {spec.id: spec.to_dict() for spec in specs}


def preview_import(
    current: SourcesConfig,
    document: Any,
    *,
    mode: str = "merge",
) -> Any:
    """Compute the change set without saving anything."""
    from .source_manager import ImportPreview

    if mode not in IMPORT_MODES:
        raise TransferError(f"unknown import mode {mode!r}")
    specs, imported_mode, active_ids, _strategy = validate_document(document)
    before = _spec_dicts(current.sources)
    after = _spec_dicts(specs)
    if mode == "replace":
        added = tuple(source_id for source_id in after if source_id not in before)
        updated = tuple(
            source_id
            for source_id in after
            if source_id in before and before[source_id] != after[source_id]
        )
        removed = tuple(source_id for source_id in before if source_id not in after)
        unchanged = tuple(
            source_id
            for source_id in after
            if source_id in before and before[source_id] == after[source_id]
        )
        strategy_changed = True
    else:
        added = tuple(source_id for source_id in after if source_id not in before)
        updated = tuple(
            source_id
            for source_id in after
            if source_id in before and before[source_id] != after[source_id]
        )
        removed = ()
        unchanged = tuple(
            source_id
            for source_id in after
            if source_id in before and before[source_id] == after[source_id]
        )
        strategy_changed = imported_mode != current.mode and bool(active_ids)
    # Build the resulting config once so the preview cannot promise an invalid
    # document; preview itself still writes nothing.
    build_result(current, document, mode=mode)
    return ImportPreview(
        mode=mode,
        added=added,
        updated=updated,
        removed=removed,
        unchanged=unchanged,
        strategy_changed=strategy_changed,
    )


def build_result(
    current: SourcesConfig,
    document: Any,
    *,
    mode: str = "merge",
) -> SourcesConfig:
    """Validate and build the imported configuration without saving it."""
    if mode not in IMPORT_MODES:
        raise TransferError(f"unknown import mode {mode!r}")
    specs, imported_mode, imported_active, _strategy = validate_document(document)
    if mode == "replace":
        result_specs = specs
        mode_value = imported_mode
        active = list(imported_active)
    else:
        by_id = {spec.id: spec for spec in current.sources}
        for spec in specs:
            by_id[spec.id] = spec
        order = [spec.id for spec in current.sources]
        for spec in specs:
            if spec.id not in order:
                order.append(spec.id)
        result_specs = [by_id[source_id] for source_id in order]
        mode_value = current.mode
        active = list(current.active_ids)
        for source_id in imported_active:
            spec = by_id[source_id]
            if spec.enabled and source_id not in active:
                active.append(source_id)
    active = [source_id for source_id in active if any(spec.id == source_id for spec in result_specs)]
    enabled = [spec.id for spec in result_specs if spec.enabled]
    if not active:
        active = enabled[:1]
    if not enabled:
        raise TransferError("the imported configuration has no enabled providers")
    if mode_value == "single":
        if not active:
            active = enabled[:1]
        if len(active) != 1:
            active = [active[0]]
    if not active:
        active = enabled[:1]
    try:
        return SourcesConfig(
            mode=mode_value,
            active_ids=tuple(active),
            sources=tuple(result_specs),
        )
    except SourceConfigError as exc:
        raise TransferError(f"the resulting configuration is invalid: {exc}") from None


def apply_import(
    current: SourcesConfig,
    document: Any,
    *,
    mode: str = "merge",
) -> SourcesConfig:
    return build_result(current, document, mode=mode)


__all__ = [
    "DOCUMENT_KIND",
    "DOCUMENT_VERSION",
    "IMPORT_MODES",
    "MAX_IMPORT_BYTES",
    "MAX_PROVIDERS",
    "TransferError",
    "apply_import",
    "build_result",
    "dumps",
    "export_document",
    "loads",
    "preview_import",
    "read_import",
    "validate_document",
    "write_export",
]
