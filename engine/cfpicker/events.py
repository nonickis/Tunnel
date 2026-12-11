"""Single display contract for the events the source pipeline reports.

:class:`~cfpicker.runner.Scanner` emits plain dictionaries.  The Desktop GUI and
the Android UI both render the source-preparation family through this module,
so a new Runner event cannot be silently ignored by an interface: every name in
:data:`SOURCE_EVENTS` has one description here, and
:func:`describe_source_event` always returns text for those names.

The contract deliberately covers only the source pipeline.  Other stages
(progress bars, tree rows) keep their own interface-specific handling.
"""

from __future__ import annotations

from typing import Any, Mapping

#: Events emitted while the Stage 1 source is configured, resolved, merged,
#: snapshotted or cleaned up.  Keep in sync with ``Scanner.emit(...)``.
SOURCE_EVENTS = frozenset(
    {
        "sources_config_invalid",
        "source_prepare",
        "source_ready",
        "source_busy",
        "source_unavailable",
        "source_publish_failed",
        "source_recovery_failed",
        "source_provider_failed",
        "source_fallback",
        "source_fallback_refused",
        "source_partial_refused",
        "source_snapshot_removed",
        "source_snapshot_cleanup",
        "source_snapshot_cleanup_failed",
    }
)

#: Short status-bar text per source event (GUI/Android both use it).
SOURCE_STATUS_LABELS: dict[str, str] = {
    "sources_config_invalid": "Конфигурация источников неверна",
    "source_prepare": "Подготовка источника",
    "source_ready": "Источник готов",
    "source_busy": "Источник занят",
    "source_unavailable": "Источник недоступен",
    "source_publish_failed": "Ошибка публикации источника",
    "source_recovery_failed": "Ошибка восстановления источника",
    "source_provider_failed": "Провайдер не дал данных",
    "source_fallback": "Источник: резервная копия",
    "source_fallback_refused": "Политика запрещает резервную копию",
    "source_partial_refused": "Политика требует полный набор источников",
    "source_snapshot_removed": "Снимок источника удалён",
    "source_snapshot_cleanup": "Уборка временных файлов источника",
    "source_snapshot_cleanup_failed": "Не удалось убрать снимок источника",
}


def _text(value: Any) -> str:
    return value if isinstance(value, str) and value else "—"


def describe_source_event(event: Mapping[str, Any]) -> str | None:
    """One human-readable line for a source event, or ``None`` if unrelated.

    Every name in :data:`SOURCE_EVENTS` produces a non-empty line, even when
    the payload is incomplete, so no interface can drop a Runner notification
    just because a field is missing.
    """
    kind = event.get("event")
    if kind not in SOURCE_EVENTS:
        return None

    if kind == "sources_config_invalid":
        return f"Конфигурация источников неверна: {_text(event.get('reason'))}"
    if kind == "source_prepare":
        mode = _text(event.get("mode"))
        network = "offline" if event.get("offline") else "online"
        sources = event.get("sources") or []
        names = ", ".join(str(item) for item in sources) or "DrunkLeen (по умолчанию)"
        return f"Источник: готовлю {mode} ({network}): {names}"
    if kind == "source_ready":
        mode = _text(event.get("mode"))
        network = "offline" if event.get("offline") else "online"
        state = "частичный" if event.get("partial") else "полный"
        failed = [str(item) for item in (event.get("failed") or [])]
        missing = f", не удалось: {', '.join(failed)}" if failed else ""
        return (
            f"Источник готов: {mode} ({network}), {state}, "
            f"префиксов {event.get('unique_prefixes', '—')}{missing}"
        )
    if kind == "source_busy":
        return f"Источник занят другим сканированием: {_text(event.get('reason'))}"
    if kind == "source_unavailable":
        return f"Источник недоступен: {_text(event.get('reason'))}"
    if kind == "source_publish_failed":
        return f"Не удалось опубликовать источник: {_text(event.get('reason'))}"
    if kind == "source_recovery_failed":
        return f"Хранилище источников нельзя использовать: {_text(event.get('reason'))}"
    if kind == "source_provider_failed":
        return (
            f"Провайдер {_text(event.get('provider'))} не дал данных: "
            f"{_text(event.get('reason'))}"
        )
    if kind == "source_fallback":
        return (
            f"Провайдер {_text(event.get('provider'))}: резервная копия "
            f"{_text(event.get('kind'))} ({_text(event.get('reason'))})"
        )
    if kind == "source_fallback_refused":
        providers = ", ".join(str(item) for item in (event.get("providers") or []))
        return (
            "Политика источников запрещает использовать резервные копии; "
            f"fallback: {providers or '—'}"
        )
    if kind == "source_partial_refused":
        failed = ", ".join(str(item) for item in (event.get("failed") or []))
        return (
            "Политика требует полный набор источников; не удалось: "
            f"{failed or '—'}"
        )
    if kind == "source_snapshot_removed":
        return "Временный снимок источника удалён после Stage 1"
    if kind == "source_snapshot_cleanup":
        return (
            "Удалено брошенных временных файлов источника: "
            f"{event.get('count', 0)}"
        )
    if kind == "source_snapshot_cleanup_failed":
        return (
            "Не удалось удалить временный снимок источника: "
            f"{_text(event.get('reason'))}"
        )
    return f"Источник: {kind}"


__all__ = [
    "SOURCE_EVENTS",
    "SOURCE_STATUS_LABELS",
    "describe_source_event",
]
