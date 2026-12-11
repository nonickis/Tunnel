"""Shared event contract for server operations (Desktop and Android)."""

from __future__ import annotations

from typing import Any, Mapping

SERVER_EVENTS = frozenset(
    {
        "server_operation_started",
        "server_operation_progress",
        "server_operation_done",
        "server_operation_failed",
        "server_operation_cancelled",
        "server_connected",
        "server_disconnected",
        "server_inspected",
        "server_agent_changed",
        # Shared onboarding contract: the same events are consumed by the
        # Windows panel and the Android screen, so both show identical progress.
        "server_onboarding_step",
        "server_onboarding_done",
    }
)

SERVER_EVENT_LABELS = {
    "server_operation_started": "Операция с сервером началась",
    "server_operation_progress": "Операция с сервером выполняется",
    "server_operation_done": "Операция с сервером завершена",
    "server_operation_failed": "Ошибка операции с сервером",
    "server_operation_cancelled": "Операция с сервером отменена",
    "server_connected": "SSH подключён",
    "server_disconnected": "SSH отключён",
    "server_inspected": "Сервер проинспектирован",
    "server_agent_changed": "Состояние агента изменилось",
    "server_onboarding_step": "Этап подключения VPS",
    "server_onboarding_done": "Подключение VPS завершено",
}


def describe_server_event(event: Mapping[str, Any]) -> str | None:
    kind = event.get("event")
    if kind not in SERVER_EVENTS:
        return None
    server = event.get("server_name") or event.get("server_id") or "—"
    detail = event.get("detail") or event.get("current_step") or ""
    if kind == "server_onboarding_step":
        return (
            f"{event.get('step_title') or event.get('step') or 'Этап'}: "
            f"{event.get('status') or ''}" + (f" — {event['message']}" if event.get("message") else "")
        )
    if kind == "server_onboarding_done":
        return f"Подключение VPS завершено: {event.get('status') or ''}"
    text = SERVER_EVENT_LABELS.get(kind, str(kind))
    if kind == "server_operation_progress":
        percent = event.get("progress")
        suffix = f" ({percent}%)" if isinstance(percent, int) else ""
        return f"{text}: {server}{suffix}" + (f" — {detail}" if detail else "")
    if kind in {"server_operation_failed", "server_operation_cancelled"}:
        return f"{text}: {server}" + (f" — {detail}" if detail else "")
    return f"{text}: {server}" + (f" — {detail}" if detail else "")


__all__ = ["SERVER_EVENTS", "SERVER_EVENT_LABELS", "describe_server_event"]
