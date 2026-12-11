"""Server health snapshots and classification of connection failures."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .errors import HostKeyChanged, HostKeyUnknown, SSHAuthenticationError, SSHTimeout
from .models import ServerInspectionReport, now_iso


@dataclass(frozen=True)
class ServerHealthSnapshot:
    server_id: str
    status: str
    checked_at: str
    latency_ms: int | None = None
    error: str = ""
    host_key: str = ""
    os_name: str = ""
    agent_status: str = ""

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


def classify_failure(exc: BaseException) -> str:
    if isinstance(exc, HostKeyUnknown):
        return "host_key_untrusted"
    if isinstance(exc, HostKeyChanged):
        return "host_key_changed"
    if isinstance(exc, SSHAuthenticationError):
        return "auth_failed"
    if isinstance(exc, SSHTimeout):
        return "timeout"
    return "offline"


def snapshot_from_error(server_id: str, exc: BaseException) -> ServerHealthSnapshot:
    return ServerHealthSnapshot(
        server_id=server_id,
        status=classify_failure(exc),
        checked_at=now_iso(),
        error=str(exc)[:500],
    )


def snapshot_from_inspection(
    server_id: str,
    report: ServerInspectionReport,
    *,
    latency_ms: int | None = None,
    host_key: str = "",
) -> ServerHealthSnapshot:
    return ServerHealthSnapshot(
        server_id=server_id,
        status="online",
        checked_at=now_iso(),
        latency_ms=latency_ms,
        host_key=host_key,
        os_name=report.system.os_name,
    )


__all__ = [
    "ServerHealthSnapshot",
    "classify_failure",
    "snapshot_from_error",
    "snapshot_from_inspection",
]
