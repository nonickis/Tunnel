"""Operation engine: one persistent, cancellable operation per server at a time.

Operations are deliberately generic callables registered by the GUI/API layer;
the engine does not expose a remote shell.  Different servers may run in
parallel, while a second operation on the same server is refused.  Every state
transition is persisted in that server's own operation history.
"""

from __future__ import annotations

import queue
import re
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Iterable

from .errors import ServerBusy, ServerRegistryError
from .events import describe_server_event
from .models import now_iso
from .repository import ServerDataRepository


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


TERMINAL = {"succeeded", "failed", "cancelled"}


def safe_error_text(value: BaseException) -> str:
    text = f"{type(value).__name__}: {value}"[:500]
    text = re.sub(
        r"(?i)(password|passphrase|private_key|token|secret)\s*[=:]\s*\S+",
        r"\1=<redacted>",
        text,
    )
    text = re.sub(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+", r"\1<redacted>", text)
    return text


@dataclass
class Operation:
    operation_id: str
    server_id: str
    operation_type: str
    status: str = "pending"
    started_at: str = ""
    finished_at: str = ""
    progress: int = 0
    current_step: str = ""
    error_code: str = ""
    safe_error_message: str = ""
    cancellable: bool = True
    logs: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "operation_id": self.operation_id,
            "server_id": self.server_id,
            "operation_type": self.operation_type,
            "status": self.status,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "progress": self.progress,
            "current_step": self.current_step,
            "error_code": self.error_code,
            "safe_error_message": self.safe_error_message,
            "cancellable": self.cancellable,
            "logs": list(self.logs[-50:]),
        }


@dataclass(frozen=True)
class OperationResult:
    operation: Operation
    value: Any = None


class OperationManager:
    def __init__(
        self,
        *,
        repositories: Callable[[str], ServerDataRepository] | None = None,
        emit: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self._repositories = repositories
        self._emit = emit or (lambda _event: None)
        self._operations: dict[str, Operation] = {}
        self._cancel: dict[str, threading.Event] = {}
        self._locks: dict[str, threading.Lock] = {}
        self._lock = threading.RLock()
        self._threads: dict[str, threading.Thread] = {}
        self._results: dict[str, Any] = {}

    def _repo(self, server_id: str) -> ServerDataRepository | None:
        return self._repositories(server_id) if self._repositories else None

    def _server_lock(self, server_id: str) -> threading.Lock:
        with self._lock:
            return self._locks.setdefault(server_id, threading.Lock())

    def active_for(self, server_id: str) -> Operation | None:
        with self._lock:
            for operation in self._operations.values():
                if operation.server_id == server_id and operation.status not in TERMINAL:
                    return operation
        return None

    def history(self, server_id: str, *, limit: int = 100) -> list[dict[str, Any]]:
        repo = self._repo(server_id)
        return repo.operations(limit=limit) if repo else []

    def get(self, operation_id: str) -> Operation | None:
        with self._lock:
            return self._operations.get(operation_id)

    def _persist(self, operation: Operation) -> None:
        repo = self._repo(operation.server_id)
        if repo is not None:
            repo.append_operation(operation.to_dict())

    def _event(self, operation: Operation, kind: str, detail: str = "") -> None:
        payload = {
            "event": kind,
            "operation_id": operation.operation_id,
            "server_id": operation.server_id,
            "operation_type": operation.operation_type,
            "status": operation.status,
            "progress": operation.progress,
            "current_step": operation.current_step,
            "detail": detail,
        }
        self._emit(payload)

    def start(
        self,
        server_id: str,
        operation_type: str,
        work: Callable[[Operation, threading.Event], Any],
        *,
        cancellable: bool = True,
    ) -> Operation:
        lock = self._server_lock(server_id)
        if not lock.acquire(blocking=False):
            raise ServerBusy(f"another operation is running on server {server_id}")
        operation = Operation(
            operation_id=uuid.uuid4().hex,
            server_id=server_id,
            operation_type=operation_type,
            status="running",
            started_at=_now(),
            cancellable=cancellable,
        )
        cancel = threading.Event()
        with self._lock:
            self._operations[operation.operation_id] = operation
            self._cancel[operation.operation_id] = cancel
        self._persist(operation)
        self._event(operation, "server_operation_started")

        def runner() -> None:
            try:
                if cancel.is_set():
                    raise _Cancelled()
                value = work(operation, cancel)
            except _Cancelled:
                operation.status = "cancelled"
                operation.error_code = "cancelled"
                self._finish(operation, value=None)
                self._event(operation, "server_operation_cancelled")
            except BaseException as exc:  # noqa: BLE001 - safe message only
                if cancel.is_set():
                    operation.status = "cancelled"
                    operation.error_code = "cancelled"
                    self._finish(operation, value=None)
                    self._event(operation, "server_operation_cancelled")
                    return
                operation.status = "failed"
                operation.error_code = type(exc).__name__
                operation.safe_error_message = safe_error_text(exc)
                self._finish(operation, value=None)
                self._event(
                    operation,
                    "server_operation_failed",
                    operation.safe_error_message,
                )
            else:
                operation.status = "succeeded"
                operation.progress = 100
                self._finish(operation, value=value)
                with self._lock:
                    self._results[operation.operation_id] = value
                self._event(operation, "server_operation_done")
            finally:
                try:
                    lock.release()
                except RuntimeError:
                    pass

        thread = threading.Thread(target=runner, daemon=True, name=f"server-op-{server_id[:8]}")
        with self._lock:
            self._threads[operation.operation_id] = thread
        thread.start()
        return operation

    def _finish(self, operation: Operation, *, value: Any) -> None:
        operation.finished_at = _now()
        self._persist(operation)
        with self._lock:
            self._cancel.pop(operation.operation_id, None)

    def run_sync(
        self,
        server_id: str,
        operation_type: str,
        work: Callable[[Operation, threading.Event], Any],
        *,
        cancellable: bool = True,
    ) -> OperationResult:
        operation = self.start(server_id, operation_type, work, cancellable=cancellable)
        thread = self._threads.get(operation.operation_id)
        if thread is not None:
            thread.join()
        with self._lock:
            value = self._results.get(operation.operation_id)
        return OperationResult(operation, value)

    def cancel(self, operation_id: str) -> bool:
        with self._lock:
            operation = self._operations.get(operation_id)
            if operation is None or operation.status in TERMINAL:
                return False
            event = self._cancel.get(operation_id)
            if event is None:
                return False
            if not operation.cancellable:
                return False
            event.set()
            operation.status = "cancelling"
            self._persist(operation)
            return True

    def cancel_server(self, server_id: str) -> int:
        with self._lock:
            ids = [
                op.operation_id
                for op in self._operations.values()
                if op.server_id == server_id and op.status not in TERMINAL
            ]
        return sum(1 for operation_id in ids if self.cancel(operation_id))

    def cancel_all(self) -> int:
        with self._lock:
            ids = [
                op.operation_id
                for op in self._operations.values()
                if op.status not in TERMINAL
            ]
        return sum(1 for operation_id in ids if self.cancel(operation_id))

    def progress(
        self,
        operation: Operation,
        *,
        percent: int | None = None,
        step: str = "",
        log: str = "",
    ) -> None:
        if percent is not None:
            operation.progress = max(0, min(100, int(percent)))
        if step:
            operation.current_step = step
        if log:
            operation.logs.append(str(log)[:500])
        self._persist(operation)
        self._event(operation, "server_operation_progress", step or log)

    def wait(self, operation_id: str, timeout: float | None = None) -> Operation:
        thread = self._threads.get(operation_id)
        if thread is not None:
            thread.join(timeout)
        operation = self.get(operation_id)
        if operation is None:
            raise ServerRegistryError("operation not found")
        return operation


class _Cancelled(RuntimeError):
    pass


def operation_from_dict(data: dict[str, Any]) -> Operation:
    return Operation(
        operation_id=str(data.get("operation_id") or ""),
        server_id=str(data.get("server_id") or ""),
        operation_type=str(data.get("operation_type") or ""),
        status=str(data.get("status") or "unknown"),
        started_at=str(data.get("started_at") or ""),
        finished_at=str(data.get("finished_at") or ""),
        progress=int(data.get("progress") or 0),
        current_step=str(data.get("current_step") or ""),
        error_code=str(data.get("error_code") or ""),
        safe_error_message=str(data.get("safe_error_message") or ""),
        cancellable=bool(data.get("cancellable", True)),
        logs=[str(item) for item in (data.get("logs") or [])],
    )


__all__ = [
    "Operation",
    "OperationManager",
    "OperationResult",
    "operation_from_dict",
]
