"""Operation lifecycle: persistence, concurrency, cancellation and safe errors."""

from __future__ import annotations

import threading
import time

import pytest

from cfpicker.servers.errors import ServerBusy
from cfpicker.servers.operations import OperationManager
from cfpicker.servers.registry import ServerRegistry
from cfpicker.servers.repository import ServerDataRepository
from cfpicker.servers.service import ServerService
from cfpicker.servers.ssh import MockSSHTransport


def service(tmp_path):
    registry = ServerRegistry(tmp_path)
    return ServerService(registry, transport_factory=lambda: MockSSHTransport())


def add(app, name, host="203.0.113.10"):
    from cfpicker.servers.connection import SSHCredentials

    return app.add(name, host, 22, "root", "password", SSHCredentials(password="p"))


def test_one_operation_per_server_but_different_servers_parallel(tmp_path):
    app = service(tmp_path)
    a = add(app, "A")
    b = add(app, "B", "203.0.113.11")
    gate = threading.Event()
    first = app.start_operation(a.server_id, "inspect", lambda op, cancel: gate.wait(2))
    with pytest.raises(ServerBusy):
        app.start_operation(a.server_id, "inspect", lambda op, cancel: None)
    second = app.start_operation(b.server_id, "inspect", lambda op, cancel: "ok")
    gate.set()
    app.wait_operation(first.operation_id)
    app.wait_operation(second.operation_id)
    assert first.status == "succeeded"
    assert second.status == "succeeded"


def test_cancel_operation_and_persist_history(tmp_path):
    app = service(tmp_path)
    server = add(app, "A")

    def work(op, cancel):
        for _ in range(200):
            if cancel.is_set():
                raise RuntimeError("cancelled by worker")
            time.sleep(0.005)
        return "done"

    operation = app.start_operation(server.server_id, "sync_clients", work)
    time.sleep(0.02)
    assert app.cancel_operation(operation.operation_id) is True
    app.wait_operation(operation.operation_id)
    assert operation.status == "cancelled"
    history = app.operations(server.server_id)
    assert any(item["operation_id"] == operation.operation_id for item in history)
    assert any(item["status"] == "cancelled" for item in history)


def test_operation_errors_are_sanitized(tmp_path):
    app = service(tmp_path)
    server = add(app, "A")
    operation = app.start_operation(
        server.server_id,
        "connect",
        lambda op, cancel: (_ for _ in ()).throw(
            RuntimeError("password=super-secret token: abc Bearer xyz")
        ),
    )
    app.wait_operation(operation.operation_id)
    assert operation.status == "failed"
    assert "super-secret" not in operation.safe_error_message
    assert "abc" not in operation.safe_error_message
    assert "xyz" not in operation.safe_error_message
    assert "<redacted>" in operation.safe_error_message
    assert "super-secret" not in str(app.operations(server.server_id))


def test_history_survives_manager_restart(tmp_path):
    app = service(tmp_path)
    server = add(app, "A")
    operation = app.start_operation(server.server_id, "inspect", lambda op, cancel: None)
    app.wait_operation(operation.operation_id)
    restarted = ServerService(
        ServerRegistry(tmp_path),
        transport_factory=lambda: MockSSHTransport(),
    )
    history = restarted.operations(server.server_id)
    assert any(item["operation_id"] == operation.operation_id for item in history)


def test_operation_does_not_change_active_server(tmp_path):
    app = service(tmp_path)
    a = add(app, "A")
    b = add(app, "B", "203.0.113.11")
    app.set_active(b.server_id)
    operation = app.start_operation(a.server_id, "inspect", lambda op, cancel: None)
    app.wait_operation(operation.operation_id)
    assert app.registry.active_id() == b.server_id


def test_operation_manager_without_repository(tmp_path):
    manager = OperationManager()
    events = []
    manager._emit = events.append
    operation = manager.start("server-a", "inspect", lambda op, cancel: 42)
    manager.wait(operation.operation_id)
    assert operation.status == "succeeded"
    assert events and all(event.get("server_id") == "server-a" for event in events)
