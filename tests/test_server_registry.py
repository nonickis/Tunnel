"""Multi-VPS registry: CRUD, active pointer, isolation, corruption, atomicity."""

from __future__ import annotations

import json
import threading

import pytest

from cfpicker.servers.credentials import SSHCredentials
from cfpicker.servers.errors import (
    ServerNotFound,
    ServerRegistryError,
    ServerValidationError,
)
from cfpicker.servers.models import ServerRecord
from cfpicker.servers.registry import ServerRegistry


def make(registry: ServerRegistry, name: str = "VPS-A", host: str = "203.0.113.10", **extra):
    record = ServerRecord(
        server_id="",
        name=name,
        host=host,
        port=extra.pop("port", 22),
        username=extra.pop("username", "root"),
        auth_method=extra.pop("auth_method", "password"),
        **extra,
    )
    return registry.add(record, SSHCredentials(password="not-in-json"))


def test_add_list_get_and_active(tmp_path):
    registry = ServerRegistry(tmp_path)
    first = make(registry)
    second = make(registry, "VPS-B", "203.0.113.11")
    assert registry.active_id() == first.server_id
    listed = registry.list()
    assert [item["name"] for item in listed] == ["VPS-A", "VPS-B"]
    assert listed[0]["active"] is True
    registry.set_active(second.server_id)
    assert registry.active_id() == second.server_id
    assert registry.active().name == "VPS-B"
    assert registry.get(first.server_id).host == "203.0.113.10"


def test_credentials_are_encrypted_and_absent_from_registry_files(tmp_path):
    registry = ServerRegistry(tmp_path)
    record = make(registry)
    assert registry.credentials.has(record.credential_ref)
    raw = json.dumps(registry.export_config())
    assert "not-in-json" not in raw
    assert "passphrase" not in raw.lower()
    assert "private_key" not in raw.lower()
    for path in tmp_path.rglob("*"):
        if path.is_file() and "credentials" not in path.name:
            assert "not-in-json" not in path.read_text(encoding="utf-8", errors="ignore")


def test_rename_update_remove_is_local_and_active_guard(tmp_path):
    registry = ServerRegistry(tmp_path)
    first = make(registry)
    second = make(registry, "VPS-B", "203.0.113.11")
    renamed = registry.rename(first.server_id, "Renamed")
    assert renamed.name == "Renamed"
    with pytest.raises(ServerRegistryError):
        registry.remove(first.server_id)
    registry.remove(second.server_id)
    assert [item["name"] for item in registry.list()] == ["Renamed"]
    trashed = registry.list_trash()
    assert trashed and trashed[0]["server_id"] == second.server_id
    restored = registry.restore(trashed[0]["trash_id"])
    assert restored.server_id == second.server_id
    assert len(registry.list()) == 2


def test_invalid_configuration_does_not_write(tmp_path):
    registry = ServerRegistry(tmp_path)
    with pytest.raises(ServerValidationError):
        make(registry, name="", host="bad host")
    assert registry.list() == []
    with pytest.raises(ServerValidationError):
        make(registry, port=70000)
    assert registry.list() == []


def test_corrupt_registry_is_reported_without_deleting_it(tmp_path):
    registry = ServerRegistry(tmp_path)
    make(registry)
    registry.index_path.write_text("{broken", encoding="utf-8")
    with pytest.raises(ServerRegistryError):
        registry.list()
    assert registry.index_path.read_text(encoding="utf-8") == "{broken"


def test_one_corrupt_server_does_not_hide_others(tmp_path):
    registry = ServerRegistry(tmp_path)
    first = make(registry)
    second = make(registry, "VPS-B", "203.0.113.11")
    (tmp_path / second.server_id / "server.json").write_text("{oops", encoding="utf-8")
    listed = registry.list()
    assert {item["name"] for item in listed} == {"VPS-A", second.server_id}
    assert listed[1]["error"] or listed[0]["error"]
    assert registry.get(first.server_id).name == "VPS-A"


def test_export_has_no_credentials_and_import_rejects_them(tmp_path):
    registry = ServerRegistry(tmp_path)
    make(registry)
    document = registry.export_config()
    assert document["servers"][0]["name"] == "VPS-A"
    assert "passphrase" not in json.dumps(document).lower()
    document["servers"][0]["password"] = "leak"
    with pytest.raises(ServerRegistryError):
        registry.import_config(document)
    assert len(registry.list()) == 1


def test_import_creates_new_ids_and_no_secret(tmp_path):
    source = ServerRegistry(tmp_path / "source")
    make(source)
    document = source.export_config()
    target = ServerRegistry(tmp_path / "target")
    imported = target.import_config(document, activate_first=True)
    assert len(imported) == 1
    assert imported[0].server_id != document["servers"][0]["server_id"]
    assert target.active_id() == imported[0].server_id
    assert not target.credentials.has(imported[0].credential_ref)


def test_concurrent_writes_leave_a_consistent_registry(tmp_path):
    registry = ServerRegistry(tmp_path)
    errors: list[BaseException] = []

    def worker(index: int) -> None:
        try:
            make(registry, f"VPS-{index}", f"203.0.113.{index + 20}")
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(index,)) for index in range(12)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not errors
    assert len(registry.list()) == 12
    assert len(registry._read_index()["servers"]) == 12


def test_unknown_server_and_unsafe_id(tmp_path):
    registry = ServerRegistry(tmp_path)
    with pytest.raises(ServerNotFound):
        registry.get("missing")
    with pytest.raises(ServerRegistryError):
        registry.server_dir("../escape")
    with pytest.raises(ServerNotFound):
        registry.remove("missing")
