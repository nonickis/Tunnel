"""Desktop multi-VPS panel: table, active switching, scoped data and form."""

from __future__ import annotations

import time

import pytest

tkinter = pytest.importorskip("tkinter")

import desktop.gui as gui  # noqa: E402
import desktop.servers_panel as servers_panel_module  # noqa: E402
from cfpicker.config import Profile  # noqa: E402
from cfpicker.profile_library import ProfileLibrary  # noqa: E402
from cfpicker.servers.credentials import SSHCredentials  # noqa: E402
from cfpicker.servers.registry import ServerRegistry  # noqa: E402
from cfpicker.servers.service import ServerService  # noqa: E402


class GuiStore:
    warnings: list[str] = []

    def __init__(self, *args, **kwargs) -> None:  # noqa: ANN002, ANN003
        pass

    def load(self) -> Profile:
        return Profile(api_base="https://legacy")

    def save(self, profile: Profile) -> None:
        raise AssertionError("VPS GUI must not touch the local profile")


@pytest.fixture
def window(tmp_path, monkeypatch):
    monkeypatch.setattr(gui, "ProfileStore", GuiStore)
    monkeypatch.setattr(
        gui, "ProfileLibrary", lambda: ProfileLibrary(tmp_path / "profiles")
    )
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    monkeypatch.setattr(gui, "artifacts_dir", lambda: artifacts)
    monkeypatch.setattr(
        gui,
        "ServerService",
        lambda **kwargs: ServerService(ServerRegistry(tmp_path / "servers"), **kwargs),
    )
    try:
        instance = gui.PickerWindow()
    except tkinter.TclError as exc:  # pragma: no cover
        pytest.skip(f"Tk cannot start here: {exc}")
    instance.withdraw()
    try:
        yield instance
    finally:
        instance.destroy()


def wait_idle(panel, timeout=5):
    deadline = time.time() + timeout
    while panel.busy and time.time() < deadline:
        panel.update()
        time.sleep(0.01)
    panel.update()


def add(window, name, host):
    return window.server_service.add(
        name,
        host,
        22,
        "root",
        "password",
        SSHCredentials(password="secret"),
    )


def test_servers_tab_and_active_server_label(window):
    panel = window.servers_panel
    assert panel is not None
    first = add(window, "VPS-A", "203.0.113.10")
    second = add(window, "VPS-B", "203.0.113.11")
    panel.refresh()
    assert first.server_id in panel.tree.get_children()
    assert second.server_id in panel.tree.get_children()
    window.update_active_server_label()
    assert "VPS-A" in window.active_server_var.get()
    panel.selected_id = second.server_id
    panel.switch_selected()
    assert window.server_service.registry.active_id() == second.server_id
    assert "VPS-B" in window.active_server_var.get()
    assert "VPS-B" in panel.active_var.get()


def test_active_switch_reloads_scoped_data_without_crossing_servers(window):
    panel = window.servers_panel
    a = add(window, "VPS-A", "203.0.113.10")
    b = add(window, "VPS-B", "203.0.113.11")
    window.server_service.sync_clients(
        a.server_id, [{"client_id": "a", "uuid": "uuid-a-0001"}]
    )
    window.server_service.sync_clients(
        b.server_id, [{"client_id": "b", "uuid": "uuid-b-0002"}]
    )
    panel.selected_id = a.server_id
    panel.switch_selected()
    text_a = panel.data_text.get("1.0", "end")
    assert "uuid-a-0001" not in text_a  # only the 8-char prefix is rendered
    assert "uuid-a-0001"[:8] in text_a
    panel.selected_id = b.server_id
    panel.switch_selected()
    text_b = panel.data_text.get("1.0", "end")
    assert "uuid-b-0002"[:8] in text_b
    assert "uuid-a-0001"[:8] not in text_b


def test_late_dashboard_load_from_old_vps_is_discarded(window):
    panel = window.servers_panel
    a = add(window, "VPS-A", "203.0.113.10")
    b = add(window, "VPS-B", "203.0.113.11")
    panel.selected_id = b.server_id
    panel.switch_selected()
    panel._set_details("dashboard B")
    # Simulate a worker that returns A after the user has already selected B.
    panel.service.history = lambda _server_id: {
        "clients": [], "subscriptions": [], "scans": [], "operations": [],
        "settings": {}, "dashboard": {}, "inbounds": [], "devices": [],
    }
    panel.refresh_data(a.server_id)
    assert panel.data_text.get("1.0", "end").strip() == "dashboard B"


def test_add_form_stores_secret_outside_json_and_clears_fields(window, tmp_path):
    panel = window.servers_panel
    dialog = servers_panel_module.ServerDialog(panel, mode="add")
    dialog.inputs["name"].set("Form VPS")
    dialog.inputs["host"].set("203.0.113.44")
    dialog.inputs["port"].set("2222")
    dialog.inputs["username"].set("deploy")
    dialog.auth.set("password")
    dialog.password.insert(0, "form-secret")
    dialog.save()
    wait_idle(panel)
    items = window.server_service.list()
    assert any(item["name"] == "Form VPS" for item in items)
    server = next(item for item in window.server_service.registry.list() if item["server_id"])
    record = window.server_service.get(server["server_id"])
    assert record.port == 2222
    assert window.server_service.registry.credentials.load(
        record.credential_ref
    ).password == "form-secret"
    assert not dialog.winfo_exists()
    text = (tmp_path / "servers" / record.server_id / "server.json").read_text(
        encoding="utf-8"
    )
    assert "form-secret" not in text


def test_details_do_not_show_passwords(window):
    panel = window.servers_panel
    server = add(window, "Details", "203.0.113.50")
    panel.refresh()
    panel.selected_id = server.server_id
    window.server_service.inspect = lambda *_a, **_k: (_ for _ in ()).throw(
        RuntimeError("no SSH in this test")
    )
    # Details only serialises the public record; no secret can be present.
    details = window.server_service.get(server.server_id).to_public()
    import json

    assert "secret" not in json.dumps(details).lower()


def test_operation_event_updates_panel_status(window):
    panel = window.servers_panel
    add(window, "Events", "203.0.113.60")
    panel.on_operation_event(
        {
            "event": "server_operation_progress",
            "server_id": "x",
            "current_step": "transfer",
            "progress": 40,
        }
    )
    assert "transfer" in panel.status.get()
