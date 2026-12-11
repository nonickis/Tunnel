"""Android multi-VPS UI is a thin client over the shared server engine."""

from __future__ import annotations

from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1] / "android" / "main.py"


def test_android_uses_the_shared_server_service():
    text = SOURCE.read_text(encoding="utf-8")
    assert "from cfpicker.servers.service import ServerService" in text
    assert "class ServerManagerScreen" in text
    assert "class ServerForm" in text
    assert "ServerService(" in text
    # No second SSH implementation and no shell execution shortcut in UI.
    assert "paramiko" not in text
    assert "subprocess" not in text
    assert "os.system" not in text


def test_android_has_cards_forms_switch_operations_and_agent_actions():
    text = SOURCE.read_text(encoding="utf-8")
    for marker in (
        "def refresh(self)",
        "def add_dialog(self)",
        "def edit_dialog(self)",
        "def remove_selected(self)",
        "def connect_selected(self)",
        "def switch_selected(self)",
        "def inspect_selected(self)",
        "def install_agent(self)",
        "def cancel_operation(self)",
        "def show_history(self)",
        "def open_servers(self)",
    ):
        assert marker in text


def test_android_server_operations_run_outside_ui_thread():
    text = SOURCE.read_text(encoding="utf-8")
    assert "threading.Thread(target=runner" in text
    assert "Clock.schedule_interval(self._drain" in text
    assert "self.server_service = ServerService" in text
    # The VPS screen must not write server JSON directly.
    assert "server.json" not in text.split("class ServerManagerScreen", 1)[1].split(
        "class PickerRoot", 1
    )[0]
