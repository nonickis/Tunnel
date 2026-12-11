"""Desktop GUI smoke tests against a real (withdrawn) Tk window.

The window is built for real, but hidden: no window is shown and nothing on the
user's desktop is clicked or typed into.  A fake profile store keeps the test
away from the user's real ``profile.json`` and secrets.

If Tk cannot start (no display, no ``tkinter``), the test is skipped with the
reason; it is never reported as passed.
"""

from __future__ import annotations

import threading

import pytest

tkinter = pytest.importorskip("tkinter")

import desktop.gui as gui  # noqa: E402 - after the tkinter check
from cfpicker.config import Profile  # noqa: E402
from cfpicker.profile_library import ProfileLibrary  # noqa: E402
from cfpicker.events import SOURCE_EVENTS, describe_source_event  # noqa: E402
from cfpicker.servers.registry import ServerRegistry  # noqa: E402
from cfpicker.servers.service import ServerService  # noqa: E402


class FakeStore:
    """Never reads or writes the real profile."""

    warnings: list[str] = []

    def __init__(self, *args, **kwargs) -> None:  # noqa: ANN002, ANN003
        pass

    def load(self) -> Profile:
        return Profile(vless_uuid="11111111-2222-3333-4444-555555555555", xray_path="xray")

    def save(self, profile: Profile) -> None:  # pragma: no cover - must not run
        raise AssertionError("a GUI smoke test must not write the profile")


class FakeScanner:
    """Stands in for the engine; emits exactly what the Runner emits."""

    instances: list["FakeScanner"] = []

    def __init__(self, profile, on_event=None, **kwargs):  # noqa: ANN001
        self.profile = profile
        self.on_event = on_event or (lambda event: None)
        self.cancel_called = False
        self.gate = threading.Event()
        self.gate.set()
        FakeScanner.instances.append(self)

    def emit(self, kind: str, **data) -> None:
        self.on_event({"event": kind, **data})

    def scan_stage1(self, *args, **kwargs):  # noqa: ANN002, ANN003
        self.gate.wait(10)
        self.emit(
            "source_prepare",
            mode="single",
            offline=False,
            sources=["drunkleen"],
        )
        self.emit(
            "source_ready",
            mode="single",
            offline=False,
            partial=False,
            unique_prefixes=120,
            failed=[],
        )
        self.emit("source_snapshot_removed", path="snapshot.txt")
        self.emit(
            "stage1_start",
            source="snapshot.txt",
            source_kind="active",
            update_status="updated",
            max_ips=50,
            strict=True,
        )
        self.emit(
            "stage1_done",
            found=3,
            tested=50,
            skipped_prefix16=0,
            elapsed_s=1.0,
        )
        return [{"ip": "104.16.1.2", "transport": "xhttp"}]

    def full_scan(self, *args, **kwargs):  # noqa: ANN002, ANN003
        self.scan_stage1()
        report = {"stats": {"stage1": 3, "tls_ok": 1, "e2e_pass": 1}}
        self.emit("scan_done", **report["stats"])
        return report

    def cancel(self) -> None:
        self.cancel_called = True


@pytest.fixture
def window(tmp_path, monkeypatch):
    monkeypatch.setattr(gui, "ProfileStore", FakeStore)
    monkeypatch.setattr(
        gui, "ProfileLibrary", lambda: ProfileLibrary(tmp_path / "profiles")
    )
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    monkeypatch.setattr(gui, "artifacts_dir", lambda: artifacts)
    monkeypatch.setattr(gui, "Scanner", FakeScanner)
    monkeypatch.setattr(
        gui,
        "ServerService",
        lambda **kwargs: ServerService(ServerRegistry(tmp_path / "servers"), **kwargs),
    )
    FakeScanner.instances.clear()
    try:
        instance = gui.PickerWindow()
    except tkinter.TclError as exc:  # pragma: no cover - depends on the host
        pytest.skip(f"Tk cannot start here: {exc}")
    instance.withdraw()
    try:
        yield instance
    finally:
        instance.destroy()


def drain(instance) -> None:
    """Handle everything the worker queued, without depending on ``after``."""
    while True:
        try:
            event = instance.events.get_nowait()
        except Exception:  # noqa: BLE001 - queue.Empty without importing queue
            break
        instance._handle_event(event)


def run_and_wait(instance, stage: str = "1") -> None:
    instance.start(stage)
    assert instance.worker is not None
    instance.worker.join(10)
    assert not instance.worker.is_alive()
    drain(instance)


# ------------------------------------------------------------------- the tests
def test_every_source_event_is_visible_in_the_log(window):
    for name in sorted(SOURCE_EVENTS):
        window._handle_event({"event": name})

    log = window.log_text.get("1.0", "end")
    for name in sorted(SOURCE_EVENTS):
        expected = describe_source_event({"event": name})
        assert expected
        assert expected in log, f"{name} was silently ignored by the GUI"
    assert window.status_var.get() in gui.SOURCE_STATUS_LABELS.values()


def test_starting_stage1_keeps_the_window_responsive_and_reports_progress(window):
    run_and_wait(window, "1")

    log = window.log_text.get("1.0", "end")
    assert "Источник: готовлю single" in log
    assert "Источник готов" in log
    assert "Временный снимок источника удалён" in log
    assert "Stage 1: найдено 3" in log
    # The worker finished: the controls are usable again.
    assert str(window.btn_stage1["state"]) == "normal"
    assert str(window.btn_stop["state"]) == "disabled"


def test_stop_asks_the_scanner_to_cancel_without_blocking(window):
    scanner = FakeScanner(window.profile, window.events.put)
    scanner.gate.clear()  # keep the worker inside the scan
    window.scanner = scanner
    window.worker = threading.Thread(target=scanner.scan_stage1, daemon=True)
    window._set_running(True)
    window.worker.start()

    window.stop()

    assert scanner.cancel_called is True
    assert window.status_var.get() == "Останавливаю…"
    scanner.gate.set()
    window.worker.join(10)
    assert not window.worker.is_alive()


def test_a_full_scan_leaves_the_report_available(window):
    run_and_wait(window, "all")

    assert window.last_report == {"stats": {"stage1": 3, "tls_ok": 1, "e2e_pass": 1}}
    log = window.log_text.get("1.0", "end")
    assert "Итог" in log
    assert window.status_var.get() == "Сканирование завершено"
