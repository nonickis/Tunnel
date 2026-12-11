"""Desktop Source Manager smoke tests against a real hidden Tk window."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

tkinter = pytest.importorskip("tkinter")

import desktop.gui as gui  # noqa: E402
import desktop.sources_panel as panel_module  # noqa: E402
from cfpicker.profile_library import ProfileLibrary  # noqa: E402
from cfpicker.config import Profile  # noqa: E402
from cfpicker.source_manager import source_root_for_profile  # noqa: E402
from cfpicker.sources.merge import (  # noqa: E402
    MergedPrefix,
    MergedProviderInfo,
    MergedSourceResult,
    merged_paths,
    save_merged_result,
)


class GuiStore:
    warnings: list[str] = []

    def __init__(self, *args, **kwargs) -> None:  # noqa: ANN002, ANN003
        self.saved: list[Profile] = []

    def load(self) -> Profile:
        return Profile(profile_id="gui-profile")

    def save(self, profile: Profile) -> None:
        self.saved.append(profile)


@pytest.fixture
def window(tmp_path, monkeypatch):
    monkeypatch.setattr(gui, "ProfileStore", GuiStore)
    monkeypatch.setattr(
        gui, "ProfileLibrary", lambda: ProfileLibrary(tmp_path / "profiles")
    )
    monkeypatch.setattr(panel_module, "app_data_dir", lambda: tmp_path / "data")
    monkeypatch.setattr("cfpicker.source_manager.app_data_dir", lambda: tmp_path / "data")
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    monkeypatch.setattr(gui, "artifacts_dir", lambda: artifacts)
    try:
        instance = gui.PickerWindow()
    except tkinter.TclError as exc:  # pragma: no cover - host dependent
        pytest.skip(f"Tk cannot start here: {exc}")
    instance.withdraw()
    try:
        yield instance
    finally:
        instance.destroy()


def wait(panel, timeout: float = 8.0) -> None:
    deadline = time.time() + timeout
    while panel.busy and time.time() < deadline:
        panel._drain()
        time.sleep(0.01)
    panel._drain()


def rows(panel) -> dict[str, tuple]:
    return {iid: panel.tree.item(iid, "values") for iid in panel.tree.get_children()}


def add_local(panel, name: str, path: Path, **extra) -> str:
    values = {
        "title": name,
        "type": "file",
        "path": str(path),
        "ttl_hours": "24",
        "min_prefixes": "1",
        "timeout": None,
        "priority": "100",
        "enabled": True,
    }
    values.update(extra)
    assert panel.save_provider(values) is None
    return panel.selected_id


def test_the_sources_tab_shows_the_default_provider(window):
    panel = window.sources_panel
    panel.activate()
    assert "drunkleen" in rows(panel)
    assert panel.mode.get() == "single"


def test_add_edit_delete_and_selection_survives_refresh(window, tmp_path):
    panel = window.sources_panel
    panel.activate()
    data = tmp_path / "list.txt"
    data.write_text("10.1.0.0/24\n", encoding="utf-8")
    provider_id = add_local(panel, "Local List", data)
    assert provider_id == "local-list"
    assert provider_id in rows(panel)
    assert panel.selected_id == provider_id

    panel.search.set("local")
    panel.refresh()
    assert provider_id in rows(panel) and len(rows(panel)) == 1
    panel.search.set("")
    panel.refresh()

    # Validation errors are returned per field and nothing is written.
    failed = panel.save_provider({"title": "Broken", "type": "url", "url": "http://x", "ttl_hours": "24"})
    assert failed and failed[0]["field"] == "url"

    assert panel.save_provider({"title": "Local List 2"}, provider_id) is None
    assert rows(panel)[provider_id][0] == "Local List 2"

    panel._confirm = lambda *_args, **_kwargs: True
    panel.remove_selected()
    assert provider_id not in rows(panel)


def test_toggle_and_reorder_change_the_visible_order(window, tmp_path):
    panel = window.sources_panel
    panel.activate()
    first = tmp_path / "a.txt"
    first.write_text("10.2.0.0/24\n", encoding="utf-8")
    second = tmp_path / "b.txt"
    second.write_text("10.3.0.0/24\n", encoding="utf-8")
    add_local(panel, "First", first)
    add_local(panel, "Second", second)

    panel.selected_id = "second"
    panel.move_selected(-1)
    order = list(rows(panel))
    assert order.index("second") < order.index("first")

    panel.selected_id = "first"
    panel.toggle_selected()
    assert "Отключён" in rows(panel)["first"][1]


def test_test_provider_runs_in_a_worker_and_shows_the_report(window, tmp_path):
    panel = window.sources_panel
    panel.activate()
    data = tmp_path / "diag.txt"
    data.write_text("10.4.0.0/24\n10.4.1.0/24\n", encoding="utf-8")
    provider_id = add_local(panel, "Diag", data)
    panel.selected_id = provider_id
    panel.test_selected()
    assert panel.busy is True  # did not block the Tk thread
    wait(panel)
    assert panel.busy is False
    report = panel.last_diagnostic
    assert report["provider_id"] == provider_id
    assert report["success"] is True
    assert report["valid_prefixes"] == 2
    assert "Диагностика" in panel.detail_text.get("1.0", "end")


def test_refresh_now_updates_the_store_and_history(window, tmp_path):
    panel = window.sources_panel
    panel.activate()
    data = tmp_path / "refresh.txt"
    data.write_text("10.5.0.0/24\n", encoding="utf-8")
    provider_id = add_local(panel, "Refresh", data)
    panel.selected_id = provider_id
    panel.refresh_selected()
    wait(panel)
    actions = [entry["action"] for entry in panel.history_entries()]
    assert "update_started" in actions
    assert "update_succeeded" in actions


def test_strategy_is_saved_into_the_profile(window):
    panel = window.sources_panel
    panel.activate()
    panel.mode.set("merge")
    panel.offline.set(True)
    panel.fallback.set("strict")
    panel.partial.set("require_complete")
    panel.apply_strategy()
    assert window.profile.sources.offline is True
    assert window.profile.sources.fallback_policy == "strict"
    assert window.profile.sources.partial_policy == "require_complete"
    assert window.store.saved
    assert panel.manager.config().mode == "merge"


def publish(root: Path, cidr: str) -> str:
    result = MergedSourceResult(
        prefixes=(MergedPrefix(cidr=cidr, providers=("alpha",)),),
        providers=(
            MergedProviderInfo(provider_id="alpha", kind="url", sha256="a" * 64, prefixes=1),
        ),
        errors=(),
        generated_at="2026-01-01T00:00:00+00:00",
    )
    save_merged_result(result, paths=merged_paths(root))
    return result.sha256


def test_generation_restore_from_the_panel(window):
    panel = window.sources_panel
    panel.activate()
    root = source_root_for_profile(window.profile)
    assert root is not None
    first = publish(root, "10.6.0.0/24")
    publish(root, "10.7.0.0/24")
    panel._confirm = lambda *_args, **_kwargs: True
    panel.restore_generation("backup")
    wait(panel)
    assert panel.generations.status()["active"].sha256 == first
    assert "generation_restored" in [entry["action"] for entry in panel.history_entries()]


def test_export_and_import_configuration_through_the_panel(window, tmp_path):
    panel = window.sources_panel
    panel.activate()
    target = tmp_path / "config.json"
    panel.export_config_to(target)
    document = json.loads(target.read_text(encoding="utf-8"))
    assert document["kind"] == "cfpicker-source-manager"
    assert "api_token" not in target.read_text(encoding="utf-8")

    document["providers"].append(
        {
            "id": "imported",
            "type": "url",
            "title": "Imported",
            "url": "https://example.com/imported.txt",
            "enabled": True,
            "min_prefixes": 1,
            "ttl_hours": 24,
            "priority": 300,
        }
    )
    document["strategy"]["mode"] = "merge"
    document["strategy"]["active_ids"].append("imported")
    target.write_text(json.dumps(document), encoding="utf-8")
    report = panel.import_config_from(target, mode="merge", confirm=False)
    assert report is not None and "imported" in report["added"]
    assert "imported" in rows(panel)


def test_dialog_reports_field_errors(window, tmp_path):
    panel = window.sources_panel
    panel.activate()
    dialog = panel.open_add_provider()
    assert dialog is not None
    dialog.vars["name"].set("Broken")
    dialog.vars["type"].set("url")
    dialog.vars["url"].set("http://insecure")
    dialog.save()
    assert dialog.error_labels["url"].cget("text")
    assert dialog.winfo_exists()
    dialog.destroy()
