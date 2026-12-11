"""Desktop Profile Manager: switching, rebinding and worker isolation."""

from __future__ import annotations

import json
import threading

import pytest

tkinter = pytest.importorskip("tkinter")

import desktop.gui as gui  # noqa: E402
import desktop.sources_panel as panel_module  # noqa: E402
from cfpicker.config import Profile  # noqa: E402
from cfpicker.profile_library import ProfileLibrary  # noqa: E402
from cfpicker.source_manager import source_root_for_profile  # noqa: E402
from cfpicker.servers.registry import ServerRegistry  # noqa: E402
from cfpicker.servers.service import ServerService  # noqa: E402


class GuiStore:
    warnings: list[str] = []

    def __init__(self, *args, **kwargs) -> None:  # noqa: ANN002, ANN003
        self.saved: list[Profile] = []

    def load(self) -> Profile:
        return Profile(api_base="https://legacy")

    def save(self, profile: Profile) -> None:
        self.saved.append(profile)


@pytest.fixture
def window(tmp_path, monkeypatch):
    monkeypatch.setattr(gui, "ProfileStore", GuiStore)
    monkeypatch.setattr(
        gui, "ProfileLibrary", lambda: ProfileLibrary(tmp_path / "data" / "profiles")
    )
    monkeypatch.setattr(panel_module, "app_data_dir", lambda: tmp_path / "data")
    monkeypatch.setattr(
        "cfpicker.source_manager.app_data_dir", lambda: tmp_path / "data"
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
    except tkinter.TclError as exc:  # pragma: no cover - host dependent
        pytest.skip(f"Tk cannot start here: {exc}")
    instance.withdraw()
    try:
        yield instance
    finally:
        instance.destroy()


def test_the_profile_tab_and_active_label_are_present(window):
    assert window.profiles_panel is not None
    assert "legacy" in window.active_profile_var.get()
    assert window.profiles_panel.tree.get_children() == ()


def test_switching_reloads_profile_store_and_source_manager(window):
    library = window.library
    first = library.create("Work", Profile(api_base="https://work"))
    second = library.create("Home", Profile(api_base="https://home"))
    window.profiles_panel.refresh()

    window.switch_profile(first.profile_id, confirm=False)
    assert window.profile.api_base == "https://work"
    assert window.var_api.get() == "https://work"
    assert window.sources_panel.manager is not None
    assert (
        source_root_for_profile(window.profile)
        == library.root / first.profile_id
    )

    window.sources_panel.ensure_managers()
    window.sources_panel.manager.add_provider(
        {
            "title": "Work only",
            "type": "url",
            "url": "https://example.test/work.txt",
            "min_prefixes": 1,
        }
    )
    assert "Work only" in [
        spec.title for spec in window.sources_panel.manager.config().sources
    ]

    window.switch_profile(second.profile_id, confirm=False)
    assert window.profile.api_base == "https://home"
    window.sources_panel.activate()
    assert "Work only" not in [
        spec.title for spec in window.sources_panel.manager.config().sources
    ]

    window.switch_profile(first.profile_id, confirm=False)
    window.sources_panel.activate()
    assert "Work only" in [
        spec.title for spec in window.sources_panel.manager.config().sources
    ]
    assert window.library.active_id() == first.profile_id


def test_a_late_scan_event_from_the_old_profile_is_ignored(window):
    library = window.library
    first = library.create("A", Profile())
    second = library.create("B", Profile())
    window.switch_profile(first.profile_id, confirm=False)
    late = {
        "event": "stage1_progress",
        "_profile_id": first.profile_id,
        "tested": 10,
        "found": 9,
        "elapsed_s": 1.0,
    }
    window.switch_profile(second.profile_id, confirm=False)
    window._handle_event(late)
    assert window._stats["stage1"] == 0
    assert "Stage 1: 0" in window.stats_var.get()


def test_a_live_worker_blocks_switching(window):
    library = window.library
    first = library.create("A", Profile())
    second = library.create("B", Profile())
    window.switch_profile(first.profile_id, confirm=False)

    class LiveWorker:
        def is_alive(self) -> bool:
            return True

    window.worker = LiveWorker()  # type: ignore[assignment]
    with pytest.raises(RuntimeError, match="сканирования"):
        window.switch_profile(second.profile_id, confirm=False)
    assert window.library.active_id() == first.profile_id


def test_a_busy_source_panel_blocks_switching(window):
    library = window.library
    first = library.create("A", Profile())
    second = library.create("B", Profile())
    window.switch_profile(first.profile_id, confirm=False)
    window.sources_panel.busy = True
    with pytest.raises(RuntimeError, match="источниками"):
        window.switch_profile(second.profile_id, confirm=False)
    assert window.library.active_id() == first.profile_id


def test_resize_long_names_and_many_providers_do_not_break_the_layout(window):
    library = window.library
    long_name = "Профиль " + "x" * 70
    profile = library.create(long_name, Profile())
    window.switch_profile(profile.profile_id, confirm=False)
    window.geometry("900x600")
    window.update_idletasks()
    window.geometry("1600x1000")
    window.update_idletasks()
    window.geometry("900x600")
    window.update_idletasks()
    window.profiles_panel.refresh()
    assert window.profiles_panel.tree.exists(profile.profile_id)

    manager = window.sources_panel.manager
    for index in range(25):
        manager.add_provider(
            {
                "title": f"Very long provider title number {index} " + "y" * 40,
                "type": "url",
                "url": f"https://example.test/{index}.txt",
                "min_prefixes": 1,
            }
        )
    window.sources_panel.refresh()
    window.update_idletasks()
    assert len(window.sources_panel.tree.get_children()) >= 25
    window.sources_panel.status.set("Ошибка: " + "z" * 500)
    window.update_idletasks()


def test_selected_source_export_contains_only_the_selection(window, tmp_path):
    library = window.library
    profile = library.create("A", Profile())
    window.switch_profile(profile.profile_id, confirm=False)
    window.sources_panel.activate()
    manager = window.sources_panel.manager
    manager.add_provider(
        {
            "title": "One",
            "type": "url",
            "url": "https://example.test/one.txt",
            "min_prefixes": 1,
        }
    )
    manager.add_provider(
        {
            "title": "Two",
            "type": "url",
            "url": "https://example.test/two.txt",
            "min_prefixes": 1,
        }
    )
    one_id = next(
        spec.id for spec in manager.config().sources if spec.title == "One"
    )
    target = tmp_path / "selected.json"
    window.sources_panel.export_config_to(target, selected=[one_id])
    document = json.loads(target.read_text(encoding="utf-8"))
    assert [item["title"] for item in document["providers"]] == ["One"]
    assert "api_token" not in json.dumps(document)
