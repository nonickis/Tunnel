"""Provider Management Core: validation, atomic CRUD, ordering, profiles."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cfpicker.config import Profile, SourcesSection
from cfpicker.source_history import SourceHistory
from cfpicker.source_manager import (
    ConcurrentSourceChange,
    FileSourceRepository,
    ProfileSourceRepository,
    SourceManager,
    SourceManagerError,
    SourceValidationError,
)
from cfpicker.sources.registry import SourcesConfig, save_specs
from cfpicker.sources.spec import SourceSpec


def spec(source_id: str, *, enabled: bool = True, priority: int = 0, title: str = "") -> SourceSpec:
    return SourceSpec(
        id=source_id,
        type="url",
        title=title or source_id.title(),
        url=f"https://example.com/{source_id}.txt",
        enabled=enabled,
        priority=priority,
        min_prefixes=2,
        ttl_hours=24,
    )


def make_manager(tmp_path: Path, *, mode: str = "merge", history=None):
    config = SourcesConfig(
        mode=mode,
        active_ids=("alpha",) if mode == "single" else ("alpha", "beta"),
        sources=(spec("alpha", priority=10), spec("beta", priority=20)),
    )
    path = tmp_path / "sources" / "sources.json"
    save_specs(path, config)
    return SourceManager(
        FileSourceRepository(path),
        root=tmp_path,
        history=history,
    ), path


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def test_add_persists_and_generates_id_and_priority(tmp_path):
    manager, path = make_manager(tmp_path)
    added = manager.add_provider(
        {"title": "Gamma Source", "url": "https://example.com/g.txt", "type": "url"}
    )
    assert added.id == "gamma-source"
    assert added.priority == 30
    document = read_json(path)
    assert [item["id"] for item in document["sources"]] == ["alpha", "beta", "gamma-source"]
    assert "gamma-source" in document["active_ids"]  # merge mode activates it

    reloaded = SourceManager(FileSourceRepository(path), root=tmp_path)
    assert reloaded.get_view("gamma-source").name == "Gamma Source"


def test_duplicate_id_is_rejected_and_file_is_untouched(tmp_path):
    manager, path = make_manager(tmp_path)
    before = path.read_bytes()
    with pytest.raises(SourceValidationError) as error:
        manager.add_provider(
            {"id": "alpha", "title": "Copy", "url": "https://example.com/c.txt", "type": "url"}
        )
    assert error.value.issues[0]["field"] == "id"
    assert path.read_bytes() == before


@pytest.mark.parametrize(
    "payload, field",
    [
        ({"title": "Bad", "url": "http://insecure/x", "type": "url"}, "url"),
        ({"title": "Bad", "url": "https://example.com/x", "type": "url", "ttl_hours": -1}, "ttl_hours"),
        ({"title": "Bad", "url": "https://example.com/x", "type": "url", "ttl_hours": 0}, "ttl_hours"),
        ({"title": "Bad", "url": "https://example.com/x", "type": "url", "timeout": -2}, "timeout"),
        ({"title": "Bad", "url": "https://example.com/x", "type": "url", "min_prefixes": -3}, "min_prefixes"),
        ({"title": "Bad", "url": "https://example.com/x", "type": "url", "priority": -1}, "priority"),
        ({"id": "Bad ID", "title": "Bad", "url": "https://example.com/x", "type": "url"}, "id"),
    ],
)
def test_invalid_fields_are_reported_without_writing(tmp_path, payload, field):
    manager, path = make_manager(tmp_path)
    before = path.read_bytes()
    issues = manager.validate_provider(payload)
    assert any(issue["field"] == field for issue in issues), issues
    with pytest.raises(SourceValidationError):
        manager.add_provider(payload)
    assert path.read_bytes() == before


def test_update_keeps_id_and_rejects_id_change(tmp_path):
    manager, _ = make_manager(tmp_path)
    updated = manager.update_provider(
        "beta", {"title": "Beta 2", "ttl_hours": 6, "timeout": 5}
    )
    assert updated.id == "beta"
    assert updated.title == "Beta 2"
    assert updated.ttl_hours == 6
    assert updated.timeout == 5
    with pytest.raises(SourceValidationError):
        manager.update_provider("beta", {"id": "other", "title": "x"})


def test_disabling_the_active_single_provider_switches_to_an_enabled_one(tmp_path):
    manager, path = make_manager(tmp_path, mode="single")
    manager.set_enabled("alpha", False)
    document = read_json(path)
    assert document["active_ids"] == ["beta"]
    assert manager.get_view("alpha").health == "disabled"


def test_disabling_the_last_enabled_provider_is_refused(tmp_path):
    manager, path = make_manager(tmp_path, mode="single")
    manager.set_enabled("beta", False)
    before = path.read_bytes()
    with pytest.raises(SourceManagerError):
        manager.set_enabled("alpha", False)
    assert path.read_bytes() == before


def test_reorder_updates_priorities_and_active_order(tmp_path):
    manager, path = make_manager(tmp_path)
    manager.reorder(["beta", "alpha"])
    document = read_json(path)
    assert [item["id"] for item in document["sources"]] == ["beta", "alpha"]
    assert [item["priority"] for item in document["sources"]] == [10, 20]
    assert document["active_ids"] == ["beta", "alpha"]
    with pytest.raises(SourceManagerError):
        manager.reorder(["alpha"])


def test_modes_are_explicit_and_merge_uses_only_enabled(tmp_path):
    manager, path = make_manager(tmp_path)
    manager.set_enabled("beta", False)
    config = manager.set_mode("merge")
    assert config.active_ids == ("alpha",)
    manager.set_enabled("beta", True)
    assert manager.config().active_ids == ("alpha", "beta")
    manager.set_mode("single", "beta")
    assert read_json(path)["mode"] == "single"
    assert read_json(path)["active_ids"] == ["beta"]
    with pytest.raises(SourceManagerError):
        manager.set_mode("single", "missing")
    manager.set_enabled("beta", False)
    assert manager.set_mode("merge").active_ids == ("alpha",)


def test_delete_keeps_the_provider_store_and_history(tmp_path):
    manager, path = make_manager(tmp_path)
    store = tmp_path / "sources" / "alpha"
    store.mkdir(parents=True)
    (store / "active.txt").write_text("10.0.0.0/24\n", encoding="utf-8")
    manager.delete_provider("beta")
    assert not any(item["id"] == "beta" for item in read_json(path)["sources"])
    assert (store / "active.txt").is_file()  # not deleted with the provider
    with pytest.raises(SourceManagerError):
        manager.delete_provider("alpha")  # last provider stays


def test_a_failed_atomic_write_leaves_the_old_file_intact(tmp_path, monkeypatch):
    manager, path = make_manager(tmp_path)
    before = path.read_bytes()

    def fail(*_args, **_kwargs):
        raise OSError("disk full")

    monkeypatch.setattr("cfpicker.source_manager.os.replace", fail)
    with pytest.raises(OSError):
        manager.add_provider(
            {"title": "New", "url": "https://example.com/n.txt", "type": "url"}
        )
    assert path.read_bytes() == before


def test_unknown_compatible_fields_survive_an_update(tmp_path):
    manager, path = make_manager(tmp_path)
    document = read_json(path)
    document["comment"] = "keep me"
    document["sources"][0]["note"] = "provider note"
    path.write_text(json.dumps(document), encoding="utf-8")

    manager = SourceManager(FileSourceRepository(path), root=tmp_path)
    manager.update_provider("alpha", {"ttl_hours": 12})
    written = read_json(path)
    assert written["comment"] == "keep me"
    assert written["sources"][0]["note"] == "provider note"


def test_external_config_change_is_detected(tmp_path):
    repository = FileSourceRepository(tmp_path / "sources" / "sources.json")
    config = repository.load()
    save_specs(repository.path, config)  # simulate another writer
    with pytest.raises(ConcurrentSourceChange):
        repository.save(config)


def test_two_profiles_do_not_share_source_configuration(tmp_path):
    first = Profile()
    second = Profile()
    first_store = tmp_path / "profiles" / "first"
    second_store = tmp_path / "profiles" / "second"

    def save_first():
        pass

    def save_second():
        pass

    first_manager = SourceManager(
        ProfileSourceRepository(first, save_first, fallback=None),
        root=first_store,
    )
    second_manager = SourceManager(
        ProfileSourceRepository(second, save_second, fallback=None),
        root=second_store,
    )
    first_manager.add_provider(
        {"title": "First Only", "url": "https://example.com/f.txt", "type": "url"}
    )
    second_manager.add_provider(
        {"title": "Second Only", "url": "https://example.com/s.txt", "type": "url"}
    )
    assert [view.id for view in first_manager.list_views()] == ["drunkleen", "first-only"]
    assert [view.id for view in second_manager.list_views()] == ["drunkleen", "second-only"]
    assert first.sources.config != second.sources.config


def test_unknown_fields_in_the_config_do_not_break_loading(tmp_path):
    path = tmp_path / "sources" / "sources.json"
    path.parent.mkdir(parents=True)
    path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "mode": "single",
                "active_ids": ["alpha"],
                "future_setting": {"x": 1},
                "sources": [
                    {
                        "id": "alpha",
                        "type": "url",
                        "title": "Alpha",
                        "url": "https://example.com/a.txt",
                        "future_provider_field": True,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    manager = SourceManager(FileSourceRepository(path), root=tmp_path)
    assert manager.get_view("alpha").spec.url == "https://example.com/a.txt"
    manager.update_provider("alpha", {"ttl_hours": 8})
    written = read_json(path)
    assert written["future_setting"] == {"x": 1}
    assert written["sources"][0]["future_provider_field"] is True


def test_a_failed_profile_save_rolls_back_the_in_memory_configuration(tmp_path):
    profile = Profile()

    def broken_save():
        raise OSError("profile is read-only")

    manager = SourceManager(
        ProfileSourceRepository(profile, broken_save, fallback=None), root=tmp_path
    )
    with pytest.raises(OSError):
        manager.add_provider(
            {"title": "Lost", "url": "https://example.com/l.txt", "type": "url"}
        )
    assert profile.sources.is_configured() is False
    assert profile.sources.error is None


def test_history_is_written_and_reloaded(tmp_path):
    history = SourceHistory(tmp_path / "history.jsonl")
    manager, _ = make_manager(tmp_path, history=history)
    manager.add_provider(
        {"title": "History", "url": "https://example.com/h.txt", "type": "url"}
    )
    manager.set_enabled("alpha", False)
    manager.delete_provider("beta")
    entries = SourceHistory(tmp_path / "history.jsonl").entries()
    assert [entry["action"] for entry in entries] == [
        "provider_added",
        "provider_disabled",
        "provider_deleted",
    ]
    assert all(entry.get("ts") for entry in entries)


def test_sources_section_roundtrip_and_invalid_section_keeps_profile(tmp_path):
    profile = Profile()
    manager = SourceManager(
        ProfileSourceRepository(profile, None, fallback=None), root=tmp_path
    )
    manager.set_mode("merge")
    config = manager.config()
    assert profile.sources.is_configured()
    assert SourcesSection.from_dict(profile.sources.to_dict()).sources_config() == config

    broken = SourcesSection.from_dict({"config": {"sources": []}})
    assert broken.error
    with pytest.raises(Exception):
        broken.sources_config()
    restored = Profile.from_dict({"api_base": "https://x", "sources": {"config": {"sources": []}}})
    assert restored.api_base == "https://x"
    assert restored.sources.error
