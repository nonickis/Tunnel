"""sources.json registry: defaults, validation, round-trip, atomic save."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cfpicker import sources
from cfpicker.source_db import MIN_PREFIXES, SOURCE_URL, TTL_HOURS
from cfpicker.sources import (
    SCHEMA_VERSION,
    SourceConfigError,
    SourcesConfig,
    default_config,
    load_specs,
    save_specs,
)


def write_config(path: Path, document: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def base_document() -> dict:
    return default_config().to_dict()


def test_default_configuration_matches_current_drunkleen():
    config = default_config()
    assert config.mode == "single"
    assert config.active_ids == ("drunkleen",)
    assert len(config.sources) == 1
    spec = config.sources[0]
    assert spec.id == "drunkleen"
    assert spec.type == "url"
    assert spec.enabled is True
    assert spec.url == SOURCE_URL
    assert spec.ttl_hours == float(TTL_HOURS) == 24.0
    assert spec.min_prefixes == MIN_PREFIXES == 100
    assert spec.bundled == "drunkleen_ipv4.txt"
    assert config.schema_version == SCHEMA_VERSION == 1


def test_default_config_only_has_enabled_drunkleen():
    config = default_config()
    assert [spec.id for spec in config.enabled_sources()] == ["drunkleen"]
    assert list(config.active_sources()) == list(config.sources)


def test_missing_file_returns_defaults_and_creates_nothing(tmp_path):
    target = tmp_path / "sources" / "sources.json"
    config = load_specs(target)
    assert config == default_config()
    assert not target.exists()
    assert not target.parent.exists()


def test_roundtrip_save_and_load(tmp_path):
    target = tmp_path / "sources.json"
    config = SourcesConfig(
        mode="merge",
        active_ids=("drunkleen", "file:lab"),
        sources=(
            default_config().sources[0],
            sources.SourceSpec(
                id="file:lab",
                type="file",
                title="Lab",
                enabled=True,
                path=str(tmp_path / "lab.txt"),
                ttl_hours=1,
                min_prefixes=1,
                priority=10,
            ),
        ),
    )
    saved = save_specs(target, config)
    assert saved == target
    assert load_specs(target) == config
    assert load_specs(str(target)) == config

    document = json.loads(target.read_text(encoding="utf-8"))
    assert document["schema_version"] == 1
    assert document["mode"] == "merge"
    assert document["active_ids"] == ["drunkleen", "file:lab"]
    assert [item["id"] for item in document["sources"]] == ["drunkleen", "file:lab"]


def test_corrupt_json_raises(tmp_path):
    target = write_config(tmp_path / "sources.json", {})
    target.write_text("{not json", encoding="utf-8")
    with pytest.raises(SourceConfigError):
        load_specs(target)


def test_non_object_json_raises(tmp_path):
    target = tmp_path / "sources.json"
    target.write_text("[1, 2, 3]", encoding="utf-8")
    with pytest.raises(SourceConfigError):
        load_specs(target)


@pytest.mark.parametrize("version", [0, 2, "1", None, True, 1.5])
def test_invalid_schema_version_raises(tmp_path, version):
    document = base_document()
    document["schema_version"] = version
    with pytest.raises(SourceConfigError):
        load_specs(write_config(tmp_path / "sources.json", document))


@pytest.mark.parametrize("mode", ["merged", "", None, 1])
def test_invalid_mode_raises(tmp_path, mode):
    document = base_document()
    document["mode"] = mode
    with pytest.raises(SourceConfigError):
        load_specs(write_config(tmp_path / "sources.json", document))


def test_duplicate_ids_raise(tmp_path):
    document = base_document()
    document["sources"].append(dict(document["sources"][0]))
    with pytest.raises(SourceConfigError) as exc:
        load_specs(write_config(tmp_path / "sources.json", document))
    assert "duplicate source id" in str(exc.value)


def test_unknown_top_level_field_raises(tmp_path):
    document = base_document()
    document["api_token"] = "cfc_secret"
    with pytest.raises(SourceConfigError) as exc:
        load_specs(write_config(tmp_path / "sources.json", document))
    assert "unknown config field" in str(exc.value)


def test_unknown_source_field_is_reported_with_index(tmp_path):
    document = base_document()
    document["sources"][0]["enabled_by_default"] = True
    with pytest.raises(SourceConfigError) as exc:
        load_specs(write_config(tmp_path / "sources.json", document))
    assert "sources[0]" in str(exc.value)


def test_active_ids_must_exist(tmp_path):
    document = base_document()
    document["active_ids"] = ["missing"]
    with pytest.raises(SourceConfigError):
        load_specs(write_config(tmp_path / "sources.json", document))


def test_duplicate_active_ids_raise():
    config = default_config()
    with pytest.raises(SourceConfigError):
        SourcesConfig(mode="single", active_ids=("drunkleen", "drunkleen"), sources=config.sources)


def test_single_mode_requires_exactly_one_active_id():
    conffig = default_config()
    with pytest.raises(SourceConfigError):
        SourcesConfig(mode="single", active_ids=("drunkleen", "file:lab"), sources=conffig.sources)


def test_merge_mode_accepts_several_active_ids(tmp_path):
    drunkleen = default_config().sources[0]
    second = sources.SourceSpec(id="file:lab", type="file", path=str(tmp_path / "lab.txt"))
    config = SourcesConfig(mode="merge", active_ids=("drunkleen", "file:lab"), sources=(drunkleen, second))
    assert [spec.id for spec in config.active_sources()] == ["drunkleen", "file:lab"]


def test_disabled_source_cannot_be_active(tmp_path):
    drunkleen = default_config().sources[0]
    disabled = sources.SourceSpec(
        id="file:off", type="file", path=str(tmp_path / "off.txt"), enabled=False
    )
    with pytest.raises(SourceConfigError) as exc:
        SourcesConfig(mode="merge", active_ids=("drunkleen", "file:off"), sources=(drunkleen, disabled))
    assert "disabled" in str(exc.value)

    inactive = SourcesConfig(
        mode="single", active_ids=("drunkleen",), sources=(drunkleen, disabled)
    )
    assert [spec.id for spec in inactive.enabled_sources()] == ["drunkleen"]


def test_empty_sources_raise():
    with pytest.raises(SourceConfigError):
        SourcesConfig(mode="single", active_ids=("x",), sources=())


def test_active_ids_must_be_a_list(tmp_path):
    document = base_document()
    document["active_ids"] = "drunkleen"
    with pytest.raises(SourceConfigError):
        load_specs(write_config(tmp_path / "sources.json", document))


def test_save_validates_dict_input(tmp_path):
    target = tmp_path / "sources.json"
    document = base_document()
    document["sources"][0]["url"] = "http://example.test/list.txt"
    with pytest.raises(ValueError):
        save_specs(target, document)
    assert not target.exists()


def test_failed_replace_keeps_the_old_file(tmp_path, monkeypatch):
    target = write_config(tmp_path / "sources.json", base_document())
    before = target.read_bytes()

    def boom(src, dst):
        raise OSError("disk full")

    monkeypatch.setattr(sources.registry.os, "replace", boom)
    with pytest.raises(OSError):
        save_specs(target, default_config())

    assert target.read_bytes() == before
    leftovers = [p.name for p in target.parent.iterdir() if p.name != target.name]
    assert leftovers == []


def test_saved_file_has_no_secrets(tmp_path):
    target = tmp_path / "sources.json"
    save_specs(target, default_config())
    text = target.read_text(encoding="utf-8").lower()
    assert "token" not in text
    assert "secret" not in text
    assert "password" not in text


def test_default_path_is_per_machine_and_outside_install(monkeypatch, tmp_path):
    from cfpicker import paths as paths_module

    monkeypatch.setattr(paths_module.sys, "platform", "linux")
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    path = sources.default_path()
    assert path == tmp_path / "xdg" / "CloudflarePicker" / "sources" / "sources.json"
    assert "_MEIPASS" not in str(path)
    assert not path.exists()


def test_backward_compatible_drunkleen_paths_untouched(tmp_path):
    """Writing sources.json must not move or create the existing DrunkLeen base."""
    from cfpicker.source_db import get_source_paths

    managed = get_source_paths(root=tmp_path / "appdata", bundled=tmp_path / "b.txt")
    save_specs(tmp_path / "sources" / "sources.json", default_config())
    assert managed.active == (
        tmp_path / "appdata" / "sources" / "drunkleen" / "drunkleen_ipv4.txt"
    )
    assert managed.backup.name == "drunkleen_ipv4.txt.bak"
    assert not managed.active.exists()
    assert not managed.directory.exists()
