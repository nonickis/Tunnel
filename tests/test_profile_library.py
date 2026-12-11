"""Multiple profiles: isolation, copy, rename, delete, export/import."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cfpicker.config import Profile
from cfpicker.profile_library import ProfileLibrary, ProfileLibraryError
from cfpicker.sources.registry import SourcesConfig
from cfpicker.sources.spec import SourceSpec


def with_sources(provider_id: str, title: str) -> Profile:
    profile = Profile(api_token="secret", vless_uuid="11111111-2222-3333-4444-555555555555")
    spec = SourceSpec(
        id=provider_id,
        type="url",
        title=title,
        url=f"https://example.com/{provider_id}.txt",
        min_prefixes=1,
    )
    profile.sources.set_config(
        SourcesConfig(mode="single", active_ids=(provider_id,), sources=(spec,))
    )
    return profile


def test_create_profiles_isolated_ids_and_provider_configs(tmp_path):
    library = ProfileLibrary(tmp_path / "profiles")
    first = library.create("Work", with_sources("work", "Work source"))
    second = library.create("Home", with_sources("home", "Home source"))
    assert first.profile_id and second.profile_id
    assert first.profile_id != second.profile_id
    assert first.sources.config != second.sources.config
    assert library.load(first.profile_id).sources.config == first.sources.config
    assert library.load(second.profile_id).sources.config == second.sources.config


def test_duplicate_copies_settings_but_not_identity_or_secrets(tmp_path):
    library = ProfileLibrary(tmp_path / "profiles")
    source = library.create("Original", with_sources("orig", "Original"))
    copy = library.duplicate(source.profile_id, "Copy")
    assert copy.profile_id != source.profile_id
    assert copy.sources.config == source.sources.config
    assert copy.api_token == ""
    assert copy.vless_uuid == ""
    copy.sources.config["sources"][0]["ttl_hours"] = 3
    library.save(copy.profile_id, copy)
    assert library.load(source.profile_id).sources.config != copy.sources.config


def test_a_new_empty_profile_gets_its_own_default_source_configuration(tmp_path):
    library = ProfileLibrary(tmp_path / "profiles")
    profile = library.create("Fresh", None)
    assert profile.sources.is_configured() is True
    assert profile.sources.config is not None
    assert profile.sources.config["sources"][0]["id"] == "drunkleen"
    assert profile.profile_id


def test_duplicate_copies_provider_store_into_an_independent_directory(tmp_path):
    library = ProfileLibrary(tmp_path / "profiles")
    source = library.create("Original", with_sources("orig", "Original"))
    store = tmp_path / "profiles" / source.profile_id / "sources" / "providers"
    store.mkdir(parents=True)
    (store / "active.txt").write_text("10.0.0.0/24\n", encoding="utf-8")
    copy = library.duplicate(source.profile_id, "Copy")
    copied = (
        tmp_path
        / "profiles"
        / copy.profile_id
        / "sources"
        / "providers"
        / "active.txt"
    )
    assert copied.read_text(encoding="utf-8") == "10.0.0.0/24\n"
    copied.write_text("10.1.0.0/24\n", encoding="utf-8")
    original = tmp_path / "profiles" / source.profile_id / "sources" / "providers" / "active.txt"
    assert original.read_text(encoding="utf-8") == "10.0.0.0/24\n"


def test_rename_and_duplicate_names(tmp_path):
    library = ProfileLibrary(tmp_path / "profiles")
    first = library.create("Work", Profile())
    library.rename(first.profile_id, "Office")
    assert [item["name"] for item in library.list()] == ["Office"]
    with pytest.raises(ProfileLibraryError):
        library.create("office", Profile())
    with pytest.raises(ProfileLibraryError):
        library.create("", Profile())


def test_delete_archives_the_profile_and_restores_it(tmp_path):
    library = ProfileLibrary(tmp_path / "profiles")
    first = library.create("First", Profile())
    second = library.create("Second", Profile())
    library.set_active(first.profile_id)
    with pytest.raises(ProfileLibraryError):
        library.delete(first.profile_id)
    library.set_active(second.profile_id)
    library.delete(first.profile_id)
    assert [item["id"] for item in library.list()] == [second.profile_id]
    assert library.active_id() == second.profile_id
    archived = library.list_trash()
    assert len(archived) == 1 and archived[0]["name"] == "First"
    restored = library.restore(archived[0]["trash_id"])
    assert restored.profile_id == first.profile_id
    assert sorted(item["name"] for item in library.list()) == ["First", "Second"]
    assert library.list_trash() == []
    with pytest.raises(ProfileLibraryError):
        library.restore(archived[0]["trash_id"])


def test_switching_active_profile(tmp_path):
    library = ProfileLibrary(tmp_path / "profiles")
    first = library.create("A", Profile(api_base="https://a"))
    second = library.create("B", Profile(api_base="https://b"))
    library.set_active(second.profile_id)
    assert library.active().api_base == "https://b"
    library.set_active(first.profile_id)
    assert library.active().api_base == "https://a"


def test_export_has_no_secrets_and_import_creates_a_new_profile(tmp_path):
    library = ProfileLibrary(tmp_path / "profiles")
    original = library.create("Original", with_sources("orig", "Original"))
    document = library.export_profile(original.profile_id)
    text = json.dumps(document)
    assert "secret" not in text
    assert "api_token" not in document
    assert "vless_uuid" not in document
    assert "secrets" not in document
    assert "profile_id" not in document

    imported = library.import_profile(document, "Imported", activate=True)
    assert imported.profile_id != original.profile_id
    assert imported.api_token == ""
    assert library.active_id() == imported.profile_id
    assert imported.sources.config == original.sources.config


def test_import_rejects_secret_fields(tmp_path):
    library = ProfileLibrary(tmp_path / "profiles")
    library.create("Base", Profile())
    with pytest.raises(ProfileLibraryError):
        library.import_profile({"api_base": "https://x", "api_token": "x"}, "Leak")
    with pytest.raises(ProfileLibraryError):
        library.import_profile({"api_base": "https://x", "secrets": {}}, "Leak")
    with pytest.raises(ProfileLibraryError):
        library.import_profile(
            {"api_base": "https://x", "sources": {"config": {"api_token": "x"}}},
            "Nested leak",
        )


def test_export_and_import_files(tmp_path):
    library = ProfileLibrary(tmp_path / "profiles")
    profile = library.create("File", Profile())
    target = library.export_file(profile.profile_id, tmp_path / "out" / "profile.json")
    assert target.is_file()
    imported = library.import_file(target, "From file")
    assert imported.api_base == profile.api_base


def test_switch_to_a_corrupt_profile_keeps_the_current_one_active(tmp_path):
    library = ProfileLibrary(tmp_path / "profiles")
    first = library.create("Good", Profile())
    second = library.create("Broken", Profile())
    library.switch(first.profile_id)
    (tmp_path / "profiles" / f"{second.profile_id}.json").write_text(
        "{broken", encoding="utf-8"
    )
    with pytest.raises(ProfileLibraryError, match="cannot activate"):
        library.switch(second.profile_id)
    assert library.active_id() == first.profile_id
    assert library.active().profile_id == first.profile_id


def test_validate_rejects_a_foreign_profile_id_and_a_newer_schema(tmp_path):
    library = ProfileLibrary(tmp_path / "profiles")
    profile = library.create("Base", Profile())
    path = tmp_path / "profiles" / f"{profile.profile_id}.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["profile_id"] = "someone-else"
    path.write_text(json.dumps(data), encoding="utf-8")
    assert any("does not match" in item for item in library.validate(profile.profile_id))

    data["profile_id"] = profile.profile_id
    data["schema_version"] = 99
    path.write_text(json.dumps(data), encoding="utf-8")
    assert any("newer" in item for item in library.validate(profile.profile_id))


def test_schema_migration_only_changes_the_stamp(tmp_path):
    library = ProfileLibrary(tmp_path / "profiles")
    profile = library.create("Old schema", Profile(api_base="https://old"))
    path = tmp_path / "profiles" / f"{profile.profile_id}.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data.pop("schema_version", None)
    path.write_text(json.dumps(data), encoding="utf-8")
    migrated = library.migrate(profile.profile_id)
    assert migrated.schema_version == 1
    assert migrated.api_base == "https://old"
    assert json.loads(path.read_text(encoding="utf-8"))["schema_version"] == 1


def test_legacy_migration_does_not_modify_the_legacy_file(tmp_path):
    from cfpicker.profiles import ProfileStore

    legacy = ProfileStore(tmp_path / "legacy" / "profile.json", tmp_path / "legacy" / "secrets.enc")
    legacy.save(Profile(api_base="https://legacy"))
    before = legacy.config_path.read_bytes()
    library = ProfileLibrary(tmp_path / "profiles")
    created = library.migrate_legacy(legacy, activate=True)
    assert legacy.config_path.read_bytes() == before
    assert created.api_base == "https://legacy"
    assert library.active_id() == created.profile_id


def test_old_profile_without_sources_loads_into_a_library_profile(tmp_path):
    library = ProfileLibrary(tmp_path / "profiles")
    legacy = Profile.from_dict({"api_base": "https://legacy", "stage1": {"max_ips": 7}})
    created = library.create("Legacy", legacy)
    loaded = library.load(created.profile_id)
    assert loaded.api_base == "https://legacy"
    assert loaded.stage1.max_ips == 7
    assert loaded.sources.is_configured() is False
    assert loaded.profile_id == created.profile_id
