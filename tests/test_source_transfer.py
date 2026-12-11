"""Import/export documents: validation, preview, atomicity, no secrets."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cfpicker.source_manager import FileSourceRepository, SourceManager
from cfpicker.source_transfer import (
    DOCUMENT_KIND,
    DOCUMENT_VERSION,
    MAX_IMPORT_BYTES,
    TransferError,
    apply_import,
    export_document,
    loads,
    preview_import,
    read_import,
    validate_document,
    write_export,
)
from cfpicker.sources.registry import SourcesConfig, save_specs
from cfpicker.sources.spec import SourceSpec


def spec(source_id: str, *, enabled: bool = True) -> SourceSpec:
    return SourceSpec(
        id=source_id,
        type="url",
        title=source_id.title(),
        url=f"https://example.com/{source_id}.txt",
        enabled=enabled,
        min_prefixes=1,
    )


def config(*specs: SourceSpec, mode: str = "merge") -> SourcesConfig:
    return SourcesConfig(
        mode=mode,
        active_ids=tuple(item.id for item in specs if item.enabled),
        sources=tuple(specs),
    )


def document(*specs: SourceSpec, mode: str = "merge") -> dict:
    return {
        "kind": DOCUMENT_KIND,
        "schema_version": DOCUMENT_VERSION,
        "providers": [item.to_dict() for item in specs],
        "strategy": {
            "mode": mode,
            "active_ids": [item.id for item in specs if item.enabled],
        },
    }


def make_manager(tmp_path: Path) -> tuple[SourceManager, Path]:
    path = tmp_path / "sources" / "sources.json"
    save_specs(path, config(spec("alpha"), spec("beta")))
    return SourceManager(FileSourceRepository(path), root=tmp_path), path


def test_export_contains_only_provider_configuration_and_strategy():
    exported = export_document(
        config(spec("alpha"), spec("beta")),
        profile_name="work",
    )
    assert exported["kind"] == DOCUMENT_KIND
    assert [item["id"] for item in exported["providers"]] == ["alpha", "beta"]
    assert exported["strategy"]["mode"] == "merge"
    text = json.dumps(exported)
    for forbidden in ("api_token", "subscription_token", "vless_uuid", "subscription_url", "secrets"):
        assert forbidden not in text


def test_export_selected_providers_only():
    exported = export_document(config(spec("alpha"), spec("beta")), selected=["beta"])
    assert [item["id"] for item in exported["providers"]] == ["beta"]
    with pytest.raises(TransferError):
        export_document(config(spec("alpha")), selected=["missing"])


def test_merge_preview_reports_added_updated_unchanged():
    current = config(spec("alpha"), spec("beta"))
    incoming = document(spec("beta"), spec("gamma"))
    preview = preview_import(current, incoming, mode="merge")
    assert preview.added == ("gamma",)
    assert preview.updated == ()
    assert preview.unchanged == ("beta",)
    assert preview.removed == ()


def test_replace_preview_reports_removed_providers():
    current = config(spec("alpha"), spec("beta"))
    preview = preview_import(current, document(spec("alpha")), mode="replace")
    assert preview.removed == ("beta",)
    assert preview.added == ()


def test_apply_merge_builds_a_valid_configuration():
    current = config(spec("alpha"), spec("beta"))
    result = apply_import(current, document(spec("beta"), spec("gamma")), mode="merge")
    assert [item.id for item in result.sources] == ["alpha", "beta", "gamma"]
    assert set(result.active_ids) == {"alpha", "beta", "gamma"}


def test_apply_replace_replaces_the_provider_list():
    current = config(spec("alpha"), spec("beta"))
    result = apply_import(current, document(spec("gamma")), mode="replace")
    assert [item.id for item in result.sources] == ["gamma"]
    assert result.active_ids == ("gamma",)


@pytest.mark.parametrize(
    "mutate, message",
    [
        (lambda doc: doc.update(kind="other"), "kind"),
        (lambda doc: doc.update(schema_version=99), "schema_version"),
        (lambda doc: doc.update(providers=[]), "providers"),
        (lambda doc: doc["providers"].append(dict(doc["providers"][0])), "duplicate"),
        (lambda doc: doc["providers"][0].update(url="http://insecure/x"), "providers[0]"),
        (lambda doc: doc["providers"][0].update(id="Bad ID"), "providers[0]"),
        (lambda doc: doc["providers"][0].update(ttl_hours=-1), "providers[0]"),
        (lambda doc: doc["strategy"].update(active_ids=["missing"]), "active_ids"),
        (lambda doc: doc.update(api_token="secret"), "secret"),
    ],
)
def test_invalid_documents_are_rejected(mutate, message):
    doc = document(spec("alpha"))
    mutate(doc)
    with pytest.raises(TransferError) as error:
        validate_document(doc)
    assert message in str(error.value)


def test_version_is_strict():
    doc = document(spec("alpha"))
    assert doc["schema_version"] == DOCUMENT_VERSION
    doc["schema_version"] = True
    with pytest.raises(TransferError):
        validate_document(doc)


def test_oversized_documents_are_refused():
    text = "x" * (MAX_IMPORT_BYTES + 1)
    with pytest.raises(TransferError):
        loads(text)


def test_file_roundtrip_and_oversized_file(tmp_path):
    target = write_export(tmp_path / "export" / "sources.json", document(spec("alpha")))
    loaded = read_import(target)
    assert validate_document(loaded)[0][0].id == "alpha"

    huge = tmp_path / "huge.json"
    huge.write_bytes(b"x" * (MAX_IMPORT_BYTES + 1))
    with pytest.raises(TransferError):
        read_import(huge)


def test_manager_import_is_atomic_on_invalid_document(tmp_path):
    manager, path = make_manager(tmp_path)
    before = path.read_bytes()
    bad = document(spec("gamma"))
    bad["schema_version"] = 7
    with pytest.raises(TransferError):
        manager.apply_import(bad, mode="replace")
    assert path.read_bytes() == before


def test_manager_import_persists_merge(tmp_path):
    manager, path = make_manager(tmp_path)
    manager.apply_import(document(spec("gamma")), mode="merge")
    data = json.loads(path.read_text(encoding="utf-8"))
    assert [item["id"] for item in data["sources"]] == ["alpha", "beta", "gamma"]


def test_import_into_a_profile_does_not_touch_the_global_file(tmp_path):
    global_path = tmp_path / "sources" / "sources.json"
    save_specs(global_path, config(spec("global")))
    global_before = global_path.read_bytes()

    from cfpicker.config import Profile
    from cfpicker.source_manager import ProfileSourceRepository

    profile = Profile()
    manager = SourceManager(
        ProfileSourceRepository(profile, None, fallback=None), root=tmp_path / "profile"
    )
    manager.apply_import(document(spec("alpha")), mode="merge")
    assert global_path.read_bytes() == global_before
    assert [item.id for item in profile.sources.sources_config().sources] == [
        "drunkleen",
        "alpha",
    ]
