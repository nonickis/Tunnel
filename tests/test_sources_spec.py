"""SourceSpec validation: strict, never auto-correcting."""

from __future__ import annotations

import pytest

from cfpicker.sources import SourceSpec, SourceSpecError


def url_spec(**overrides) -> SourceSpec:
    values = dict(
        id="url:test",
        type="url",
        title="Test list",
        url="https://example.test/prefixes.txt",
        ttl_hours=24,
        min_prefixes=100,
        priority=100,
    )
    values.update(overrides)
    return SourceSpec(**values)


def test_valid_url_file_and_bundled_specs(tmp_path):
    url = url_spec()
    assert url.ttl_hours == 24.0
    assert url.priority == 100

    file_spec = SourceSpec(
        id="file:lab", type="file", title="Lab", path=str(tmp_path / "lab.txt"), min_prefixes=1
    )
    assert file_spec.path == str(tmp_path / "lab.txt")

    bundled = SourceSpec(id="bundled:cf", type="bundled", bundled="cloudflare_ipv4.txt")
    assert bundled.bundled == "cloudflare_ipv4.txt"


@pytest.mark.parametrize(
    "source_id",
    ["", "DRUNKLEEN", "with space", "..", "-leading", "a" * 65, "id/../etc", "id\n"],
)
def test_invalid_ids_are_rejected(source_id):
    with pytest.raises(SourceSpecError):
        url_spec(id=source_id)


@pytest.mark.parametrize("source_type", ["api", "http", "URL", "", None])
def test_unknown_types_are_rejected(source_type):
    with pytest.raises(SourceSpecError):
        url_spec(type=source_type)


def test_url_provider_requires_https():
    for url in ("http://example.test/list.txt", "ftp://example.test/list.txt", "example.test/list.txt"):
        with pytest.raises(SourceSpecError):
            url_spec(url=url)


def test_url_must_not_contain_credentials():
    with pytest.raises(SourceSpecError) as exc:
        url_spec(url="https://user:secret@example.test/list.txt")
    assert "credentials" in str(exc.value)


def test_url_must_not_contain_whitespace_or_fragment():
    with pytest.raises(SourceSpecError):
        url_spec(url="https://example.test/list .txt")
    with pytest.raises(SourceSpecError):
        url_spec(url="https://example.test/list.txt#part")


def test_file_provider_requires_absolute_path():
    with pytest.raises(SourceSpecError):
        SourceSpec(id="file:x", type="file", path="lists/lab.txt")
    with pytest.raises(SourceSpecError):
        SourceSpec(id="file:x", type="file", path="")


def test_path_traversal_is_rejected(tmp_path):
    with pytest.raises(SourceSpecError) as exc:
        SourceSpec(id="file:x", type="file", path=str(tmp_path / "lists" / ".." / "secret.txt"))
    assert "traversal" in str(exc.value)


def test_path_traversal_with_windows_separators_is_rejected():
    if __import__("os").name != "nt":
        pytest.skip("windows-style absolute paths are only meaningful on Windows")
    with pytest.raises(SourceSpecError):
        SourceSpec(id="file:x", type="file", path="C:\\lists\\..\\secret.txt")


@pytest.mark.parametrize("ttl", [0, -1, -0.5, "24", True, None])
def test_invalid_ttl_is_rejected(ttl):
    with pytest.raises(SourceSpecError):
        url_spec(ttl_hours=ttl)


@pytest.mark.parametrize("value", [-1, "10", True, 1.5, None])
def test_invalid_min_prefixes_is_rejected(value):
    with pytest.raises(SourceSpecError):
        url_spec(min_prefixes=value)


def test_zero_min_prefixes_is_allowed():
    assert url_spec(min_prefixes=0).min_prefixes == 0


@pytest.mark.parametrize("value", ["1", True, 1.5, None])
def test_invalid_priority_is_rejected(value):
    with pytest.raises(SourceSpecError):
        url_spec(priority=value)


def test_negative_priority_is_allowed():
    assert url_spec(priority=-10).priority == -10


def test_enabled_must_be_boolean():
    with pytest.raises(SourceSpecError):
        url_spec(enabled="true")


def test_mixing_url_and_path_is_rejected():
    with pytest.raises(SourceSpecError):
        url_spec(path="/tmp/list.txt")
    with pytest.raises(SourceSpecError):
        SourceSpec(
            id="file:x", type="file", path="/tmp/list.txt", url="https://example.test/x"
        )
    with pytest.raises(SourceSpecError):
        SourceSpec(id="bundled:x", type="bundled", bundled="x.txt", url="https://e.test/x")


def test_bundled_name_must_be_a_plain_file_name():
    with pytest.raises(SourceSpecError):
        SourceSpec(id="bundled:x", type="bundled", bundled="../secret.txt")
    with pytest.raises(SourceSpecError):
        SourceSpec(id="bundled:x", type="bundled")


def test_unknown_fields_are_rejected():
    data = url_spec().to_dict()
    data["api_token"] = "cfc_secret"
    with pytest.raises(SourceSpecError) as exc:
        SourceSpec.from_dict(data)
    assert "unknown source field" in str(exc.value)
    assert "api_token" in str(exc.value)


def test_missing_required_fields_are_rejected():
    for missing in ("id", "type"):
        data = url_spec().to_dict()
        del data[missing]
        with pytest.raises(SourceSpecError):
            SourceSpec.from_dict(data)


def test_roundtrip_through_dict():
    spec = url_spec()
    assert SourceSpec.from_dict(spec.to_dict()) == spec


def test_type_is_case_sensitive():
    with pytest.raises(SourceSpecError):
        url_spec(type="Url")
