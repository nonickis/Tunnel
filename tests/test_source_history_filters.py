"""Source history: SHA-256 integrity, filtering and damaged journals."""

from __future__ import annotations

import json

from cfpicker.source_history import (
    PROVIDER_ADDED,
    UPDATE_FAILED,
    UPDATE_SUCCEEDED,
    SourceHistory,
)


def history(tmp_path, *, max_entries: int = 1000) -> SourceHistory:
    return SourceHistory(tmp_path / "history.jsonl", max_entries=max_entries)


def test_a_full_sha256_is_preserved_not_scrubbed(tmp_path):
    journal = history(tmp_path)
    digest = "0123456789abcdef" * 4
    entry = journal.record(
        UPDATE_SUCCEEDED, provider_id="alpha", sha256=digest, detail="ok"
    )
    assert entry["sha256"] == digest
    assert journal.entries()[-1]["sha256"] == digest


def test_an_invalid_digest_is_not_written_as_a_token(tmp_path):
    journal = history(tmp_path)
    entry = journal.record(
        UPDATE_SUCCEEDED, provider_id="alpha", sha256="https://x.test/?token=secret"
    )
    assert entry["sha256"] == "[invalid-sha256]"
    assert "secret" not in json.dumps(entry)


def test_secret_urls_and_tokens_are_still_scrubbed(tmp_path):
    journal = history(tmp_path)
    entry = journal.record(
        UPDATE_FAILED,
        provider_id="alpha",
        detail="https://user:pass@example.test/list?token=abc",
        url="https://example.test/a?token=abc",
        note="Bearer abcdefghijklmnop",
    )
    text = json.dumps(entry)
    assert "token=abc" not in text
    assert "user:pass" not in text
    assert "abcdefghijklmnop" not in text


def test_filter_by_profile_provider_action_status_and_time(tmp_path):
    journal = history(tmp_path)
    journal.record(PROVIDER_ADDED, profile="p1", provider_id="a")
    journal.record(UPDATE_SUCCEEDED, profile="p1", provider_id="b")
    journal.record(UPDATE_FAILED, profile="p2", provider_id="a", detail="boom")

    assert [item["provider_id"] for item in journal.entries(profile="p1")] == ["a", "b"]
    assert [item["action"] for item in journal.entries(provider_id="a")] == [
        PROVIDER_ADDED,
        UPDATE_FAILED,
    ]
    assert len(journal.entries(status="failed")) == 1
    assert len(journal.entries(action=UPDATE_SUCCEEDED)) == 1
    assert journal.entries(since="9999-01-01T00:00:00+00:00") == []
    assert journal.entries(until="0001-01-01T00:00:00+00:00") == []
    assert len(journal.entries(since="0001-01-01T00:00:00+00:00")) == 3
    assert [item["provider_id"] for item in journal.recent(2, profile="p1")] == [
        "b",
        "a",
    ]


def test_one_corrupt_line_does_not_destroy_the_journal(tmp_path):
    journal = history(tmp_path)
    journal.record(PROVIDER_ADDED, provider_id="before")
    with journal.path.open("a", encoding="utf-8") as handle:
        handle.write("{not json\n")
    journal.record(UPDATE_SUCCEEDED, provider_id="after")
    entries = journal.entries()
    assert [item["provider_id"] for item in entries] == ["before", "after"]


def test_limit_keeps_only_the_newest_matching_entries(tmp_path):
    journal = history(tmp_path, max_entries=3)
    for index in range(10):
        journal.record(UPDATE_SUCCEEDED, provider_id=f"p{index}")
    entries = journal.entries(limit=2)
    assert [item["provider_id"] for item in entries] == ["p8", "p9"]
    assert len(journal.entries()) == 3
    assert journal.entries(limit=0) == []
