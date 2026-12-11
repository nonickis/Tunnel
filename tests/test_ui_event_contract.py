"""One event contract for Runner, Desktop GUI and Android UI.

The failure mode this guards against is concrete: the Runner adds or emits a
``source_*`` event that an interface never handles, so the user sees a scan
that appears stuck or a failure with no explanation.  The Runner's ``emit``
calls are read from its source, so a new event name must be added to
``cfpicker.events.SOURCE_EVENTS`` and therefore gets a description.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from cfpicker.events import (
    SOURCE_EVENTS,
    SOURCE_STATUS_LABELS,
    describe_source_event,
)

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "engine" / "cfpicker" / "runner.py"

EMIT_RE = re.compile(r"""self\.emit\(\s*["']([a-z0-9_]+)["']""")

#: A minimal payload per event: every field the description uses, and a few
#: empty payloads are exercised separately.
SAMPLES = {
    "sources_config_invalid": {"reason": "schema_version 9"},
    "source_prepare": {
        "mode": "merge",
        "offline": True,
        "sources": ["url:a", "file:b"],
    },
    "source_ready": {
        "mode": "merge",
        "offline": False,
        "partial": True,
        "unique_prefixes": 42,
        "failed": ["url:bad"],
    },
    "source_busy": {"reason": "merge is busy"},
    "source_unavailable": {"reason": "no usable provider source"},
    "source_publish_failed": {"reason": "cannot publish", "problems": ["x"]},
    "source_recovery_failed": {"reason": "inconsistent", "status": "inconsistent"},
    "source_provider_failed": {"provider": "url:a", "reason": "timeout"},
    "source_fallback": {"provider": "url:a", "kind": "backup", "reason": "stale"},
    "source_fallback_refused": {"providers": ["url:a"]},
    "source_partial_refused": {"failed": ["url:bad"]},
    "source_snapshot_removed": {"path": "snapshot.txt"},
    "source_snapshot_cleanup": {"count": 2, "paths": ["a.tmp", "b.tmp"]},
    "source_snapshot_cleanup_failed": {"path": "snapshot.txt", "reason": "denied"},
}


def emitted_source_events() -> set[str]:
    names = set(EMIT_RE.findall(RUNNER.read_text(encoding="utf-8")))
    return {name for name in names if name.startswith("source")}


def test_every_source_event_the_runner_emits_is_in_the_contract():
    emitted = emitted_source_events()
    assert emitted, "no source events found in runner.py"
    missing = emitted - SOURCE_EVENTS
    assert not missing, (
        "runner.py emits source events missing from cfpicker.events: "
        f"{sorted(missing)}"
    )


def test_the_contract_has_no_events_the_runner_never_sends():
    emitted = emitted_source_events()
    stale = SOURCE_EVENTS - emitted
    assert not stale, f"contract lists events the runner never emits: {sorted(stale)}"


@pytest.mark.parametrize("name", sorted(SOURCE_EVENTS))
def test_every_event_has_a_description_and_a_status(name):
    assert name in SOURCE_STATUS_LABELS
    assert SOURCE_STATUS_LABELS[name].strip()

    described = describe_source_event({"event": name, **SAMPLES[name]})
    assert isinstance(described, str) and described.strip()

    # Missing fields must not raise or produce an empty line.
    bare = describe_source_event({"event": name})
    assert isinstance(bare, str) and bare.strip()


def test_unknown_events_are_left_to_their_own_interface():
    assert describe_source_event({"event": "stage1_progress"}) is None
    assert describe_source_event({}) is None


def test_both_interfaces_use_the_shared_contract():
    for relative in ("desktop/gui.py", "android/main.py"):
        text = (ROOT / relative).read_text(encoding="utf-8")
        assert "SOURCE_EVENTS" in text, relative
        assert "describe_source_event" in text, relative
        assert "SOURCE_STATUS_LABELS" in text, relative


def test_the_gui_status_labels_cover_the_contract():
    import desktop.gui as gui

    missing = SOURCE_EVENTS - set(gui.STATUS_LABELS)
    assert not missing, f"GUI has no status label for {sorted(missing)}"
    for name in SOURCE_EVENTS:
        assert gui.STATUS_LABELS[name] == SOURCE_STATUS_LABELS[name]
