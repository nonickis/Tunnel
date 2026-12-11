"""Crash recovery / checkpoint tests for the VPS onboarding orchestrator.

The process is interrupted with ``KeyboardInterrupt`` (a BaseException, exactly
what an app shutdown or a killed worker produces), the persisted state is left
with a ``running`` step, and the next launch must resume from that checkpoint.

Everything runs on fake ports: no SSH, no Linux, no systemd.
"""

from __future__ import annotations

import pytest

from cfpicker.servers.onboarding_profiles import (
    AGENT_COMPONENT,
    AUTOPICKER_COMPONENT,
    XUI_COMPONENT,
    PROFILE_AGENT_RECONNECT,
    PROFILE_FULL,
)
from test_server_onboarding import FakePorts, make_orchestrator

CRASH_POINTS = (
    "connect",
    "inspect",
    "agent_health",
    "install_agent",
    "install_autopicker",
    "snapshot",
    "save_discovery",
    "update_registry",
    "refresh_dashboard",
)


@pytest.mark.parametrize("point", CRASH_POINTS)
def test_crash_after_each_effect_recovers_without_duplicates(tmp_path, point):
    ports = FakePorts(components={}, crash_at={point})
    orchestrator, _events = make_orchestrator(tmp_path, ports)
    with pytest.raises(KeyboardInterrupt):
        orchestrator.run(profile_id=PROFILE_FULL)

    interrupted = orchestrator.load()
    assert interrupted.status != "success"
    assert interrupted.step_status("params") == "success"

    ports.crash_at.clear()
    resumed = orchestrator.run()
    assert resumed.status == "success", [
        (item.step_id, item.status, item.message) for item in resumed.steps
    ]
    assert ports.installs["agent"] <= 1
    assert ports.installs["autopicker"] <= 1
    assert not any(item.status in {"running", "failed"} for item in resumed.steps)
    assert ports.calls["save_discovery"] >= 1
    assert ports.calls["update_registry"] >= 1


def test_crash_after_agent_install_skips_reinstall(tmp_path):
    """The live Agent API check prevents a second irreversible install."""
    ports = FakePorts(components={}, crash_at={"install_agent"})
    orchestrator, _events = make_orchestrator(tmp_path, ports)
    with pytest.raises(KeyboardInterrupt):
        orchestrator.run(profile_id=PROFILE_FULL)
    assert ports.installs["agent"] == 1

    ports.crash_at.clear()
    state = orchestrator.run()
    assert state.status == "success"
    assert ports.calls["install_agent"] == 1
    assert ports.installs["agent"] == 1
    agent_step = state.step("agent_install")
    assert agent_step.detail.get("action") == "reuse_verified"
    assert state.step("agent_api").status == "success"


def test_resume_after_agent_install_crash_without_live_api(tmp_path):
    """When the agent cannot be probed, one controlled reinstall is allowed."""
    ports = FakePorts(components={}, crash_at={"install_agent"})
    orchestrator, _events = make_orchestrator(tmp_path, ports)
    with pytest.raises(KeyboardInterrupt):
        orchestrator.run(profile_id=PROFILE_FULL)
    ports.crash_at.clear()
    ports.agent_api = False
    state = orchestrator.run()
    assert state.status in {"success", "warning"}
    # The live check fails, so the (idempotent) installer runs once more but
    # does not install a second agent.
    assert ports.calls["install_agent"] == 2
    assert ports.installs["agent"] == 1
    assert state.step("agent_install").status == "success"


def test_interrupt_before_effect_does_not_claim_success(tmp_path):
    """A crash before the remote work still reruns the step, never skips it."""
    ports = FakePorts(components={}, crash_at={"install_agent"}, crash_after_effect=False)
    orchestrator, _events = make_orchestrator(tmp_path, ports)
    with pytest.raises(KeyboardInterrupt):
        orchestrator.run(profile_id=PROFILE_FULL)
    assert ports.calls["install_agent"] == 1
    assert AGENT_COMPONENT not in ports.components

    ports.crash_at.clear()
    state = orchestrator.run()
    assert state.status == "success"
    assert ports.calls["install_agent"] == 2
    assert ports.installs["agent"] == 1
    assert AGENT_COMPONENT in ports.components


def test_changing_the_profile_replans_the_install(tmp_path):
    ports = FakePorts(components={XUI_COMPONENT: True})
    orchestrator, _events = make_orchestrator(tmp_path, ports)
    first = orchestrator.run(profile_id=PROFILE_FULL)
    assert first.status == "success"
    assert ports.installs["agent"] == 1
    assert ports.installs["autopicker"] == 1

    second = orchestrator.run(profile_id=PROFILE_AGENT_RECONNECT)
    assert second.profile_id == PROFILE_AGENT_RECONNECT
    assert second.status == "success"
    assert second.step("profile").attempts == 2
    assert ports.installs["agent"] == 1
    assert ports.installs["autopicker"] == 1


def test_retry_from_components_keeps_platform_capabilities(tmp_path):
    """Retrying before the profile step must not lose systemd/python facts."""
    ports = FakePorts(components={XUI_COMPONENT: True})
    orchestrator, _events = make_orchestrator(tmp_path, ports)
    assert orchestrator.run(profile_id=PROFILE_FULL).status == "success"

    retried = orchestrator.retry("components")
    assert retried.status == "success", [
        (item.step_id, item.status, item.message) for item in retried.steps
    ]
    assert retried.step("profile").status == "success"
    assert retried.step("components").attempts == 2
    assert ports.installs["agent"] == 1
    assert ports.installs["autopicker"] == 1


def test_state_file_survives_process_restart(tmp_path):
    """A new orchestrator object (new app launch) reads the same checkpoint."""
    ports = FakePorts(components={}, crash_at={"install_autopicker"})
    orchestrator, _events = make_orchestrator(tmp_path, ports)
    with pytest.raises(KeyboardInterrupt):
        orchestrator.run(profile_id=PROFILE_FULL)

    # Simulate a fresh app process: a brand-new orchestrator over the same file.
    ports.crash_at.clear()
    restarted, _events2 = make_orchestrator(tmp_path, ports)
    state = restarted.run()
    assert state.status == "success"
    assert state.step("agent_install").attempts == 1
    assert ports.installs["agent"] == 1


def test_android_contract_state_and_events_are_plain_json(tmp_path):
    """Android reads the same dicts/events; no Desktop objects may leak."""
    import json

    ports = FakePorts(components={XUI_COMPONENT: True})
    orchestrator, events = make_orchestrator(tmp_path, ports)
    state = orchestrator.run(profile_id=PROFILE_AGENT_RECONNECT)
    payload = json.dumps(state.to_dict(), ensure_ascii=False)
    restored = json.loads(payload)
    assert restored["server_id"] == state.server_id
    assert restored["status"] == state.status
    assert restored["steps"] and restored["steps"][0]["step_id"] == "params"
    assert "tkinter" not in payload

    names = {event.get("event") for event in events}
    assert {"server_onboarding_step", "server_onboarding_done"} <= names
    json.dumps(events, ensure_ascii=False)
    for event in events:
        assert event.get("server_id") == state.server_id
        text = json.dumps(event, ensure_ascii=False).lower()
        # Step titles may mention auth methods; no secret field may be present.
        assert '"password"' not in text
        assert "private_key" not in text
        assert "passphrase" not in text
        assert "secret" not in text


def test_second_profile_run_keeps_autopicker_installed_once(tmp_path):
    ports = FakePorts(components={AUTOPICKER_COMPONENT: True, AGENT_COMPONENT: True})
    orchestrator, _events = make_orchestrator(tmp_path, ports)
    orchestrator.run(profile_id=PROFILE_FULL)
    orchestrator.run(profile_id=PROFILE_FULL)
    assert ports.installs["autopicker"] == 0
    assert ports.installs["agent"] == 0
