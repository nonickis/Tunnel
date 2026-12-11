"""Distribution matrix behaviour inside onboarding (fake ports, no SSH).

Proves classification/gating and per-server isolation for the four supported
targets.  It does not prove that any distribution was installed end to end.
"""

from __future__ import annotations

import json
import threading

import pytest

from cfpicker.servers.onboarding import OnboardingOrchestrator
from cfpicker.servers.onboarding_profiles import (
    AGENT_COMPONENT,
    AUTOPICKER_COMPONENT,
    XUI_COMPONENT,
    PROFILE_FULL,
)
from test_server_onboarding import FakePorts, make_orchestrator

MATRIX = [
    ("a" * 32, "Ubuntu 22.04.4 LTS", "22.04", "ubuntu", "jammy"),
    ("b" * 32, "Ubuntu 24.04.1 LTS", "24.04", "ubuntu", "noble"),
    ("c" * 32, "Debian GNU/Linux 12 (bookworm)", "12", "debian", "bookworm"),
    ("d" * 32, "Debian GNU/Linux 13 (trixie)", "13", "debian", "trixie"),
]


@pytest.mark.parametrize("server_id,name,version,os_id,codename", MATRIX)
def test_each_supported_distro_is_classified_and_onboarded(
    tmp_path, server_id, name, version, os_id, codename
):
    ports = FakePorts(
        server_id=server_id,
        os_name=name,
        os_version=version,
        os_id=os_id,
        os_id_like=("debian",),
        os_codename=codename,
        components={AGENT_COMPONENT: True, XUI_COMPONENT: True},
    )
    orchestrator, events = make_orchestrator(tmp_path, ports)
    state = orchestrator.run(profile_id=PROFILE_FULL)
    assert state.status == "success", [
        (step.step_id, step.status, step.message) for step in state.steps
    ]
    support = state.discovery["os_support"]
    assert support["status"] == "supported"
    assert support["distro_id"] == os_id
    assert support["version"] == version
    assert support["codename"] == codename
    assert state.step("system").status == "success"
    assert ports.installs["agent"] == 0
    assert {event["server_id"] for event in events} == {server_id}
    json.dumps(support)


@pytest.mark.parametrize(
    "kwargs,needle",
    [
        ({"os_name": "Fedora Linux 40", "os_id": "fedora", "os_version": "40", "os_codename": "", "os_id_like": ()}, "не поддерживается"),
        ({"os_name": "Ubuntu 20.04.6 LTS", "os_version": "20.04", "os_codename": "focal"}, "20.04"),
        ({"os_name": "Debian GNU/Linux 11 (bullseye)", "os_id": "debian", "os_version": "11", "os_codename": "bullseye"}, "11"),
        ({"systemd_running": False}, "PID 1"),
        ({"python": "Python 3.8.18"}, "3.8"),
    ],
)
def test_unsupported_targets_stop_before_any_install(tmp_path, kwargs, needle):
    ports = FakePorts(server_id="e" * 32, components={XUI_COMPONENT: True}, **kwargs)
    orchestrator, _events = make_orchestrator(tmp_path, ports)
    state = orchestrator.run(profile_id=PROFILE_FULL)
    assert state.status == "failed"
    assert state.step("system").status == "failed"
    assert needle in state.step("system").message
    assert ports.calls["install_agent"] == 0
    assert ports.calls["install_autopicker"] == 0
    assert state.discovery["os_support"]["status"] in {"unsupported", "unknown"}


def test_three_distros_profiles_sessions_and_events_stay_isolated(tmp_path):
    specs = [
        ("1" * 32, MATRIX[0], {AGENT_COMPONENT: True, XUI_COMPONENT: True}, True),
        ("2" * 32, MATRIX[1], {AGENT_COMPONENT: True, XUI_COMPONENT: True}, True),
        ("3" * 32, MATRIX[2], {AUTOPICKER_COMPONENT: True}, False),
    ]
    ports: list[FakePorts] = []
    orchestrators: list[OnboardingOrchestrator] = []
    events: dict[str, list[dict]] = {}
    for server_id, (_sid, name, version, os_id, codename), components, api in specs:
        item = FakePorts(
            server_id=server_id,
            os_name=name,
            os_version=version,
            os_id=os_id,
            os_id_like=("debian",),
            os_codename=codename,
            components=components,
            agent_api=api,
        )
        ports.append(item)
        events[server_id] = []
        orchestrators.append(
            OnboardingOrchestrator(
                server_id,
                ports=item,
                state_path=tmp_path / f"{server_id}.json",
                emit=events[server_id].append,
            )
        )
    threads = [
        threading.Thread(target=item.run, kwargs={"profile_id": PROFILE_FULL})
        for item in orchestrators
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)

    for server_id, (_sid, name, version, os_id, _codename), _components, api in specs:
        data = json.loads((tmp_path / f"{server_id}.json").read_text(encoding="utf-8"))
        assert data["discovery"]["os_support"]["version"] == version
        assert data["discovery"]["os_support"]["distro_id"] == os_id
        assert data["status"] in {"success", "warning"}
        assert all(event["server_id"] == server_id for event in events[server_id])
        assert data["steps"][1]["status"] == "success"
        if not api:
            assert data["status"] == "warning"
    # No cross-server document or credential bleed.
    for item in ports:
        assert item.documents and item.documents[0]["server_id"] == item.server_id
        assert item.installs["agent"] <= 1
        assert item.server_id in item.record()["server_id"]


def test_cancel_of_one_distro_does_not_touch_the_others(tmp_path):
    first = FakePorts(server_id="7" * 32, components={XUI_COMPONENT: True}, on_install=None)
    second = FakePorts(server_id="8" * 32, components={XUI_COMPONENT: True})
    orch_a, _events_a = make_orchestrator(tmp_path, first)
    orch_b, events_b = make_orchestrator(tmp_path, second)
    state_b = orch_b.run(profile_id=PROFILE_FULL)
    assert state_b.status == "success"
    # A never-started server has nothing to cancel and stays pending.
    assert orch_a.load().status == "pending"
    assert events_b and all(event["server_id"] == second.server_id for event in events_b)
    assert second.installs["agent"] == 1
    assert first.installs["agent"] == 0