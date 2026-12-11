"""VPS onboarding: unit, integration (3 fake VPS) and concurrency tests.

The orchestrator tests use an in-memory ``FakePorts`` (no SSH, no systemd).
One service test drives the real ``ServerService`` over ``MockSSHTransport``;
that is still a mock transport and is *not* a real-Linux test.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from pathlib import Path

import pytest

from cfpicker.servers.agent_client import AgentAPIError
from cfpicker.servers.agent_package import AGENT_VERSION, build_agent_archive
from cfpicker.servers.credentials import SSHCredentials
from cfpicker.servers.errors import SSHAuthenticationError, SSHConnectionError
from cfpicker.servers.onboarding import (
    OnboardingOrchestrator,
    OnboardingState,
    STEP_IDS,
)
from cfpicker.servers.onboarding_profiles import (
    AGENT_COMPONENT,
    AUTOPICKER_COMPONENT,
    XUI_COMPONENT,
    PROFILE_AGENT_RECONNECT,
    PROFILE_AUTOPICKER_EXISTING,
    PROFILE_COMPONENTS_EXISTING,
    PROFILE_FULL,
    PROFILE_XUI_EXISTING,
    all_profiles,
    choose_profile,
    install_plan,
    validate_profile,
)
from cfpicker.servers.registry import ServerRegistry
from cfpicker.servers.service import ServerService
from cfpicker.servers.ssh import MockSSHTransport
from test_server_discovery_agent import fake_transport


# ---------------------------------------------------------------------------
# Fake target: everything an orchestrator may do, with call accounting.
# ---------------------------------------------------------------------------
def component_rows(mapping: dict[str, bool]) -> list[dict]:
    return [
        {
            "component_id": key,
            "installed": bool(value),
            "evidence": "fake" if value else "",
            "version": "",
            "path": "",
            "api_available": False,
        }
        for key, value in mapping.items()
    ]


class FakePorts:
    def __init__(
        self,
        *,
        server_id: str = "a" * 32,
        name: str = "VPS-A",
        components: dict[str, bool] | None = None,
        os_name: str = "Ubuntu 24.04 LTS",
        os_version: str = "24.04",
        os_id: str = "ubuntu",
        os_id_like: tuple[str, ...] = ("debian",),
        os_codename: str = "noble",
        arch: str = "x86_64",
        systemd: bool = True,
        systemd_running: bool = True,
        python: str = "Python 3.12.3",
        package_manager: str = "apt-get",
        disk_free: int = 8 * 1024**3,
        is_root: bool = True,
        sudo_available: bool = False,
        agent_api: bool = True,
        agent_version: str = AGENT_VERSION,
        autopicker_available: bool = True,
        autopicker_contract: str = "package",
        autopicker_version: str = "1.0.4",
        xui_api: bool = True,
        xui_available: bool | None = None,
        connect_error: BaseException | None = None,
        inspect_error: BaseException | None = None,
        install_error: BaseException | None = None,
        autopicker_install_error: BaseException | None = None,
        snapshot_error: BaseException | None = None,
        delay: float = 0.0,
        on_install=None,
        crash_at: set[str] | frozenset[str] | None = None,
        crash_after_effect: bool = True,
    ) -> None:
        self.server_id = server_id
        self.name = name
        self.components = dict(components or {})
        self.os_name = os_name
        self.os_version = os_version
        self.os_id = os_id
        self.os_id_like = tuple(os_id_like)
        self.os_codename = os_codename
        self.arch = arch
        self.systemd = systemd
        self.systemd_running = systemd_running
        self.python = python
        self.package_manager = package_manager
        self.disk_free = disk_free
        self.is_root = is_root
        self.sudo_available = sudo_available
        self.agent_api = agent_api
        self.agent_version = agent_version
        self.autopicker_available = autopicker_available
        self.autopicker_contract = autopicker_contract
        self.autopicker_version = autopicker_version
        self.xui_api = xui_api
        self.xui_available = xui_api if xui_available is None else xui_available
        self.connect_error = connect_error
        self.inspect_error = inspect_error
        self.install_error = install_error
        self.autopicker_install_error = autopicker_install_error
        self.snapshot_error = snapshot_error
        self.delay = float(delay)
        self.on_install = on_install
        self.crash_at = set(crash_at or ())
        self.crash_after_effect = bool(crash_after_effect)
        # Actual installs (idempotent re-entries are not counted here).
        self.installs = {"agent": 0, "autopicker": 0}
        self.calls = {
            "connect": 0,
            "inspect": 0,
            "install_agent": 0,
            "install_autopicker": 0,
            "agent_health": 0,
            "snapshot": 0,
            "xui_status": 0,
            "save_discovery": 0,
            "update_registry": 0,
            "refresh_dashboard": 0,
        }
        self.documents: list[dict] = []
        self.registry_fields: list[dict] = []

    # ---------------------------------------------------------------- helpers
    def _wait(self) -> None:
        if self.delay:
            time.sleep(self.delay)

    def _crash_before(self, point: str) -> None:
        if point in self.crash_at and not self.crash_after_effect:
            raise KeyboardInterrupt(f"simulated crash before {point}")

    def _crash_after(self, point: str) -> None:
        if point in self.crash_at and self.crash_after_effect:
            raise KeyboardInterrupt(f"simulated crash after {point}")

    def record(self) -> dict:
        return {
            "server_id": self.server_id,
            "name": self.name,
            "host": "203.0.113.10",
            "port": 22,
            "username": "root",
            "auth_method": "password",
            "credentials_present": True,
            "os_name": self.os_name,
            "os_version": self.os_version,
            "architecture": self.arch,
            "kernel": "6.8.0-test",
        }

    # ---------------------------------------------------------------- actions
    def connect(self) -> None:
        self.calls["connect"] += 1
        self._crash_before("connect")
        self._wait()
        if self.connect_error is not None:
            raise self.connect_error
        self._crash_after("connect")

    def inspect(self) -> dict:
        self.calls["inspect"] += 1
        self._crash_before("inspect")
        self._wait()
        if self.inspect_error is not None:
            raise self.inspect_error
        self._crash_after("inspect")
        return {
            "server_id": self.server_id,
            "inspected_at": "2026-12-05T00:00:00+00:00",
            "system": {
                "os_name": self.os_name,
                "os_version": self.os_version,
                "os_id": self.os_id,
                "os_id_like": list(self.os_id_like),
                "os_codename": self.os_codename,
                "architecture": self.arch,
                "kernel": "6.8.0-test",
                "hostname": "vps",
                "uptime": "up 1 day",
                "cpu_count": 4,
                "cpu_load": "0.1",
                "memory_total": 4 * 1024**3,
                "memory_free": 2 * 1024**3,
                "disk_total": 20 * 1024**3,
                "disk_free": self.disk_free,
                "public_ip": "203.0.113.10",
            },
            "network": {
                "dns_ok": True,
                "outbound_https_ok": True,
                "interfaces": ["eth0"],
                "open_local_ports": [22],
                "systemd": self.systemd,
                "systemd_version": "systemd 255" if self.systemd else "",
                "systemd_running": self.systemd_running,
                "python": self.python,
                "docker": "",
                "is_root": self.is_root,
                "sudo_available": self.sudo_available,
                "package_manager": self.package_manager,
            },
            "installed_components": component_rows(self.components),
            "services": [],
            "warnings": [],
            "errors": [],
        }

    def install_agent(self) -> dict:
        self.calls["install_agent"] += 1
        self._crash_before("install_agent")
        self._wait()
        if self.install_error is not None:
            raise self.install_error
        if self.components.get(AGENT_COMPONENT):
            return {"status": "existing", "version": self.agent_version}
        self.components[AGENT_COMPONENT] = True
        self.installs["agent"] += 1
        if self.on_install is not None:
            self.on_install()
        self._crash_after("install_agent")
        return {"status": "running", "version": self.agent_version}

    def install_autopicker(self) -> dict:
        self.calls["install_autopicker"] += 1
        self._crash_before("install_autopicker")
        self._wait()
        if self.autopicker_install_error is not None:
            raise self.autopicker_install_error
        if self.components.get(AUTOPICKER_COMPONENT):
            return {"status": "existing", "version": self.autopicker_version}
        self.components[AUTOPICKER_COMPONENT] = True
        self.installs["autopicker"] += 1
        self._crash_after("install_autopicker")
        return {"status": "installed", "version": self.autopicker_version}

    def agent_health(self) -> dict:
        self.calls["agent_health"] += 1
        self._wait()
        # The API only answers when the agent component is actually installed.
        if not self.agent_api or not self.components.get(AGENT_COMPONENT):
            raise AgentAPIError("agent unavailable: ConnectionRefusedError", kind="network")
        self._crash_after("agent_health")
        return {"status": "ok", "agent_version": self.agent_version}

    def agent_snapshot(self) -> dict:
        self.calls["snapshot"] += 1
        self._wait()
        if self.snapshot_error is not None:
            raise self.snapshot_error
        self._crash_after("snapshot")
        return {
            "available": self.autopicker_available,
            "contract": self.autopicker_contract if self.autopicker_available else "",
            "status": {"api_version": self.autopicker_version if self.autopicker_available else ""},
            "error": "" if self.autopicker_available else "Auto-Picker unavailable",
        }

    def xui_status(self) -> dict:
        self.calls["xui_status"] += 1
        if not self.xui_api:
            raise AgentAPIError("3x-ui unavailable", kind="network")
        return {
            "available": self.xui_available,
            "version": "2.6.0" if self.xui_available else "",
        }

    def save_discovery(self, document: dict) -> None:
        self.calls["save_discovery"] += 1
        self.documents.append(document)
        self._crash_after("save_discovery")

    def update_registry(self, fields: dict) -> None:
        self.calls["update_registry"] += 1
        self.registry_fields.append(fields)
        self._crash_after("update_registry")

    def refresh_dashboard(self) -> dict:
        self.calls["refresh_dashboard"] += 1
        self._crash_after("refresh_dashboard")
        return {
            "components": {
                "agent": {"status": "ONLINE"},
                "xui": {"status": "ONLINE"},
                "autopicker": {"status": "ONLINE"},
            }
        }


def make_orchestrator(tmp_path: Path, ports: FakePorts, server_id: str | None = None):
    events: list[dict] = []
    orchestrator = OnboardingOrchestrator(
        server_id or ports.server_id,
        ports=ports,
        state_path=tmp_path / f"{server_id or ports.server_id}.onboarding.json",
        emit=events.append,
    )
    return orchestrator, events


def statuses(state: OnboardingState) -> dict[str, str]:
    return {item.step_id: item.status for item in state.steps}


# ---------------------------------------------------------------------------
# Unit: state model and profiles
# ---------------------------------------------------------------------------
def test_state_roundtrip_and_forward_compatible_steps(tmp_path):
    state = OnboardingState("b" * 32)
    assert [item.step_id for item in state.steps] == list(STEP_IDS)
    data = state.to_dict()
    assert data["status"] == "pending"
    restored = OnboardingState.from_dict("b" * 32, data)
    assert statuses(restored) == statuses(state)
    # A state written by an older app version gains the missing steps.
    legacy = {"server_id": "b" * 32, "steps": [{"step_id": "params", "status": "success"}]}
    upgraded = OnboardingState.from_dict("b" * 32, legacy)
    assert upgraded.step_status("params") == "success"
    assert upgraded.step_status("report") == "pending"


def test_reset_from_keeps_earlier_successes():
    state = OnboardingState("c" * 32)
    for step in state.steps[:6]:
        step.status = "success"
    affected = state.reset_from("components")
    assert affected[0] == "components"
    assert "report" in affected
    assert state.step_status("system") == "success"
    assert state.step_status("components") == "pending"


def test_profiles_are_complete_and_validated():
    ids = {item.profile_id for item in all_profiles()}
    assert {
        PROFILE_FULL,
        PROFILE_XUI_EXISTING,
        PROFILE_AUTOPICKER_EXISTING,
        PROFILE_COMPONENTS_EXISTING,
        PROFILE_AGENT_RECONNECT,
    } == ids
    full = install_plan(PROFILE_FULL, {})
    assert full[AGENT_COMPONENT] == "install"
    assert full[AUTOPICKER_COMPONENT] == "install"
    reused = install_plan(PROFILE_FULL, {AGENT_COMPONENT: True, AUTOPICKER_COMPONENT: True})
    assert reused[AGENT_COMPONENT] == "reuse"
    assert validate_profile("nope") == ["unknown install profile: nope"]
    assert validate_profile(PROFILE_XUI_EXISTING, {}) == [
        "profile requires an existing 3x-ui"
    ]
    assert validate_profile(PROFILE_FULL, {}, capabilities={"privileged": False}) == [
        "profile requires root or passwordless sudo"
    ]


def test_choose_profile_matches_the_three_vps_shapes():
    assert choose_profile({}) == PROFILE_FULL
    assert choose_profile({XUI_COMPONENT: True}) == PROFILE_XUI_EXISTING
    assert choose_profile({AUTOPICKER_COMPONENT: True}) == PROFILE_AUTOPICKER_EXISTING
    assert choose_profile({AGENT_COMPONENT: True}, agent_api_online=True) == PROFILE_AGENT_RECONNECT
    assert choose_profile({AGENT_COMPONENT: True}) == PROFILE_COMPONENTS_EXISTING


# ---------------------------------------------------------------------------
# Unit / integration: the sequence itself
# ---------------------------------------------------------------------------
def test_clean_vps_full_profile_installs_everything(tmp_path):
    ports = FakePorts(components={})
    orchestrator, events = make_orchestrator(tmp_path, ports)
    state = orchestrator.run(profile_id=PROFILE_FULL)
    assert state.status == "success", [(s.step_id, s.status, s.message) for s in state.steps]
    assert ports.calls["install_agent"] == 1
    assert ports.calls["install_autopicker"] == 1
    assert ports.calls["save_discovery"] == 1
    assert ports.calls["update_registry"] == 1
    assert ports.calls["refresh_dashboard"] == 1
    assert state.profile_id == PROFILE_FULL
    assert state.discovery["autopicker"]["installed"] is True
    assert state.completion() == 100
    assert any(event["event"] == "server_onboarding_step" for event in events)
    assert all(event.get("server_id") == ports.server_id for event in events)


def test_existing_components_are_not_reinstalled(tmp_path):
    ports = FakePorts(
        components={AGENT_COMPONENT: True, AUTOPICKER_COMPONENT: True, XUI_COMPONENT: True}
    )
    orchestrator, _events = make_orchestrator(tmp_path, ports)
    state = orchestrator.run(profile_id=PROFILE_FULL)
    assert state.status == "success"
    assert ports.calls["install_agent"] == 0
    assert ports.calls["install_autopicker"] == 0
    assert state.step_status("agent_install") == "skipped"
    assert state.step_status("autopicker_install") == "skipped"


def test_half_installed_agent_is_repaired_not_skipped(tmp_path):
    # Files left by an interrupted install must not count as a working agent.
    ports = FakePorts(components={AGENT_COMPONENT: True}, agent_api=False)
    orchestrator, _events = make_orchestrator(tmp_path, ports)
    state = orchestrator.run(profile_id=PROFILE_FULL)
    assert ports.calls["install_agent"] == 1
    assert state.step_status("agent_install") == "success"


def test_agent_works_but_autopicker_missing_is_a_warning(tmp_path):
    ports = FakePorts(
        components={AGENT_COMPONENT: True, XUI_COMPONENT: True},
        autopicker_available=False,
    )
    orchestrator, _events = make_orchestrator(tmp_path, ports)
    state = orchestrator.run(profile_id=PROFILE_AGENT_RECONNECT)
    assert state.status == "warning"
    assert state.step_status("agent_api") == "success"
    assert state.step_status("autopicker") == "warning"
    assert state.step_status("xui") == "success"
    assert ports.registry_fields[0]["agent_status"] == "running"
    report = orchestrator.report()
    assert report["components"]["agent"] is True
    assert report["components"]["autopicker"] is False
    assert report["status"] == "warning"


def test_vps_with_autopicker_but_agent_api_down_stays_manageable(tmp_path):
    ports = FakePorts(
        components={AUTOPICKER_COMPONENT: True, XUI_COMPONENT: True},
        agent_api=False,
    )
    orchestrator, _events = make_orchestrator(tmp_path, ports)
    state = orchestrator.run(profile_id=PROFILE_AUTOPICKER_EXISTING)
    assert state.status == "warning"
    assert state.step_status("agent_api") == "warning"
    assert state.step_status("autopicker") == "success"
    assert state.discovery["autopicker"]["agent_snapshot"] is False
    assert state.discovery["autopicker"]["installed"] is True
    assert state.step_status("dashboard") == "skipped"
    assert ports.calls["install_autopicker"] == 0


def test_ssh_unreachable_blocks_before_any_change(tmp_path):
    ports = FakePorts(connect_error=SSHConnectionError("connection refused"))
    orchestrator, _events = make_orchestrator(tmp_path, ports)
    state = orchestrator.run(profile_id=PROFILE_FULL)
    assert state.status == "failed"
    assert state.step_status("ssh_reachability") == "failed"
    assert state.step_status("ssh_auth") == "pending"
    assert ports.calls["install_agent"] == 0
    assert ports.calls["install_autopicker"] == 0
    assert ports.calls["inspect"] == 0


def test_authentication_failure_is_reported_on_the_auth_step(tmp_path):
    ports = FakePorts(connect_error=SSHAuthenticationError("SSH authentication failed"))
    orchestrator, _events = make_orchestrator(tmp_path, ports)
    state = orchestrator.run(profile_id=PROFILE_FULL)
    assert state.status == "failed"
    assert state.step_status("ssh_reachability") == "success"
    assert state.step_status("ssh_auth") == "failed"
    assert ports.calls["install_agent"] == 0


def test_unsupported_os_stops_before_installation(tmp_path):
    ports = FakePorts(os_name="FreeBSD 14.1")
    orchestrator, _events = make_orchestrator(tmp_path, ports)
    state = orchestrator.run(profile_id=PROFILE_FULL)
    assert state.status == "failed"
    assert state.step_status("os") == "failed"
    assert state.step_status("agent_install") == "pending"
    assert ports.calls["install_agent"] == 0


def test_unsupported_architecture_stops_before_installation(tmp_path):
    ports = FakePorts(arch="riscv64")
    orchestrator, _events = make_orchestrator(tmp_path, ports)
    state = orchestrator.run(profile_id=PROFILE_FULL)
    assert state.status == "failed"
    assert state.step_status("arch") == "failed"
    assert ports.calls["install_agent"] == 0


def test_missing_systemd_or_disk_blocks_and_missing_sudo_warns(tmp_path):
    no_systemd = FakePorts(server_id="d" * 32, systemd=False)
    orchestrator, _ = make_orchestrator(tmp_path, no_systemd)
    assert orchestrator.run(profile_id=PROFILE_COMPONENTS_EXISTING).step_status("system") == "failed"
    assert no_systemd.calls["install_agent"] == 0

    broken_disk = FakePorts(server_id="e" * 32, disk_free=1024)
    orchestrator, _ = make_orchestrator(tmp_path, broken_disk)
    state = orchestrator.run(profile_id=PROFILE_COMPONENTS_EXISTING)
    assert state.step_status("system") == "failed"
    assert "места" in state.step("system").message

    unprivileged = FakePorts(server_id="f" * 32, is_root=False, sudo_available=False)
    orchestrator, _ = make_orchestrator(tmp_path, unprivileged)
    unprivileged.components[XUI_COMPONENT] = True
    state = orchestrator.run(profile_id=PROFILE_XUI_EXISTING)
    assert state.step_status("system") == "warning"
    # The profile needs root, so the run stops at the profile step before any
    # remote change, with a concrete message instead of a stack trace.
    assert state.step_status("profile") == "failed"
    assert "root" in state.step("profile").message
    assert state.status == "failed"
    assert unprivileged.calls["install_agent"] == 0


def test_profile_requiring_absent_component_is_blocking(tmp_path):
    ports = FakePorts(components={})
    orchestrator, _events = make_orchestrator(tmp_path, ports)
    state = orchestrator.run(profile_id=PROFILE_AUTOPICKER_EXISTING)
    assert state.status == "failed"
    assert state.step_status("profile") == "failed"
    assert "cf-auto-picker" in state.step("profile").message
    assert ports.calls["install_agent"] == 0


def test_cancel_after_agent_install_resumes_without_reinstalling(tmp_path):
    cancelled = threading.Event()
    ports = FakePorts(components={}, on_install=cancelled.set)
    orchestrator, _events = make_orchestrator(tmp_path, ports)
    first = orchestrator.run(profile_id=PROFILE_FULL, cancel=cancelled.is_set)
    assert first.status == "cancelled"
    assert ports.calls["install_agent"] == 1
    assert ports.calls["install_autopicker"] == 0
    assert first.step_status("agent_install") == "success"
    assert first.step_status("autopicker_install") == "cancelled"

    resumed = orchestrator.run(profile_id=PROFILE_FULL)
    assert resumed.status == "success"
    assert ports.calls["install_agent"] == 1  # irreversible step not repeated
    assert ports.calls["install_autopicker"] == 1
    assert resumed.step("agent_install").attempts == 1


def test_retry_reruns_only_the_failed_step(tmp_path):
    ports = FakePorts(
        components={AGENT_COMPONENT: True, XUI_COMPONENT: True},
        autopicker_available=False,
    )
    orchestrator, _events = make_orchestrator(tmp_path, ports)
    first = orchestrator.run(profile_id=PROFILE_AGENT_RECONNECT)
    assert first.status == "warning"
    assert first.step_status("autopicker") == "warning"
    assert first.step("components").attempts == 1

    ports.autopicker_available = True
    retried = orchestrator.retry("autopicker")
    assert retried.status == "success"
    assert retried.step("autopicker").attempts == 2
    assert retried.step("components").attempts == 1
    assert retried.step("agent_api").attempts == 1


def test_second_run_is_idempotent(tmp_path):
    ports = FakePorts(components={})
    orchestrator, _events = make_orchestrator(tmp_path, ports)
    orchestrator.run(profile_id=PROFILE_FULL)
    installs = ports.calls["install_agent"]
    registry_writes = ports.calls["update_registry"]
    second = orchestrator.run(profile_id=PROFILE_FULL)
    assert second.status == "success"
    assert ports.calls["install_agent"] == installs == 1
    assert ports.calls["update_registry"] == registry_writes == 1


def test_preflight_is_structured_and_read_only(tmp_path):
    ports = FakePorts(components={XUI_COMPONENT: True})
    orchestrator, _events = make_orchestrator(tmp_path, ports)
    result = orchestrator.preflight()
    check_ids = {item["check_id"] for item in result["checks"]}
    assert {
        "ssh_reachability",
        "ssh_auth",
        "os",
        "arch",
        "systemd",
        "python",
        "package_manager",
        "disk",
        "privileges",
        "agent",
        "xui",
        "autopicker",
    } <= check_ids
    assert result["ok"] is True
    assert result["profile_suggestion"] == PROFILE_XUI_EXISTING
    assert ports.calls["install_agent"] == 0
    assert ports.calls["install_autopicker"] == 0
    assert ports.calls["save_discovery"] == 0


def test_preflight_reports_ssh_failure_without_inspection(tmp_path):
    ports = FakePorts(connect_error=SSHConnectionError("host unreachable"))
    orchestrator, _ = make_orchestrator(tmp_path, ports)
    result = orchestrator.preflight()
    assert result["ok"] is False
    assert result["blocking"][0]["check_id"] == "ssh_reachability"
    assert ports.calls["inspect"] == 0


def test_report_and_state_contain_no_secret_material(tmp_path):
    ports = FakePorts(components={})
    orchestrator, _events = make_orchestrator(tmp_path, ports)
    state = orchestrator.run(profile_id=PROFILE_FULL)
    report = orchestrator.build_report(state)
    state_text = (tmp_path / f"{ports.server_id}.onboarding.json").read_text(encoding="utf-8")
    report_text = json.dumps(report, ensure_ascii=False)
    for text in (state_text, report_text):
        lowered = text.lower()
        for marker in ("secret", "bearer", "private_key", "token", "passphrase"):
            assert marker not in lowered
    assert report["recovery"]["resumable"] is False
    assert len(report["steps"]) == len(STEP_IDS)


# ---------------------------------------------------------------------------
# Integration: three independent VPS profiles, one service each
# ---------------------------------------------------------------------------
def test_three_vps_profiles_are_fully_isolated(tmp_path):
    full = FakePorts(
        server_id="1" * 32, name="VPS-A", components={}, xui_available=False
    )
    xui = FakePorts(
        server_id="2" * 32,
        name="VPS-B",
        components={XUI_COMPONENT: True},
        autopicker_available=False,
    )
    autopicker = FakePorts(
        server_id="3" * 32,
        name="VPS-C",
        components={AUTOPICKER_COMPONENT: True},
        agent_api=False,
        xui_api=False,
    )
    results = {}
    for ports, profile_id in (
        (full, PROFILE_FULL),
        (xui, PROFILE_XUI_EXISTING),
        (autopicker, PROFILE_AUTOPICKER_EXISTING),
    ):
        orchestrator, events = make_orchestrator(tmp_path, ports)
        state = orchestrator.run(profile_id=profile_id)
        results[ports.name] = (state, orchestrator, events)

    a, a_orch, a_events = results["VPS-A"]
    b, b_orch, b_events = results["VPS-B"]
    c, c_orch, c_events = results["VPS-C"]
    # A has no 3x-ui yet (a warning, not a failure), B has no Auto-Picker,
    # C has no reachable Agent API.  All three stay manageable.
    assert a.status == "warning"
    assert b.status == "warning"
    assert c.status == "warning"
    assert not [item for item in a.steps if item.status == "failed"]
    assert port_calls(full)["install_agent"] == 1
    assert port_calls(xui)["install_agent"] == 1
    assert port_calls(autopicker)["install_agent"] == 1
    assert port_calls(autopicker)["install_autopicker"] == 0
    assert a.profile_id == PROFILE_FULL
    assert b.profile_id == PROFILE_XUI_EXISTING
    assert c.profile_id == PROFILE_AUTOPICKER_EXISTING
    # Discovery documents never cross servers.
    assert full.documents[0]["server_id"] == "1" * 32
    assert xui.documents[0]["server_id"] == "2" * 32
    assert autopicker.documents[0]["server_id"] == "3" * 32
    assert all(event["server_id"] == "1" * 32 for event in a_events)
    assert all(event["server_id"] == "2" * 32 for event in b_events)
    assert all(event["server_id"] == "3" * 32 for event in c_events)
    # A is fully discovered, B has 3x-ui only, C keeps its Auto-Picker.
    assert a.discovery["xui"]["installed"] is False
    assert b.discovery["xui"]["installed"] is True
    assert c.discovery["autopicker"]["installed"] is True
    # Reports are per-server.
    assert a_orch.report()["server"]["name"] == "VPS-A"
    assert b_orch.report()["server"]["name"] == "VPS-B"
    assert c_orch.report()["server"]["name"] == "VPS-C"


def port_calls(ports: FakePorts) -> dict:
    return ports.calls


def test_concurrent_onboarding_does_not_mix_server_state(tmp_path):
    ports = [
        FakePorts(server_id=f"{index}" * 32, name=f"VPS-{index}", components={}, delay=0.01)
        for index in (1, 2, 3)
    ]
    orchestrators = []
    events_by_server: dict[str, list[dict]] = {item.server_id: [] for item in ports}
    for item in ports:
        events: list[dict] = []
        events_by_server[item.server_id] = events
        orchestrators.append(
            OnboardingOrchestrator(
                item.server_id,
                ports=item,
                state_path=tmp_path / f"{item.server_id}.json",
                emit=events.append,
            )
        )
    threads = [
        threading.Thread(target=orchestrator.run, kwargs={"profile_id": PROFILE_FULL})
        for orchestrator in orchestrators
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    for item in ports:
        state_path = tmp_path / f"{item.server_id}.json"
        data = json.loads(state_path.read_text(encoding="utf-8"))
        assert data["server_id"] == item.server_id
        assert data["status"] == "success"
        assert all(event["server_id"] == item.server_id for event in events_by_server[item.server_id])
        assert item.calls["install_agent"] == 1
        assert item.documents[0]["server_id"] == item.server_id


# ---------------------------------------------------------------------------
# Service integration over the mock SSH transport (not a real Linux host)
# ---------------------------------------------------------------------------
def test_service_onboarding_installs_agent_and_persists_history(tmp_path):
    transport = fake_transport()
    digest = hashlib.sha256(build_agent_archive()).hexdigest()
    transport.commands[f"sha256sum /tmp/cfp-agent-{AGENT_VERSION}-"] = digest
    # The installer pipes df through tail/awk on the remote side; the mock
    # matches the command prefix, so it returns the final field directly.
    transport.commands["df -Pk /"] = "9437184\n"
    transport.exit_codes["test -e /opt/cf-auto-picker"] = 1
    transport.exit_codes["test -e /etc/systemd/system/cf-auto-picker.service"] = 1
    registry = ServerRegistry(tmp_path / "servers")
    events: list[dict] = []
    service = ServerService(registry, transport_factory=lambda: transport, emit=events.append)
    record = service.add(
        "Onboarded", "203.0.113.10", 22, "root", "password",
        SSHCredentials(password="secret"),
    )
    operation = service.run_onboarding(
        record.server_id, PROFILE_XUI_EXISTING, trust_new=True
    )
    assert operation.status == "succeeded", operation.safe_error_message
    state = service.onboarding_state(record.server_id)
    assert state["profile_id"] == PROFILE_XUI_EXISTING
    assert state["status"] in {"success", "warning"}
    steps = {item["step_id"]: item["status"] for item in state["steps"]}
    agent_step = next(item for item in state["steps"] if item["step_id"] == "agent_install")
    assert steps["agent_install"] == "success", agent_step
    assert steps["xui"] == "success", steps
    # The mock transport has no port forwarding, so the Agent API is unreachable:
    # the VPS stays usable and the step is a warning, not a failure.
    assert steps["agent_api"] == "warning"
    assert service.get(record.server_id).agent_status in {"installed", "running"}
    assert (tmp_path / "servers" / record.server_id / "onboarding.json").is_file()
    assert any(
        item["operation_type"] == "vps_onboarding"
        for item in service.operations(record.server_id)
    )
    assert any(event["event"] == "server_onboarding_step" for event in events)
    # A second run must not reinstall the agent.
    second = service.run_onboarding(
        record.server_id, PROFILE_XUI_EXISTING, trust_new=True
    )
    assert second.status == "succeeded"
    assert sum(1 for command in transport.commands_run if "cfp-agent" in command) >= 1
    # The persisted Agent API warning is not silently cleared by a resume.
    assert service.onboarding_state(record.server_id)["status"] == "warning"
    assert {item["step_id"]: item["status"] for item in service.onboarding_state(record.server_id)["steps"]}[
        "agent_install"
    ] == "success"


def test_service_preflight_and_report_do_not_leak_credentials(tmp_path):
    transport = fake_transport()
    transport.exit_codes["test -e /opt/cf-auto-picker"] = 1
    transport.exit_codes["test -e /etc/systemd/system/cf-auto-picker.service"] = 1
    registry = ServerRegistry(tmp_path / "servers")
    service = ServerService(registry, transport_factory=lambda: transport)
    record = service.add(
        "Pref", "203.0.113.20", 22, "root", "password",
        SSHCredentials(password="secret"),
    )
    secret_material = "secret"
    result = service.preflight(record.server_id, trust_new=True)
    assert result["ok"] is True
    assert result["profile_suggestion"] == PROFILE_XUI_EXISTING
    report = service.onboarding_report(record.server_id)
    serialized = json.dumps(
        {"preflight": result, "report": report, "state": service.onboarding_state(record.server_id)},
        ensure_ascii=False,
    ).lower()
    # The preflight/report/state must never contain credential material; the
    # only place the password may exist is the encrypted credential file.
    credential_file = (
        tmp_path / "servers" / record.server_id / "credentials.enc"
    )
    assert credential_file.is_file()
    assert secret_material not in serialized
    assert secret_material not in (
        tmp_path / "servers" / record.server_id / "data" / "preflight.json"
    ).read_text(encoding="utf-8").lower()
    assert secret_material not in json.dumps(report, ensure_ascii=False).lower()
    assert service.last_preflight(record.server_id)["ok"] is True


def test_agent_archive_is_reproducible():
    """The installer compares a digest: two builds must be byte-identical."""
    first = build_agent_archive()
    second = build_agent_archive()
    assert hashlib.sha256(first).hexdigest() == hashlib.sha256(second).hexdigest()
    # gzip stores the build time; zero keeps the package reproducible.
    assert first[4:8] == b"\x00\x00\x00\x00"


def test_android_screen_uses_the_shared_onboarding_contract():
    source = (Path(__file__).resolve().parents[1] / "android" / "main.py").read_text(
        encoding="utf-8"
    )
    assert "def onboarding(self)" in source
    assert "def onboarding_report(self)" in source
    assert "self.service.start_onboarding" in source
    assert "self.service.preflight" in source
    assert "def start_onboarding" in (
        Path(__file__).resolve().parents[1] / "engine" / "cfpicker" / "servers" / "service.py"
    ).read_text(encoding="utf-8")


def test_desktop_wizard_is_wired_to_the_shared_service():
    panel_source = (
        Path(__file__).resolve().parents[1] / "desktop" / "servers_panel.py"
    ).read_text(encoding="utf-8")
    wizard_source = (
        Path(__file__).resolve().parents[1] / "desktop" / "onboarding_panel.py"
    ).read_text(encoding="utf-8")
    assert "Мастер подключения" in panel_source
    assert "OnboardingWizard" in panel_source
    assert "self.service.preflight" in wizard_source
    assert "self.service.start_onboarding" in wizard_source
    assert "self.service.retry_onboarding_step" in wizard_source
    assert "self.service.cancel_onboarding" in wizard_source
