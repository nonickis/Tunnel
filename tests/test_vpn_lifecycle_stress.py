"""Lifecycle and reconnect stress tests on fakes.

These tests never touch a NIC, a route or a process: the runtime, the platform
adapter and the health checker are all fakes.  They prove the *engine's*
bookkeeping -- that ten cycles leave nothing behind, that a crash fails closed,
that an exception in the middle of `apply` still tears the previous state down.

They do **not** prove that traffic crosses a real TUN; that is the evening E2E.
"""

from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest

from cfpicker.clients.store import ClientProfileStore
from cfpicker.vpn.engine import VPNEngine
from cfpicker.vpn.errors import PlatformError, VPNError
from cfpicker.vpn.health import HealthResult
from cfpicker.vpn.monitor import ReconnectPolicy
from cfpicker.vpn.platform import PlatformAdapter, PlatformCapabilities, PlatformPlan, RouteSpec, TunnelSpec
from cfpicker.vpn.runtime import RuntimeDescriptor, RuntimeStatus, XrayRuntime
from cfpicker.vpn.states import VPNState

from test_vpn_engine import FakeRuntime, StubHealth, inbound_vless, make_profile


class RecordingAdapter(PlatformAdapter):
    """A platform adapter that records what the engine asked it to do."""

    name = "recording"

    def __init__(self, *, fail_apply: bool = False) -> None:
        self.fail_apply = fail_apply
        self.applies: list[PlatformPlan] = []
        self.teardowns = 0
        self.active = False

    def probe(self) -> PlatformCapabilities:
        return PlatformCapabilities(platform="recording", tun=True, route_control=True)

    def plan(self, config, *, mode="proxy-only", probe_target="", server_ip="", gateway=""):
        if mode != "tun":
            return PlatformPlan(mode="proxy-only", proxy_port=config.inbound.port)
        return PlatformPlan(
            mode="tun",
            proxy_port=config.inbound.port,
            tunnel=TunnelSpec(name="cfpicker-tun", address="198.18.0.1", prefix=24, mtu=1500),
            routes=(
                RouteSpec(destination="0.0.0.0", prefix=1, gateway="0.0.0.0", interface="cfpicker-tun"),
                RouteSpec(destination="128.0.0.0", prefix=1, gateway="0.0.0.0", interface="cfpicker-tun"),
                RouteSpec(
                    destination=server_ip or "203.0.113.10",
                    prefix=32,
                    gateway="192.168.0.1",
                    interface="Ethernet",
                    purpose="bypass",
                    interface_index=14,
                ),
            ),
        )

    def apply(self, plan, *, allow_system_changes=False):
        if self.fail_apply:
            raise PlatformError("apply failed halfway", kind="apply_failed")
        self.applies.append(plan)
        self.active = True
        return {"mode": plan.mode, "applied": True, "system_changes": []}

    def teardown(self):
        self.teardowns += 1
        self.active = False
        return {"restored": True, "system_changes": [], "adapter_removed": True}

    def status(self):
        return {"adapter": self.name, "active": self.active}


def make_engine(tmp_path: Path, *, adapter=None, runtime=None, health=None):
    store = ClientProfileStore(tmp_path / "p")
    profile = make_profile(store, inbound_vless())
    engine = VPNEngine(
        store,
        runtime_factory=runtime or FakeRuntime,
        adapter=adapter or RecordingAdapter(),
        health=health or StubHealth(),
        policy=ReconnectPolicy(max_attempts=2, base_delay=0.0),
        platform_name="recording",
    )
    engine.initialize()
    return engine, profile


def test_ten_connect_cycles_leave_nothing_behind(tmp_path: Path):
    adapter = RecordingAdapter()
    engine, profile = make_engine(tmp_path, adapter=adapter)
    for _ in range(10):
        status = engine.connect(profile.profile_id, mode="tun", allow_system_changes=True)
        assert status["state"] in {"connected", "CONNECTED"}
        engine.disconnect()
        assert not adapter.active
    assert adapter.teardowns == 10
    assert len(adapter.applies) == 10
    assert engine.get_status()["state"] in {"disconnected", "DISCONNECTED"}
    engine.shutdown()


def test_a_second_connect_without_disconnect_is_rejected(tmp_path: Path):
    engine, profile = make_engine(tmp_path)
    engine.connect(profile.profile_id, mode="tun", allow_system_changes=True)
    with pytest.raises(VPNError):
        engine.connect(profile.profile_id, mode="tun", allow_system_changes=True)
    engine.disconnect()
    engine.shutdown()


def test_disconnect_during_the_health_check_cleans_up(tmp_path: Path):
    entered = threading.Event()
    release = threading.Event()

    class SlowHealth:
        def check(self, host, port):
            entered.set()
            release.wait(5)
            return HealthResult(ok=True, latency_ms=1.0, detail="slow", checked_at=time.time())

    adapter = RecordingAdapter()
    engine, profile = make_engine(tmp_path, adapter=adapter, health=SlowHealth())

    def run_connect():
        try:
            engine.connect(profile.profile_id, mode="tun", allow_system_changes=True)
        except Exception:  # noqa: BLE001 - a cancelled connect may raise
            pass

    worker = threading.Thread(target=run_connect, daemon=True)
    worker.start()
    assert entered.wait(5), "the health check never ran"
    engine.disconnect()
    release.set()
    worker.join(10)
    assert not adapter.active
    assert engine.get_status()["state"] in {"disconnected", "DISCONNECTED"}
    engine.shutdown()


def test_a_failed_apply_still_tears_the_platform_down(tmp_path: Path):
    adapter = RecordingAdapter(fail_apply=True)
    engine, profile = make_engine(tmp_path, adapter=adapter)
    with pytest.raises(Exception):
        engine.connect(profile.profile_id, mode="tun", allow_system_changes=True)
    assert adapter.teardowns >= 1
    assert engine.get_status()["state"] in {"failed", "FAILED", "disconnected", "DISCONNECTED"}
    engine.shutdown()


def test_a_crash_is_followed_by_a_real_reconnect(tmp_path: Path):
    adapter = RecordingAdapter()
    engine, profile = make_engine(tmp_path, adapter=adapter)
    engine.connect(profile.profile_id, mode="tun", allow_system_changes=True)
    engine._on_runtime_crash(  # noqa: SLF001 - the watchdog calls exactly this
        RuntimeStatus(running=False, pid=None, exit_code=1, last_error="xray died")
    )
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        if any(entry.get("kind") == "reconnected" for entry in engine.diagnostics.entries()):
            break
        time.sleep(0.05)
    kinds = [entry.get("kind") for entry in engine.diagnostics.entries()]
    assert "reconnected" in kinds, kinds
    assert engine.get_status()["state"] in {"connected", "CONNECTED"}
    engine.disconnect()
    engine.shutdown()


def test_a_crash_that_cannot_recover_fails_closed_then_connects_again(tmp_path: Path):
    adapter = RecordingAdapter()
    engine, profile = make_engine(tmp_path, adapter=adapter)
    engine.connect(profile.profile_id, mode="tun", allow_system_changes=True)
    # Every restart attempt now fails: the engine must end up not connected and
    # must have restored the platform instead of leaving routes behind.
    engine._active.runtime.fail_start = True  # noqa: SLF001 - the engine cannot restart
    engine._on_runtime_crash(  # noqa: SLF001
        RuntimeStatus(running=False, pid=None, exit_code=1, last_error="xray died")
    )
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline and engine.get_status()["state"] in {"connected", "CONNECTED"}:
        time.sleep(0.05)
    assert engine.get_status()["state"] not in {"connected", "CONNECTED"}
    assert adapter.active is False, "a failed reconnect must restore the platform"

    status = engine.connect(profile.profile_id, mode="tun", allow_system_changes=True)
    assert status["state"] in {"connected", "CONNECTED"}
    engine.disconnect()
    engine.shutdown()


def test_a_dead_forwarder_fails_closed_immediately(tmp_path: Path):
    adapter = RecordingAdapter()
    engine, profile = make_engine(tmp_path, adapter=adapter)
    engine.connect(profile.profile_id, mode="tun", allow_system_changes=True)
    engine._on_forwarder_down()  # noqa: SLF001 - the monitor calls exactly this
    assert engine.get_status()["state"] not in {"connected", "CONNECTED"}
    assert adapter.active is False, "a dead forwarder must restore the routes before anything else"
    assert any(entry.get("kind") == "forwarder_down" for entry in engine.diagnostics.entries())
    engine.shutdown()


def test_every_plan_has_unique_destinations(tmp_path: Path):
    adapter = RecordingAdapter()
    engine, profile = make_engine(tmp_path, adapter=adapter)
    for _ in range(5):
        engine.connect(profile.profile_id, mode="tun", allow_system_changes=True)
        engine.disconnect()
    for plan in adapter.applies:
        destinations = [(route.destination, route.prefix) for route in plan.routes]
        assert len(destinations) == len(set(destinations))


def test_the_bypass_route_is_present_in_every_tun_plan(tmp_path: Path):
    adapter = RecordingAdapter()
    engine, profile = make_engine(tmp_path, adapter=adapter)
    engine.connect(profile.profile_id, mode="tun", allow_system_changes=True)
    plan = adapter.applies[-1]
    bypass = [route for route in plan.routes if route.purpose == "bypass"]
    assert len(bypass) == 1
    assert bypass[0].interface_index != 0, "a bypass route without a physical index loops"
    engine.disconnect()
    engine.shutdown()


def test_shutdown_after_a_failed_connect_does_not_raise(tmp_path: Path):
    adapter = RecordingAdapter(fail_apply=True)
    engine, profile = make_engine(tmp_path, adapter=adapter)
    with pytest.raises(Exception):
        engine.connect(profile.profile_id, mode="tun", allow_system_changes=True)
    engine.shutdown()
    assert engine.get_status()["state"] in {
        "disconnected",
        "DISCONNECTED",
        "failed",
        "FAILED",
        "stopped",
        "STOPPED",
    }
