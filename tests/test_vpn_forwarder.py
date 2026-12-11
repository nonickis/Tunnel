"""TUN data plane: forwarder contract, hev process backend, probe, fail-closed.

Layers are named, not blurred:

* **unit** -- configuration rendering, discovery, supervision, status, failure
  classification, all with injected fakes;
* **real socket** -- the TCP probe against a local server (no TUN involved);
* **real process** -- the pinned ``hev-socks5-tunnel`` binary: its version, and
  its honest refusal when the process cannot create a Wintun adapter;
* **engine integration** -- a fake platform adapter proves the *ordering* rules
  (TUN, then forwarder, then real traffic, then CONNECTED) and the fail-closed
  reaction to a forwarder that dies;
* **none** claim that a kernel TUN carried traffic on this host: that is
  ``tools/vpn_tun_integration.py``, which needs an elevated process.
"""

from __future__ import annotations

import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from cfpicker.vpn import netif
from cfpicker.vpn.config import EngineSettings
from cfpicker.vpn.engine import VPNEngine
from cfpicker.vpn.errors import EngineRuntimeError, PlatformError
from cfpicker.vpn.forwarder import (
    ForwarderStatus,
    HevSocks5TunnelForwarder,
    TunForwarder,
    TunForwarderConfig,
    _classify_failure,
    find_hev_executable,
    find_wintun,
    forwarder_kind_available,
    probe_tcp_through_tun,
)
from cfpicker.vpn.monitor import ReconnectPolicy
from cfpicker.vpn import windows as windows_module
from cfpicker.vpn.platform import (
    PlatformAdapter,
    PlatformCapabilities,
    PlatformPlan,
    RouteSpec,
    TunnelSpec,
)
from test_vpn_engine import inbound_vless, make_env, make_profile

IS_WINDOWS = sys.platform.startswith("win")
BINARY = find_hev_executable()
needs_binary = pytest.mark.skipif(not BINARY, reason="hev-socks5-tunnel is not installed")


def config(**overrides) -> TunForwarderConfig:
    values = dict(
        tun_name="cfpicker-tun",
        tun_address="198.18.0.1",
        tun_prefix=24,
        mtu=1500,
        socks_port=1088,
    )
    values.update(overrides)
    return TunForwarderConfig(**values)


class FakeProcess:
    """Minimal ``subprocess.Popen`` stand-in: alive until killed."""

    next_pid = 5000

    def __init__(self, *, exit_after: int | None = None) -> None:
        FakeProcess.next_pid += 1
        self.pid = FakeProcess.next_pid
        self.returncode: int | None = None
        self.killed = False
        self.stdout = None
        self.stderr = None
        self._exit_after = exit_after
        self._polls = 0

    def poll(self):
        if self.returncode is not None:
            return self.returncode
        self._polls += 1
        if self._exit_after is not None and self._polls > self._exit_after:
            self.returncode = 3
        return self.returncode

    def wait(self, timeout=None):
        deadline = time.monotonic() + float(timeout if timeout is not None else 5.0)
        while time.monotonic() < deadline:
            if self.returncode is not None:
                return self.returncode
            time.sleep(0.01)
        raise subprocess.TimeoutExpired("fake-process", timeout or 5.0)

    def kill(self):
        self.killed = True
        self.returncode = -9


@pytest.fixture(autouse=True)
def no_real_kill(monkeypatch):
    """Never let a fake pid reach taskkill: it could name a real process."""
    monkeypatch.setattr(
        "cfpicker.vpn.forwarder._terminate_tree", lambda process: process.kill()
    )


class FakeForwarder(TunForwarder):
    kind = "fake"

    def __init__(self) -> None:
        self.running = False
        self.starts = 0
        self.stops = 0
        self.fail = False

    @property
    def config(self):
        return None

    def start(self, cfg, *, timeout=20.0):
        self.starts += 1
        if self.fail:
            raise PlatformError("cannot start", kind="forwarder_start_failed")
        self.running = True
        return self.status()

    def stop(self, *, timeout=10.0):
        self.running = False
        self.stops += 1
        return self.status()

    def is_running(self) -> bool:
        return self.running

    def status(self) -> ForwarderStatus:
        return ForwarderStatus(
            running=self.running,
            kind=self.kind,
            tun_name="tun0",
            rx_bytes=1024 if self.running else 0,
            tx_bytes=2048 if self.running else 0,
            counters_source="fake",
        )


class TunAdapter(PlatformAdapter):
    """Platform adapter with a TUN, a forwarder and an injectable probe result."""

    name = "tun-fake"

    def __init__(self, *, plane: dict | None = None) -> None:
        self.tunnel_forwarder = FakeForwarder()
        self.plane = plane if plane is not None else {"ok": True, "verified": True, "detail": "probe ok", "target": "1.1.1.1:80"}
        self.applied: list[PlatformPlan] = []
        self.teardowns = 0
        self.plane_calls = 0
        self.allow_changes = None

    def probe(self) -> PlatformCapabilities:
        return PlatformCapabilities(platform="windows", tun=True, data_plane_probe=True)

    def plan(self, cfg, *, mode="proxy-only", probe_target="", server_ip="", gateway=""):
        return PlatformPlan(
            mode="tun",
            proxy_port=cfg.inbound.port,
            tunnel=TunnelSpec(name="tun0", address="198.18.0.1", prefix=24, mtu=1500),
            probe_targets=(probe_target,) if probe_target else (),
        )

    def apply(self, plan, *, allow_system_changes=False):
        self.applied.append(plan)
        self.allow_changes = allow_system_changes
        self.tunnel_forwarder.start(None)
        return {"mode": plan.mode, "applied": True, "system_changes": []}

    def teardown(self):
        self.teardowns += 1
        self.tunnel_forwarder.stop()
        return {"restored": True}

    def forwarder(self):
        return self.tunnel_forwarder

    def verify_data_plane(self, plan, *, timeout=8.0):
        self.plane_calls += 1
        return dict(self.plane)


# --------------------------------------------------------------- 1. rendering
def test_yaml_matches_the_upstream_schema():
    text = config().to_hev_yaml()
    assert "tunnel:" in text and "socks5:" in text and "misc:" in text
    assert "  name: cfpicker-tun" in text
    assert "  mtu: 1500" in text
    assert "  ipv4: 198.18.0.1" in text
    assert "  port: 1088" in text
    assert "  address: 127.0.0.1" in text
    assert "  udp: 'udp'" in text
    # A silent forwarder is undiagnosable; the log must reach our pipes.
    assert "  log-file: stderr" in text


def test_yaml_omits_ipv6_and_switches_udp_mode():
    text = config(udp=False).to_hev_yaml()
    assert "ipv6" not in text
    assert "udp: 'tcp'" in text
    assert "  ipv6: 'fc00::1'" in config(tun_ipv6="fc00::1").to_hev_yaml()


def test_socks_port_is_injectable_per_connection():
    assert config().with_socks_port(9999).socks_port == 9999
    assert config().with_socks_port(9999).tun_name == "cfpicker-tun"


# --------------------------------------------------------------- 2. discovery
def test_executable_override_is_honoured(tmp_path, monkeypatch):
    fake = tmp_path / "hev-socks5-tunnel.exe"
    fake.write_text("stub", encoding="utf-8")
    monkeypatch.setenv("CFP_HEV_TUNNEL_PATH", str(fake))
    assert find_hev_executable() == str(fake)


def test_missing_executable_is_reported_not_assumed(monkeypatch, tmp_path):
    monkeypatch.setenv("CFP_HEV_TUNNEL_PATH", str(tmp_path / "nope.exe"))
    monkeypatch.setattr("cfpicker.vpn.forwarder.bundled_dirs", lambda: [tmp_path / "absent"])
    monkeypatch.setattr("shutil.which", lambda name: None)
    monkeypatch.delenv("CFP_HEV_TUNNEL_PATH", raising=False)
    assert find_hev_executable("") == ""
    forwarder = HevSocks5TunnelForwarder(executable="")
    with pytest.raises(PlatformError) as caught:
        forwarder.start(config(), timeout=0.2)
    assert caught.value.kind == "forwarder_unavailable"


@needs_binary
def test_binary_bundle_is_complete():
    available, reason = forwarder_kind_available()
    if IS_WINDOWS:
        assert find_wintun(BINARY), "wintun.dll must ship next to the executable"
    assert isinstance(available, bool) and reason


# ---------------------------------------------------------- 3. supervision
def test_start_then_stop_with_an_injected_process(tmp_path):
    calls: list[list[str]] = []
    process = FakeProcess()

    def popen(args, **kwargs):
        calls.append(list(args))
        return process

    forwarder = HevSocks5TunnelForwarder(
        executable=BINARY or "hev-socks5-tunnel",
        workdir=tmp_path,
        popen_factory=popen,
        ready_probe=lambda cfg, timeout: True,
        counters=lambda cfg: {"rx_bytes": 10, "tx_bytes": 20, "rx_packets": 1, "tx_packets": 2, "source": "fake", "up": True},
        creation_flags={},
    )
    forwarder._require_bundle = lambda: None  # the fake process is the subject here
    status = forwarder.start(config(), timeout=1.0)
    assert status.running and status.pid == process.pid
    assert calls and calls[0][1].endswith("hev-socks5-tunnel.yml")
    stats = forwarder.get_stats()
    assert stats["rx_bytes"] == 10 and stats["counters_source"] == "fake"
    assert forwarder.is_running()

    stopped = forwarder.stop()
    assert not stopped.running
    assert process.killed


def test_forwarder_that_exits_during_startup_is_not_running(tmp_path):
    process = FakeProcess(exit_after=0)

    forwarder = HevSocks5TunnelForwarder(
        executable=BINARY or "hev-socks5-tunnel",
        workdir=tmp_path,
        popen_factory=lambda args, **kwargs: process,
        ready_probe=lambda cfg, timeout: False,
        creation_flags={},
    )
    forwarder._require_bundle = lambda: None
    with pytest.raises(PlatformError) as caught:
        forwarder.start(config(), timeout=2.0)
    assert caught.value.kind in {"forwarder_start_failed", "tunnel_open_failed"}
    assert forwarder.is_running() is False


def test_start_timeout_terminates_the_process(tmp_path):
    process = FakeProcess()

    forwarder = HevSocks5TunnelForwarder(
        executable=BINARY or "hev-socks5-tunnel",
        workdir=tmp_path,
        popen_factory=lambda args, **kwargs: process,
        ready_probe=lambda cfg, timeout: False,
        creation_flags={},
    )
    forwarder._require_bundle = lambda: None
    started = time.monotonic()
    with pytest.raises(PlatformError) as caught:
        forwarder.start(config(), timeout=0.3)
    assert caught.value.kind == "forwarder_start_timeout"
    assert time.monotonic() - started < 5.0
    assert process.killed


def test_watchdog_reports_an_unexpected_exit(tmp_path):
    process = FakeProcess()
    seen: list[ForwarderStatus] = []

    forwarder = HevSocks5TunnelForwarder(
        executable=BINARY or "hev-socks5-tunnel",
        workdir=tmp_path,
        popen_factory=lambda args, **kwargs: process,
        ready_probe=lambda cfg, timeout: True,
        on_crash=seen.append,
        creation_flags={},
    )
    forwarder._require_bundle = lambda: None
    forwarder.start(config(), timeout=1.0)
    process.returncode = 7  # the child dies on its own
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline and not seen:
        time.sleep(0.02)
    assert seen, "the watchdog must report the crash"
    assert seen[0].crash and seen[0].exit_code == 7
    assert not forwarder.is_running()


@pytest.mark.parametrize(
    "output,kind",
    [
        ("socks5 tunnel open (No error)", "tunnel_open_failed"),
        ("wintun.dll not found", "driver_missing"),
        ("requires administrator privileges", "elevation_required"),
        ("something unexpected", "forwarder_start_failed"),
    ],
)
def test_failure_classification(output, kind):
    assert _classify_failure(output) == kind


# ------------------------------------------------------------- 4. TCP probe
def test_tcp_probe_reaches_a_real_socket():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]

    def serve():
        connection, _ = server.accept()
        connection.recv(64)
        connection.sendall(b"HTTP/1.0 200 OK\r\n\r\nok")
        connection.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    result = probe_tcp_through_tun(
        "127.0.0.1",
        port,
        source_address="",
        timeout=3.0,
        request="GET / HTTP/1.0\r\n\r\n",
        expect="200 OK",
    )
    server.close()
    assert result.ok, result.detail
    assert "200 OK" in result.payload


def test_tcp_probe_fails_on_a_closed_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    result = probe_tcp_through_tun("127.0.0.1", port, source_address="", timeout=1.5)
    assert result.ok is False and result.detail


# ----------------------------------------------------------- 5. interface facts
@pytest.mark.skipif(not IS_WINDOWS, reason="GetIfEntry2 is Windows only")
def test_windows_interface_counters_are_real():
    interfaces = netif.windows_interfaces()
    assert interfaces, "GetIfEntry2 reported no interface at all"
    assert all(item.source == "GetIfEntry2" for item in interfaces)
    named = [item for item in interfaces if item.name.strip()]
    assert named and any(item.mtu > 0 for item in named)
    assert netif.interface_exists("definitely-not-an-interface") is False


@needs_binary
def test_real_forwarder_reports_its_version():
    forwarder = HevSocks5TunnelForwarder(BINARY)
    assert forwarder.version().startswith("2.")


@needs_binary
@pytest.mark.skipif(not IS_WINDOWS, reason="Wintun adapter creation is Windows only")
@pytest.mark.skipif(
    __import__("cfpicker.vpn.windows", fromlist=["is_elevated"]).is_elevated(),
    reason="an elevated process would really create an adapter; covered by tools/vpn_tun_integration.py",
)
def test_real_forwarder_refuses_without_elevation(tmp_path):
    forwarder = HevSocks5TunnelForwarder(BINARY, workdir=tmp_path)
    with pytest.raises(PlatformError) as caught:
        forwarder.start(config(), timeout=5.0)
    assert caught.value.kind == "elevation_required"
    assert not forwarder.is_running()


# ------------------------------------------------------ 6. engine integration
def test_engine_requires_a_verified_data_plane_before_connected(tmp_path):
    adapter = TunAdapter()
    engine, profiles, runtimes = make_env(tmp_path, adapter=adapter)
    profile = make_profile(profiles, inbound_vless())

    status = engine.connect(profile.profile_id, mode="tun", allow_system_changes=True)

    assert status["state"] == "CONNECTED"
    assert status["mode"] == "tun"
    assert adapter.plane_calls == 1
    assert status["data_plane"]["verified"] is True
    assert status["forwarder"]["running"] is True
    assert any(item["check"] == "data_plane" and item["ok"] for item in status["checks"])
    assert adapter.applied and adapter.applied[0].probe_targets == ("1.1.1.1:80",)
    assert adapter.tunnel_forwarder.starts == 1


def test_failed_data_plane_never_reports_connected(tmp_path):
    adapter = TunAdapter(plane={"ok": False, "verified": False, "detail": "no traffic through tun"})
    engine, profiles, runtimes = make_env(tmp_path, adapter=adapter)
    profile = make_profile(profiles, inbound_vless())

    with pytest.raises(EngineRuntimeError) as caught:
        engine.connect(profile.profile_id, mode="tun", allow_system_changes=True)

    assert caught.value.kind == "dataplane_failed"
    assert engine.state.value == "FAILED"
    assert adapter.teardowns >= 1
    assert runtimes and runtimes[-1].stopped >= 1
    assert status_has_no_tunnel(engine)


def status_has_no_tunnel(engine: VPNEngine) -> bool:
    status = engine.get_status()
    return status["connected"] is False and status["profile_id"] == ""


def test_forwarder_death_fails_closed(tmp_path):
    adapter = TunAdapter()
    policy = ReconnectPolicy(max_attempts=0, health_interval=0.05)
    engine, profiles, runtimes = make_env(tmp_path, adapter=adapter, policy=policy)
    profile = make_profile(profiles, inbound_vless())

    engine.connect(profile.profile_id, mode="tun", allow_system_changes=True)
    assert engine.state.value == "CONNECTED"
    runtime = runtimes[-1]

    adapter.tunnel_forwarder.running = False  # the forwarder dies, the engine does not
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline and engine.state.value != "FAILED":
        time.sleep(0.02)

    assert engine.state.value == "FAILED", "a dead forwarder must not leave CONNECTED"
    assert runtime.stopped >= 1, "the engine must be stopped too"
    assert adapter.teardowns >= 1, "routes and the adapter must be removed"
    assert engine.get_status()["last_error"]["kind"] == "forwarder_down"


def test_windows_apply_and_teardown_order(monkeypatch, tmp_path):
    """The elevated-only path, exercised without elevation: order is the contract."""
    events: list[tuple] = []

    class FakeHev:
        kind = "hev-socks5-tunnel"

        def __init__(self, executable="", **kwargs):
            self._config = None
            self.running = False

        def start(self, cfg, *, timeout=20.0):
            events.append(("forwarder-start", cfg.socks_port))
            self._config = cfg
            self.running = True
            return ForwarderStatus(running=True, kind=self.kind, pid=1, tun_name=cfg.tun_name)

        def stop(self, *, timeout=10.0):
            events.append(("forwarder-stop",))
            self.running = False
            return ForwarderStatus(running=False, kind=self.kind)

        def is_running(self):
            return self.running

        def status(self):
            return ForwarderStatus(running=self.running, kind=self.kind)

    monkeypatch.setattr(windows_module, "is_elevated", lambda: True)
    monkeypatch.setattr(windows_module, "HevSocks5TunnelForwarder", FakeHev)
    monkeypatch.setattr(windows_module, "find_hev_executable", lambda *a: "C:/fake/hev.exe")
    # The old no-argument find_wintun shadowed this call and raised TypeError.
    monkeypatch.setattr(windows_module, "find_wintun", lambda *a, **k: "C:/fake/wintun.dll")
    monkeypatch.setattr(windows_module.netif, "interface_index", lambda name: 42)
    monkeypatch.setattr(windows_module.netif, "interface_counters", lambda name: None)
    # The adapter is read back from the OS after netsh; without a real adapter the
    # plan points at nothing, so the read-back is stubbed the same way netsh is.
    monkeypatch.setattr(windows_module.netif, "interface_exists", lambda name: True)
    monkeypatch.setattr(windows_module.netif, "interface_addresses", lambda name: ["198.18.0.1"])
    monkeypatch.setattr(
        windows_module.netif,
        "set_interface_mtu",
        lambda name, mtu, **k: (events.append(("mtu",)), {"applied": True})[1],
    )
    monkeypatch.setattr(
        windows_module.netif,
        "set_ipv4_address",
        lambda *a, **k: (events.append(("address",)), {"exit_code": 0, "command": []})[1],
    )
    monkeypatch.setattr(
        windows_module.netif,
        "delete_wintun_adapter",
        lambda name, dll=None: (events.append(("adapter-delete",)), {"deleted": True})[1],
    )
    commands: list[list[str]] = []

    def runner(command, **kwargs):
        commands.append(command)
        events.append(("route",))
        return subprocess.CompletedProcess(command, 0, b"", b"")

    adapter = windows_module.WindowsPlatformAdapter(journal_dir=tmp_path, run=runner)
    plan = PlatformPlan(
        mode="tun",
        proxy_port=1088,
        tunnel=TunnelSpec(name="cfpicker-tun", address="198.18.0.1", prefix=24, mtu=1500),
        routes=(RouteSpec(destination="1.1.1.1", prefix=32, gateway="198.18.0.1"),),
        probe_targets=("1.1.1.1:80",),
    )
    applied = adapter.apply(plan, allow_system_changes=True)
    assert applied["applied"] is True
    kinds = [item[0] for item in events]
    assert kinds.index("forwarder-start") < kinds.index("address") < kinds.index("route")
    assert adapter.forwarder_running() is True
    assert any("if" in command for command in commands), "the route must be bound to the adapter"

    torn = adapter.teardown()
    after = [item[0] for item in events]
    assert after.index("forwarder-stop") > after.index("route")
    assert after[-1] == "adapter-delete"
    assert any(item.get("action") == "forwarder-stop" for item in torn["system_changes"])
    assert adapter.forwarder() is None and adapter.forwarder_running() is False


def test_teardown_ignores_a_ghost_adapter(monkeypatch, tmp_path):
    """GetIfEntry2 keeps listing a device that is being removed.

    Treating that as a leftover made teardown report ``adapter_removed=False`` on
    a machine that had no adapter left at all.
    """
    monkeypatch.setattr(windows_module.netif, "present_adapter", lambda name: None)
    monkeypatch.setattr(windows_module.netif, "interface_exists", lambda name: True)
    monkeypatch.setattr(
        windows_module.netif,
        "delete_wintun_adapter",
        lambda name, dll=None: {"deleted": False, "reason": "already removed"},
    )
    adapter = windows_module.WindowsPlatformAdapter(
        journal_dir=tmp_path, run=lambda *a, **k: None
    )
    assert adapter.teardown()["adapter_removed"] is True


def test_windows_apply_requires_confirmation(tmp_path):
    adapter = windows_module.WindowsPlatformAdapter(journal_dir=tmp_path, run=lambda *a, **k: None)
    plan = PlatformPlan(
        mode="tun",
        proxy_port=1088,
        tunnel=TunnelSpec(name="cfpicker-tun", address="198.18.0.1", prefix=24, mtu=1500),
    )
    with pytest.raises(PlatformError) as caught:
        adapter.apply(plan, allow_system_changes=False)
    assert caught.value.kind == "confirmation_required"


def test_default_mode_does_not_demand_elevation(tmp_path):
    """A TUN that needs elevation is not auto-selected: no UAC on plain connect."""

    class UnelevatedAdapter(PlatformAdapter):
        name = "windows-unelevated"

        def probe(self):
            return PlatformCapabilities(
                platform="windows",
                tun=True,
                requires_elevation=True,
                elevation_present=False,
                data_plane_probe=True,
            )

        def plan(self, cfg, *, mode="proxy-only", probe_target="", server_ip="", gateway=""):
            assert mode == "proxy-only"
            return PlatformPlan(mode="proxy-only", proxy_port=cfg.inbound.port)

        def apply(self, plan, *, allow_system_changes=False):
            return {"mode": plan.mode, "applied": False}

        def teardown(self):
            return {"restored": True}

    adapter = UnelevatedAdapter()
    engine, profiles, _ = make_env(tmp_path, adapter=adapter)
    profile = make_profile(profiles, inbound_vless())
    status = engine.connect(profile.profile_id)
    assert status["mode"] == "proxy-only"
    assert status["forwarder"] is None


def test_probe_target_is_configurable_and_validated():
    assert EngineSettings().tun_probe_target == "1.1.1.1:80"
    with pytest.raises(ValueError):
        EngineSettings(tun_probe_target="1.1.1.1")
    with pytest.raises(ValueError):
        EngineSettings(data_plane_timeout=0)


def test_assign_ipv4_rejects_a_non_address():
    """The adapter address comes from a profile; it must never reach the API raw."""
    result = netif.assign_ipv4("cfpicker-tun", "not-an-ip", 32)
    assert result["applied"] is False
    assert "IPv4" in result["reason"]


def test_assign_ipv4_reports_a_missing_adapter():
    result = netif.assign_ipv4("cfpicker-tun-does-not-exist", "198.18.0.1", 32)
    assert result["applied"] is False
    assert "present" in result["reason"]


def test_set_interface_mtu_uses_the_subinterface_command():
    commands: list[list[str]] = []

    def runner(command, **kwargs):
        commands.append(command)
        return subprocess.CompletedProcess(command, 0, b"", b"")

    result = netif.set_interface_mtu("cfpicker-tun", 1500, run=runner)
    assert result["applied"] is True
    command = commands[0]
    assert "set" in command and "subinterface" in command
    assert "interface=cfpicker-tun" in command and "mtu=1500" in command


def test_present_adapter_requires_an_exact_name(monkeypatch):
    monkeypatch.setattr(
        netif,
        "windows_adapters",
        lambda: [{"name": "cfpicker-tun 1", "guid": "{1}", "addresses": [], "index": 5}],
    )
    assert netif.present_adapter("cfpicker-tun") is None
    assert netif.present_adapter("cfpicker-tun 1")["index"] == 5
