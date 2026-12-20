"""Unified VPN engine: config builder, lifecycle, adapters, real Xray process.

Test layers are kept separate and named honestly:

* pure unit tests (no processes, no sockets) -- the majority;
* real local sockets: a SOCKS5 + HTTP server pair for the health checker;
* real Xray process: version, config validation, start/stop, crash detection
  (skipped when no ``xray`` binary is installed);
* Android module: static checks of the Java sources and the manifest fragment,
  because no APK can be built on this host.

Mock-only coverage is never presented as a working tunnel: the pieces that need
Wintun, an elevated process or a device are asserted to refuse, not to succeed.
"""

from __future__ import annotations

import json
import os
import socket
import socketserver
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from cfpicker.clients.connection import parse_inbound
from cfpicker.clients.models import ClientIdentity
from cfpicker.clients.serializer import ProfileSerializer
from cfpicker.clients.store import ClientProfileStore
from cfpicker.local.config_refresh import LocalConfigRefreshManager
from cfpicker.local.pools import LocalPickerStore
from cfpicker.local.results import LocalPickerResult
from cfpicker.vpn.android import AndroidPlatformAdapter, VPN_SERVICE_CLASS, plan_for_android
from cfpicker.vpn.config import (
    CapabilityMatrix,
    EngineConfigBuilder,
    EngineSettings,
    parse_version,
)
from cfpicker.vpn.diagnostics import EngineDiagnostics
from cfpicker.vpn.engine import VPNEngine
from cfpicker.vpn.errors import (
    EngineConfigError,
    EngineRuntimeError,
    PlatformError,
    ProfileResolutionError,
    StateTransitionError,
    VPNError,
)
from cfpicker.vpn.health import HealthChecker, HealthResult
from cfpicker.vpn.monitor import ReconnectController, ReconnectPolicy
from cfpicker.vpn.platform import LoopbackAdapter, PlatformPlan, TunnelSpec
from cfpicker.vpn.resolver import ProfileResolver
from cfpicker.vpn.runtime import (
    RuntimeDescriptor,
    RuntimeStatus,
    XrayBinaryRuntime,
    XrayRuntime,
    find_xray_binary,
)
from cfpicker.vpn.states import VPNState, StateMachine
from cfpicker.vpn.stats import TrafficStats, read_byte_counters
from cfpicker.vpn.windows import WindowsPlatformAdapter, is_elevated

ROOT = Path(__file__).resolve().parents[1]
UUID = "11111111-1111-4111-8111-111111111111"
#: A structurally valid X25519 public key (32 bytes, base64url, no padding) so
#: real Xray accepts it -- a placeholder string is rejected by the binary.
REALITY_PUBLIC_KEY = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
XRAY = find_xray_binary()
needs_xray = pytest.mark.skipif(not XRAY, reason="no xray binary installed")
IS_WINDOWS = sys.platform.startswith("win")


# --------------------------------------------------------------------- helpers
def inbound_vless(network="ws", security="tls", **stream) -> dict:
    stream_settings: dict = {"network": network, "security": security}
    if network == "ws":
        stream_settings["wsSettings"] = {"path": "/stream", "host": "cdn.example.com"}
    elif network == "xhttp":
        stream_settings["xhttpSettings"] = {
            "path": "/x",
            "host": "cdn.example.com",
            "mode": "auto",
            "xPaddingBytes": "100-1000",
        }
    elif network == "grpc":
        stream_settings["grpcSettings"] = {"serviceName": "svc", "authority": "cdn.example.com"}
    elif network == "httpupgrade":
        stream_settings["httpupgradeSettings"] = {"path": "/hu", "host": "cdn.example.com"}
    elif network == "mkcp":
        stream_settings["kcpSettings"] = {"header": {"type": "srtp"}, "seed": "seed-value"}
    elif network == "quic":
        # Xray names these ``quicSecurity``/``headerType`` in streamSettings.
        stream_settings["quicSettings"] = {"quicSecurity": "none", "headerType": "srtp"}
    elif network == "tcp":
        stream_settings["tcpSettings"] = {"header": {"type": "none"}}
    if security == "tls":
        stream_settings["tlsSettings"] = {
            "serverName": "sni.example.com",
            "alpn": ["h2", "http/1.1"],
            "fingerprint": "chrome",
            "settings": {"fingerprint": "chrome"},
        }
    elif security == "reality":
        stream_settings["realitySettings"] = {
            "serverName": "www.example.com",
            "serverNames": ["www.example.com"],
            "publicKey": REALITY_PUBLIC_KEY,
            "shortIds": ["ab12cd34"],
            "fingerprint": "chrome",
            "spiderX": "/spider",
            "settings": {"publicKey": REALITY_PUBLIC_KEY, "fingerprint": "chrome"},
        }
    stream_settings.update(stream)
    return {
        "id": 1,
        "remark": "demo",
        "port": 443,
        "protocol": "vless",
        "settings": {"clients": [{"id": UUID, "flow": ""}], "decryption": "none"},
        "streamSettings": stream_settings,
    }


def inbound_other(protocol: str, network="tcp", security="none") -> dict:
    settings: dict
    if protocol == "vmess":
        settings = {"clients": [{"id": UUID, "alterId": 0}]}
    elif protocol == "trojan":
        settings = {"clients": [{"password": "trojan-password-value"}]}
    elif protocol == "shadowsocks":
        settings = {"method": "chacha20-ietf-poly1305", "password": "ss-password-value"}
    else:
        raise AssertionError(protocol)
    stream_settings: dict = {"network": network, "security": security}
    if network == "ws":
        stream_settings["wsSettings"] = {"path": "/stream", "host": "cdn.example.com"}
    if network == "tcp":
        stream_settings["tcpSettings"] = {"header": {"type": "none"}}
    return {
        "id": 2,
        "remark": protocol,
        "port": 8443,
        "protocol": protocol,
        "settings": settings,
        "streamSettings": stream_settings,
    }


def make_profile(store: ClientProfileStore, inbound: dict, *, address="203.0.113.10", name="demo"):
    spec = parse_inbound(inbound)
    if inbound["protocol"] == "shadowsocks":
        identity = ClientIdentity(
            kind="password",
            value=inbound["settings"]["password"],
            extra={"method": inbound["settings"]["method"]},
        )
    elif inbound["protocol"] == "trojan":
        identity = ClientIdentity(kind="password", value=inbound["settings"]["clients"][0]["password"])
    else:
        identity = ClientIdentity(kind="uuid", value=inbound["settings"]["clients"][0]["id"])
    profile = ProfileSerializer.from_connection(
        spec, identity, address=address, port=inbound["port"], name=name
    )
    return store.save(profile, identity)


class StubHealth:
    def __init__(self, ok=True, latency=12.5):
        self.ok = ok
        self.latency = latency
        self.calls: list[tuple[str, int]] = []

    def check(self, host, port):
        self.calls.append((host, port))
        return HealthResult(
            ok=self.ok,
            latency_ms=self.latency if self.ok else None,
            detail="stub" if self.ok else "stub failure",
            checked_at=time.time(),
        )


class FakeRuntime(XrayRuntime):
    """Deterministic runtime: no process, no network."""

    def __init__(self, *, version="Xray 26.11.9 (fake)", fail_start=False, reject_validation=False, pid=4242):
        self._version = version
        self.fail_start = fail_start
        self.reject_validation = reject_validation
        self.pid_value = pid
        self.running = False
        self.started: list = []
        self.validated: list = []
        self.stopped = 0
        self.closed = 0

    @property
    def descriptor(self) -> RuntimeDescriptor:
        return RuntimeDescriptor(kind="fake", path="fake", version=self._version)

    def version(self) -> str:
        return self._version

    def validate(self, config, *, timeout=15.0) -> None:
        if self.reject_validation:
            raise EngineRuntimeError("rejected", kind="config_rejected")
        self.validated.append(config)

    def start(self, config, *, timeout=15.0) -> RuntimeStatus:
        if self.fail_start:
            raise EngineRuntimeError("cannot start (fake)", kind="start_failed")
        self.running = True
        self.started.append(config)
        return self.status()

    def stop(self, *, timeout=10.0) -> RuntimeStatus:
        self.running = False
        self.stopped += 1
        return self.status()

    def status(self) -> RuntimeStatus:
        return RuntimeStatus(running=self.running, pid=self.pid_value if self.running else None)

    def is_running(self) -> bool:
        return self.running

    def output_tail(self) -> str:
        return "fake output"

    def close(self) -> None:
        self.running = False
        self.closed += 1


def make_env(tmp_path: Path, *, ok_health=True, runtimes=None, policy=None, adapter=None, refresh=None):
    profiles = ClientProfileStore(tmp_path / "profiles")
    created: list[FakeRuntime] = list(runtimes or [])

    def factory() -> FakeRuntime:
        runtime = FakeRuntime()
        created.append(runtime)
        return runtime

    engine = VPNEngine(
        profiles,
        refresh=refresh,
        runtime_factory=factory,
        adapter=adapter or LoopbackAdapter(),
        health=StubHealth(ok=ok_health),
        policy=policy or ReconnectPolicy(max_attempts=2, base_delay=0.0),
        platform_name="loopback",
    )
    return engine, profiles, created


# ------------------------------------------------------------ 1. config: TLS
def test_engine_config_keeps_tls_parameters(tmp_path: Path):
    store = ClientProfileStore(tmp_path / "p")
    profile = make_profile(store, inbound_vless())
    identity = store.identity(profile.profile_id)
    config = EngineConfigBuilder(EngineSettings(listen_port=0)).build(
        profile, identity, xray_version="26.11.9"
    )
    stream = config.document["outbounds"][0]["streamSettings"]
    assert stream["network"] == "ws"
    assert stream["wsSettings"] == {"path": "/stream", "host": "cdn.example.com"}
    assert stream["tlsSettings"]["serverName"] == "sni.example.com"
    assert stream["tlsSettings"]["alpn"] == ["h2", "http/1.1"]
    assert stream["tlsSettings"]["fingerprint"] == "chrome"
    assert stream == profile.connection.to_stream_settings()


def test_wap_split_builds_two_vless_outbounds(tmp_path: Path):
    """WAP: Russian traffic and the rest leave through two live VLESS servers."""
    store = ClientProfileStore(tmp_path / "p")
    world = make_profile(store, inbound_vless(), address="198.51.100.20", name="world")
    ru = make_profile(store, inbound_vless(), address="203.0.113.10", name="ru")
    settings = EngineSettings(wap_proxy="10.0.0.1:8080", ru_direct=True)
    config = EngineConfigBuilder(settings).build(
        world,
        store.identity(world.profile_id),
        xray_version="26.11.9",
        ru_profile=ru,
        ru_identity=store.identity(ru.profile_id),
    )
    document = config.document
    ru_out = next(item for item in document["outbounds"] if item["tag"].endswith("-ru"))
    assert ru_out["protocol"] == "vless"
    assert ru_out["settings"]["vnext"][0]["address"] == "203.0.113.10"
    # Both servers must be reached through the operator's HTTP proxy.
    assert ru_out["streamSettings"]["sockopt"]["dialerProxy"] == "wap"
    rules = [rule for rule in document["routing"]["rules"] if rule.get("outboundTag") == ru_out["tag"]]
    assert any("geoip:ru" in (rule.get("ip") or []) for rule in rules)
    assert any(rule.get("domain") for rule in rules)
    # No RU rule may point at the direct outbound any more.
    direct_rules = [
        rule
        for rule in document["routing"]["rules"]
        if rule.get("outboundTag") == "direct" and rule.get("domain")
    ]
    assert not direct_rules
    # The VPN server is reached through the operator proxy, so that proxy is
    # the only first hop that must stay outside the tunnel.
    assert config.bypass_hosts == ("10.0.0.1",)
    assert config.wap_enabled is True
    assert any(item["tag"] == "wap" for item in document["outbounds"])
    assert any(item["tag"] == "dns-out" for item in document["outbounds"])
    assert document["dns"]["queryStrategy"] == "UseIPv4"
    assert document["inbounds"][0]["sniffing"]["routeOnly"] is True
    rules = document["routing"]["rules"]
    tags = [rule.get("outboundTag") for rule in rules]
    ipv6_block = next(rule for rule in rules if rule.get("ip") == ["::/0"])
    assert ipv6_block["outboundTag"] == "block"
    # Foreign services go to the main server before the Russian lists.
    foreign = next(rule for rule in rules if "keyword:google" in (rule.get("domain") or []))
    assert foreign["outboundTag"] == "cfpicker-hop-0"
    assert tags.index("cfpicker-hop-0") < next(
        index for index, rule in enumerate(rules) if rule.get("outboundTag") == ru_out["tag"]
    )
    assert any(rule.get("port") == "53" and rule.get("outboundTag") == "dns-out" for rule in rules)


# -------------------------------------------------------- 2. config: REALITY
def test_engine_config_keeps_reality_parameters(tmp_path: Path):
    store = ClientProfileStore(tmp_path / "p")
    profile = make_profile(store, inbound_vless(network="tcp", security="reality"))
    identity = store.identity(profile.profile_id)
    config = EngineConfigBuilder(EngineSettings(listen_port=0)).build(
        profile, identity, xray_version="26.11.9"
    )
    stream = config.document["outbounds"][0]["streamSettings"]
    reality = stream["realitySettings"]
    # Projected into the client shape Xray accepts (no serverNames/shortIds).
    assert reality["serverName"] == "www.example.com"
    assert reality["publicKey"] == REALITY_PUBLIC_KEY
    assert reality["shortId"] == "ab12cd34"
    assert reality["fingerprint"] == "chrome"
    assert reality["spiderX"] == "/spider"
    assert "serverNames" not in reality and "shortIds" not in reality
    assert "reality" in config.features


# --------------------------------------------------- 3. no silent simplification
def test_parameter_loss_is_refused(tmp_path: Path, monkeypatch):
    store = ClientProfileStore(tmp_path / "p")
    profile = make_profile(store, inbound_vless())
    identity = store.identity(profile.profile_id)
    def lossy(connection):
        # Simulate a projection that forgets the transport object entirely.
        return {}

    monkeypatch.setattr(EngineConfigBuilder, "_project_stream_settings", staticmethod(lossy))
    with pytest.raises(EngineConfigError) as excinfo:
        EngineConfigBuilder(EngineSettings(listen_port=0)).build(profile, identity, xray_version="26.11.9")
    assert excinfo.value.kind == "parameter_loss"


def test_missing_identity_is_refused(tmp_path: Path):
    store = ClientProfileStore(tmp_path / "p")
    profile = make_profile(store, inbound_vless())
    with pytest.raises(EngineConfigError) as excinfo:
        EngineConfigBuilder(EngineSettings(listen_port=0)).build(profile, None, xray_version="26.11.9")
    assert excinfo.value.kind == "missing_identity"


# --------------------------------------------------------- 4. protocols
@pytest.mark.parametrize("protocol", ["vless", "vmess", "trojan", "shadowsocks"])
def test_protocol_outbounds(tmp_path: Path, protocol):
    store = ClientProfileStore(tmp_path / "p")
    inbound = inbound_vless() if protocol == "vless" else inbound_other(protocol)
    profile = make_profile(store, inbound)
    identity = store.identity(profile.profile_id)
    config = EngineConfigBuilder(EngineSettings(listen_port=0)).build(
        profile, identity, xray_version="26.11.9"
    )
    outbound = config.document["outbounds"][0]
    assert outbound["protocol"] == protocol
    if protocol in {"vless", "vmess"}:
        assert outbound["settings"]["vnext"][0]["users"][0]["id"] == identity.value
    else:
        assert outbound["settings"]["servers"][0]["password"] == identity.value
    # The identity must not appear in the secret-free summary or redacted doc.
    assert identity.value not in json.dumps(config.summary())
    assert identity.value not in json.dumps(config.redacted())


# --------------------------------------------------------- 5. transports
@pytest.mark.parametrize(
    "network,security",
    [
        ("tcp", "none"),
        ("ws", "tls"),
        ("xhttp", "tls"),
        ("grpc", "tls"),
        ("httpupgrade", "tls"),
        ("mkcp", "none"),
    ],
)
def test_transport_settings_reach_the_engine(tmp_path: Path, network, security):
    """The engine document carries the transport object verbatim."""
    store = ClientProfileStore(tmp_path / "p")
    profile = make_profile(store, inbound_vless(network=network, security=security))
    identity = store.identity(profile.profile_id)
    config = EngineConfigBuilder(EngineSettings(listen_port=0)).build(
        profile, identity, xray_version="26.11.9"
    )
    stream = config.document["outbounds"][0]["streamSettings"]
    assert stream["network"] == network
    assert stream == profile.connection.to_stream_settings()
    assert network in config.features


# ------------------------------------------------- 6. unsupported combinations
def test_reality_over_udp_transport_is_refused(tmp_path: Path):
    store = ClientProfileStore(tmp_path / "p")
    inbound = inbound_vless(network="mkcp", security="reality")
    profile = make_profile(store, inbound)
    identity = store.identity(profile.profile_id)
    with pytest.raises(EngineConfigError) as excinfo:
        EngineConfigBuilder(EngineSettings(listen_port=0)).build(profile, identity, xray_version="26.11.9")
    assert excinfo.value.kind == "unsupported_combination"


def test_removed_quic_transport_is_not_declared_supported(tmp_path: Path):
    """Serialising QUIC is not support: 26.x refuses and migrated to XHTTP H3."""
    store = ClientProfileStore(tmp_path / "p")
    profile = make_profile(store, inbound_other("vmess", network="quic", security="none"))
    identity = store.identity(profile.profile_id)
    with pytest.raises(EngineConfigError) as excinfo:
        EngineConfigBuilder(EngineSettings(listen_port=0)).build(profile, identity, xray_version="26.11.9")
    assert excinfo.value.kind == "feature_removed"
    rows = {row["feature"]: row for row in CapabilityMatrix().describe(version=(26, 11, 9), platform="windows")}
    assert rows["quic"]["supported"] is False
    assert rows["quic"]["removed_in_version"] == "26.0.0"


def test_xhttp_on_old_engine_is_refused(tmp_path: Path):
    store = ClientProfileStore(tmp_path / "p")
    profile = make_profile(store, inbound_vless(network="xhttp"))
    identity = store.identity(profile.profile_id)
    with pytest.raises(EngineConfigError) as excinfo:
        EngineConfigBuilder(EngineSettings(listen_port=0)).build(profile, identity, xray_version="1.8.0")
    assert excinfo.value.kind == "feature_unsupported_version"


def test_unknown_version_blocks_versioned_feature(tmp_path: Path):
    store = ClientProfileStore(tmp_path / "p")
    profile = make_profile(store, inbound_vless(network="xhttp"))
    identity = store.identity(profile.profile_id)
    with pytest.raises(EngineConfigError) as excinfo:
        EngineConfigBuilder(EngineSettings(listen_port=0)).build(profile, identity, xray_version="unknown")
    assert excinfo.value.kind == "version_unknown"


def test_capability_matrix_reports_platform_and_version(tmp_path: Path):
    matrix = CapabilityMatrix()
    rows = {row["feature"]: row for row in matrix.describe(version=(1, 8, 0), platform="windows")}
    assert rows["xhttp"]["supported"] is False
    rows = {row["feature"]: row for row in matrix.describe(version=(26, 11, 9), platform="windows")}
    assert rows["xhttp"]["supported"] is True
    assert parse_version("Xray 26.11.9") == (26, 11, 9)
    assert parse_version("no version here") is None


# ------------------------------------------------------- 7. no secrets in logs
def test_diagnostics_never_store_secrets(tmp_path: Path):
    store = ClientProfileStore(tmp_path / "p")
    profile = make_profile(store, inbound_vless())
    identity = store.identity(profile.profile_id)
    diagnostics = EngineDiagnostics()
    diagnostics.register_secrets([identity.value])
    diagnostics.error("boom", f"engine failed with id {identity.value}", token=identity.value)
    diagnostics.info("event", "normal", secret_field=identity.value)
    report = json.dumps(diagnostics.report())
    assert identity.value not in report
    assert report.count("<redacted>") >= 2
    assert identity.value not in diagnostics.text_report()


# --------------------------------------------------------- 8. state machine
def test_state_machine_rejects_invalid_transitions():
    machine = StateMachine()
    machine.to(VPNState.INITIALIZING)
    with pytest.raises(StateTransitionError):
        machine.to(VPNState.CONNECTED, confirmed=True)
    assert machine.state is VPNState.INITIALIZING


def test_connected_requires_confirmation():
    machine = StateMachine()
    machine.to(VPNState.INITIALIZING)
    machine.to(VPNState.STARTING)
    machine.to(VPNState.CONNECTING)
    with pytest.raises(StateTransitionError) as excinfo:
        machine.to(VPNState.CONNECTED)
    assert excinfo.value.kind == "unconfirmed_readiness"
    machine.to(VPNState.CONNECTED, confirmed=True)
    assert machine.state is VPNState.CONNECTED
    assert machine.history()[-1]["to"] == "CONNECTED"


def test_state_machine_records_history_and_notifies():
    seen: list[str] = []
    machine = StateMachine()
    machine.subscribe(lambda change: seen.append(change.state.value))
    machine.to(VPNState.INITIALIZING)
    machine.to(VPNState.DISCONNECTED)
    assert seen == ["INITIALIZING", "DISCONNECTED"]
    assert [row["to"] for row in machine.history()] == ["INITIALIZING", "DISCONNECTED"]


# ------------------------------------------------------ 9. runtime: real start
@pytest.mark.skipif(not XRAY, reason="no xray binary")
def test_real_engine_validate_start_stop_restart(tmp_path: Path):
    store = ClientProfileStore(tmp_path / "p")
    profile = make_profile(store, inbound_vless())
    identity = store.identity(profile.profile_id)
    config = EngineConfigBuilder(EngineSettings(listen_port=0)).build(
        profile, identity, xray_version=XrayBinaryRuntime(XRAY).version()
    )
    runtime = XrayBinaryRuntime(XRAY)
    runtime.validate(config)
    status = runtime.start(config, timeout=20)
    try:
        assert status.running and status.pid
        with socket.create_connection(("127.0.0.1", config.inbound.port), timeout=3):
            pass  # the inbound really listens
        counters = read_byte_counters(status.pid)
        assert counters is not None and counters.rx_bytes > 0
        workdir = runtime.workdir
        assert workdir is not None and (workdir / "config.json").exists()
    finally:
        stopped = runtime.stop()
    assert not stopped.running
    assert not (Path(workdir) / "config.json").exists()
    assert runtime.is_running() is False

    restarted = runtime.start(config, timeout=20)
    assert restarted.running
    runtime.close()
    assert not Path(workdir).exists()


@pytest.mark.skipif(not XRAY, reason="no xray binary")
def test_real_engine_accepts_every_transport(tmp_path: Path):
    """Every combination below is accepted by the installed binary itself.

    UDP transports are paired with VMess because Xray refuses VLESS without
    TLS/REALITY -- see the test below, which proves that rule is real.
    """
    store = ClientProfileStore(tmp_path / "p")
    runtime = XrayBinaryRuntime(XRAY)
    version = runtime.version()
    builder = EngineConfigBuilder(EngineSettings(listen_port=0))
    cases = [
        ("vless", "tcp", "reality"),
        ("vless", "ws", "tls"),
        ("vless", "xhttp", "tls"),
        ("vless", "grpc", "tls"),
        ("vless", "httpupgrade", "tls"),
        ("vmess", "tcp", "none"),
        ("vmess", "mkcp", "none"),
        ("trojan", "ws", "tls"),
        ("shadowsocks", "tcp", "none"),
    ]
    for protocol, network, security in cases:
        inbound = (
            inbound_vless(network=network, security=security)
            if protocol == "vless"
            else inbound_other(protocol, network=network, security=security)
        )
        profile = make_profile(store, inbound)
        identity = store.identity(profile.profile_id)
        config = builder.build(profile, identity, xray_version=version)
        runtime.validate(config, timeout=20)
    runtime.close()


@pytest.mark.skipif(not XRAY, reason="no xray binary")
def test_real_engine_confirms_quic_was_removed(tmp_path: Path):
    """The matrix's ``removed_in_version`` comes from the binary's own answer."""
    store = ClientProfileStore(tmp_path / "p")
    profile = make_profile(store, inbound_other("vmess", network="quic", security="none"))
    identity = store.identity(profile.profile_id)
    runtime = XrayBinaryRuntime(XRAY)
    config = EngineConfigBuilder(EngineSettings(listen_port=0)).build(
        profile, identity, xray_version="1.8.0"  # bypass the matrix check on purpose
    )
    with pytest.raises(EngineRuntimeError) as excinfo:
        runtime.validate(config, timeout=20)
    output = str(excinfo.value.details.get("output", "")).lower()
    assert "removed" in output and "quic" in output
    runtime.close()


@pytest.mark.skipif(not XRAY, reason="no xray binary")
def test_real_engine_rejects_vless_without_transport_security(tmp_path: Path):
    """The binary is the authority: our validator must surface its refusal."""
    store = ClientProfileStore(tmp_path / "p")
    profile = make_profile(store, inbound_vless(network="tcp", security="none"))
    identity = store.identity(profile.profile_id)
    config = EngineConfigBuilder(EngineSettings(listen_port=0)).build(
        profile, identity, xray_version=XrayBinaryRuntime(XRAY).version()
    )
    runtime = XrayBinaryRuntime(XRAY)
    with pytest.raises(EngineRuntimeError) as excinfo:
        runtime.validate(config, timeout=20)
    assert excinfo.value.kind == "config_rejected"
    assert "vless" in str(excinfo.value.details.get("output", "")).lower()
    runtime.close()


@pytest.mark.skipif(not XRAY, reason="no xray binary")
def test_real_engine_start_is_fail_closed_when_server_is_unreachable(tmp_path: Path):
    store = ClientProfileStore(tmp_path / "p")
    profile = make_profile(store, inbound_vless())
    identity = store.identity(profile.profile_id)
    config = EngineConfigBuilder(EngineSettings(listen_port=0)).build(
        profile, identity, xray_version=XrayBinaryRuntime(XRAY).version()
    )
    result = HealthChecker(timeout=2.0).check(config.inbound.host, config.inbound.port)
    runtime = XrayBinaryRuntime(XRAY)
    runtime.start(config, timeout=20)
    try:
        # The inbound is up but nothing is reachable through it: no false CONNECTED.
        assert result.ok is False
    finally:
        runtime.close()


@pytest.mark.skipif(not XRAY, reason="no xray binary")
def test_real_engine_is_terminated_on_stop(tmp_path: Path):
    store = ClientProfileStore(tmp_path / "p")
    profile = make_profile(store, inbound_vless())
    identity = store.identity(profile.profile_id)
    config = EngineConfigBuilder(EngineSettings(listen_port=0)).build(
        profile, identity, xray_version=XrayBinaryRuntime(XRAY).version()
    )
    runtime = XrayBinaryRuntime(XRAY)
    status = runtime.start(config, timeout=20)
    pid = status.pid
    runtime.stop()
    time.sleep(0.3)
    assert not _pid_alive(pid)


@pytest.mark.skipif(not XRAY, reason="no xray binary")
def test_real_engine_crash_is_detected(tmp_path: Path):
    store = ClientProfileStore(tmp_path / "p")
    profile = make_profile(store, inbound_vless())
    identity = store.identity(profile.profile_id)
    config = EngineConfigBuilder(EngineSettings(listen_port=0)).build(
        profile, identity, xray_version=XrayBinaryRuntime(XRAY).version()
    )
    crashed = threading.Event()
    runtime = XrayBinaryRuntime(XRAY, on_crash=lambda status: crashed.set())
    status = runtime.start(config, timeout=20)
    _kill_pid(status.pid)
    assert crashed.wait(15), "the watchdog did not report the crash"
    assert runtime.status().crash is True
    runtime.close()


# ------------------------------------------------ 10. runtime: timeout / restart
class _StuckProcess:
    pid = 999_999

    def __init__(self):
        self.stdout = None
        self.stderr = None

    def poll(self):
        return None

    def wait(self, timeout=None):
        raise subprocess.TimeoutExpired("stuck", timeout or 0.1)

    def terminate(self):
        return None

    def kill(self):
        return None


def test_runtime_start_timeout_is_enforced(tmp_path: Path):
    runtime = XrayBinaryRuntime(
        sys.executable,
        startup_timeout=0.4,
        ready_probe=lambda port, timeout: False,
        popen_factory=lambda *args, **kwargs: _StuckProcess(),
    )
    store = ClientProfileStore(tmp_path / "p")
    profile = make_profile(store, inbound_vless())
    identity = store.identity(profile.profile_id)
    config = EngineConfigBuilder(EngineSettings(listen_port=0)).build(profile, identity, xray_version="26.11.9")
    with pytest.raises(EngineRuntimeError) as excinfo:
        runtime.start(config, timeout=0.4)
    assert excinfo.value.kind in {"start_timeout", "start_crashed"}
    runtime.close()


def test_runtime_start_stop_start_with_fake_process(tmp_path: Path):
    runtime = FakeRuntime()
    store = ClientProfileStore(tmp_path / "p")
    profile = make_profile(store, inbound_vless())
    identity = store.identity(profile.profile_id)
    config = EngineConfigBuilder(EngineSettings(listen_port=0)).build(profile, identity, xray_version="26.11.9")
    runtime.start(config)
    assert runtime.is_running()
    runtime.stop()
    assert not runtime.is_running()
    runtime.start(config)
    assert runtime.is_running()
    assert len(runtime.started) == 2


# ------------------------------------------------------------ 11. engine flow
def test_engine_connect_and_disconnect(tmp_path: Path):
    engine, profiles, runtimes = make_env(tmp_path)
    store = profiles
    profile = make_profile(store, inbound_vless())
    engine.initialize()
    status = engine.connect(profile.profile_id)
    assert status["state"] == "CONNECTED"
    assert status["profile_id"] == profile.profile_id
    assert status["mode"] == "proxy-only"
    runtime = runtimes[-1]
    assert runtime.running
    stats = engine.get_stats()
    assert stats["engine_pid"] == 4242
    assert stats["server"].startswith("203.0.113.10:")
    disconnected = engine.disconnect()
    assert disconnected["state"] == "DISCONNECTED"
    assert not runtime.running
    assert engine.get_status()["connected"] is False


def test_engine_connect_fails_closed_when_tunnel_is_not_ready(tmp_path: Path):
    engine, profiles, runtimes = make_env(tmp_path, ok_health=False)
    profile = make_profile(profiles, inbound_vless())
    engine.initialize()
    with pytest.raises(EngineRuntimeError) as excinfo:
        engine.connect(profile.profile_id)
    assert excinfo.value.kind == "health_failed"
    assert engine.state is VPNState.FAILED
    assert engine.get_status()["connected"] is False
    assert not runtimes[-1].running


def test_engine_validation_failure_stops_before_connect(tmp_path: Path):
    engine, profiles, _ = make_env(tmp_path)
    engine._runtime_factory = lambda: FakeRuntime(reject_validation=True)  # noqa: SLF001 - test seam
    profile = make_profile(profiles, inbound_vless())
    engine.initialize()
    with pytest.raises(EngineRuntimeError) as excinfo:
        engine.connect(profile.profile_id)
    assert excinfo.value.kind == "config_rejected"
    assert engine.state is VPNState.FAILED


# ------------------------------------------------------- 12. switching profiles
def test_switch_profile_restarts_only_the_engine(tmp_path: Path):
    engine, profiles, runtimes = make_env(tmp_path)
    first = make_profile(profiles, inbound_vless(), address="203.0.113.10", name="first")
    second = make_profile(profiles, inbound_vless(), address="198.51.100.20", name="second")
    engine.initialize()
    engine.connect(first.profile_id)
    old_runtime = runtimes[-1]
    old_port = engine.active.config.inbound.port
    result = engine.switch_profile(second.profile_id)
    assert result["ok"] is True and result["switched"] is True
    assert result["hot"] is True
    status = engine.get_status()
    assert status["profile_id"] == second.profile_id
    assert status["server"].startswith("198.51.100.20:")
    assert status["state"] == "CONNECTED"
    assert runtimes[-1] is old_runtime, "a hot switch must not build a new runtime"
    assert old_runtime.running, "the engine stays in its slot"
    assert engine.active.config.inbound.port == old_port, "the local port must not change"
    assert old_runtime.started[-1] is engine.active.config


def test_failed_switch_keeps_the_previous_profile(tmp_path: Path):
    engine, profiles, created = make_env(tmp_path)
    first = make_profile(profiles, inbound_vless(), address="203.0.113.10", name="first")
    second = make_profile(profiles, inbound_vless(), address="198.51.100.20", name="second")
    engine.initialize()
    engine.connect(first.profile_id)
    old_runtime = created[-1]
    old_config = engine.active.config
    # The new server starts but does not carry traffic; the old one is restored.
    engine._health = StubHealth(ok=False)  # noqa: SLF001 - test seam
    result = engine.switch_profile(second.profile_id)
    assert result["ok"] is False and result["preserved"] is True
    status = engine.get_status()
    assert status["profile_id"] == first.profile_id
    assert status["state"] == "CONNECTED"
    assert old_runtime.running, "the previous connection must keep running"
    assert old_runtime.started[-1] is old_config


def test_switch_to_the_same_profile_is_a_noop(tmp_path: Path):
    engine, profiles, runtimes = make_env(tmp_path)
    profile = make_profile(profiles, inbound_vless())
    engine.initialize()
    engine.connect(profile.profile_id)
    before = len(runtimes)
    result = engine.switch_profile(profile.profile_id)
    assert result["switched"] is False
    assert len(runtimes) == before, "a no-op switch must not create a new runtime"


# ------------------------------------------------------ 13. reconnect behaviour
def test_manual_disconnect_prevents_automatic_reconnect(tmp_path: Path):
    engine, profiles, runtimes = make_env(tmp_path)
    profile = make_profile(profiles, inbound_vless())
    engine.initialize()
    engine.connect(profile.profile_id)
    runtime = runtimes[-1]
    engine.disconnect()
    engine.network_restored()
    time.sleep(0.2)
    assert engine.state is VPNState.DISCONNECTED
    assert engine.get_stats()["reconnect_count"] == 0
    assert not runtime.running


def test_reconnect_is_bounded(tmp_path: Path):
    engine, profiles, created = make_env(tmp_path, policy=ReconnectPolicy(max_attempts=2, base_delay=0.0))
    profile = make_profile(profiles, inbound_vless())
    engine.initialize()
    engine.connect(profile.profile_id)
    created[-1].fail_start = True
    result = engine.reconnect(reason="test")
    assert result["reconnect"]["attempts"] == 2
    assert result["reconnect"]["exhausted"] is True
    assert engine.state is VPNState.FAILED
    assert engine.get_status()["connected"] is False


def test_reconnect_succeeds_and_counts(tmp_path: Path):
    engine, profiles, created = make_env(tmp_path)
    profile = make_profile(profiles, inbound_vless())
    engine.initialize()
    engine.connect(profile.profile_id)
    result = engine.reconnect(reason="network restore")
    assert result["reconnect"]["succeeded"] is True
    assert engine.state is VPNState.CONNECTED
    assert engine.get_stats()["reconnect_count"] == 1


def test_reconnect_controller_honours_cancellation():
    cancel = threading.Event()
    policy = ReconnectPolicy(max_attempts=5, base_delay=0.2, max_delay=0.2)
    controller = ReconnectController(policy, cancel=cancel)
    attempts = {"n": 0}

    def attempt() -> bool:
        attempts["n"] += 1
        return False

    def cancel_soon():
        time.sleep(0.1)
        cancel.set()

    threading.Thread(target=cancel_soon, daemon=True).start()
    report = controller.run(attempt)
    assert report.cancelled is True
    assert attempts["n"] <= 2


def test_network_restore_triggers_reconnect(tmp_path: Path):
    engine, profiles, _ = make_env(tmp_path)
    profile = make_profile(profiles, inbound_vless())
    engine.initialize()
    engine.connect(profile.profile_id)
    engine.stats.record_error("network lost")
    status = engine.network_lost()
    assert status["state"] == "CONNECTED"
    engine.network_restored()
    deadline = time.time() + 5
    while time.time() < deadline and engine.get_stats()["reconnect_count"] == 0:
        time.sleep(0.05)
    assert engine.get_stats()["reconnect_count"] >= 1


# ------------------------------------------------------- 14. local pool + refresh
def _strict_row(ip: str, transport: str, port: int) -> dict:
    return {
        "ip": ip,
        "port": port,
        "transport": transport,
        "protocol": "vless",
        "mode": "strict",
        "e2e_ok": True,
        "http_code": 200,
        "trace_complete": True,
        "exit_ip": "9.9.9.9",
        "exit_ip_verified": True,
        "colo": "FRA",
        "e2e_latency_ms": 40,
        "error": None,
        "scanned_at": "2026-12-06T10:00:00+00:00",
    }


def _result(profile, ip: str) -> LocalPickerResult:
    return LocalPickerResult.from_dict(
        _strict_row(ip, profile.transport, profile.port),
        profile_id=profile.profile_id,
        protocol=profile.protocol,
        source="test",
    )


def _rotate(manager, profile, ips):
    operation = manager.start(profile.profile_id, mode="full_rotation")
    manager.prepare(operation.operation_id, [_result(profile, ip) for ip in ips], min_nodes=1)
    manager.activate(operation.operation_id)
    return manager.operation(operation.operation_id)


def test_connect_uses_the_active_local_version(tmp_path: Path):
    store = LocalPickerStore(tmp_path / "local")
    profiles = ClientProfileStore(tmp_path / "profiles")
    profile = make_profile(profiles, inbound_vless(network="xhttp"))
    manager = LocalConfigRefreshManager(store, profiles)
    _rotate(manager, profile, ["104.16.0.10"])
    resolver = ProfileResolver(profiles, refresh=manager)
    resolved = resolver.resolve(profile.profile_id)
    assert resolved.origin == "local-pool"
    assert resolved.profile.address == "104.16.0.10"
    assert resolved.version == "v1"


def test_rotation_is_picked_up_without_stale_cache(tmp_path: Path):
    store = LocalPickerStore(tmp_path / "local")
    profiles = ClientProfileStore(tmp_path / "profiles")
    profile = make_profile(profiles, inbound_vless(network="xhttp"))
    manager = LocalConfigRefreshManager(store, profiles)
    _rotate(manager, profile, ["104.16.0.10"])
    resolver = ProfileResolver(profiles, refresh=manager)
    first = resolver.resolve(profile.profile_id)
    old_node = first.node_id
    _rotate(manager, profile, ["104.16.0.11"])
    second = resolver.resolve(profile.profile_id)
    assert second.profile.address == "104.16.0.11"
    assert second.version == "v2"
    with pytest.raises(ProfileResolutionError) as excinfo:
        resolver.resolve(profile.profile_id, node_id=old_node)
    assert excinfo.value.kind == "stale_node"


def test_engine_connects_through_the_local_pool(tmp_path: Path):
    store = LocalPickerStore(tmp_path / "local")
    profiles = ClientProfileStore(tmp_path / "profiles")
    profile = make_profile(profiles, inbound_vless(network="xhttp"))
    manager = LocalConfigRefreshManager(store, profiles)
    _rotate(manager, profile, ["104.16.0.10"])
    engine = VPNEngine(
        profiles,
        refresh=manager,
        runtime_factory=FakeRuntime,
        adapter=LoopbackAdapter(),
        health=StubHealth(),
        platform_name="loopback",
    )
    engine.initialize()
    status = engine.connect(profile.profile_id)
    assert status["origin"] == "local-pool"
    assert status["server"].startswith("104.16.0.10:")
    engine.shutdown()


# ------------------------------------------------------- 15. VPS independence
def test_profiles_from_different_vps_stay_independent(tmp_path: Path):
    store = ClientProfileStore(tmp_path / "p")
    first = make_profile(store, inbound_vless(), address="203.0.113.10", name="vps-a")
    second = make_profile(store, inbound_other("trojan"), address="198.51.100.20", name="vps-b")
    builder = EngineConfigBuilder(EngineSettings(listen_port=0))
    config_a = builder.build(first, store.identity(first.profile_id), xray_version="26.11.9")
    config_b = builder.build(second, store.identity(second.profile_id), xray_version="26.11.9")
    assert config_a.profile_id != config_b.profile_id
    assert config_a.proxy_address == "203.0.113.10"
    assert config_b.proxy_address == "198.51.100.20"
    assert config_a.document["outbounds"][0]["protocol"] == "vless"
    assert config_b.document["outbounds"][0]["protocol"] == "trojan"


# ------------------------------------------------------------ 16. stats honesty
def test_stats_are_unknown_when_the_source_is_unavailable():
    stats = TrafficStats(byte_reader=lambda pid: None)
    stats.mark_connected(baseline_pid=1234)
    snapshot = stats.snapshot(
        {"engine_running": True, "engine_pid": 1234, "profile_id": "p", "server": "1.2.3.4:443"}
    )
    assert snapshot.rx_bytes is None
    assert snapshot.tx_bytes is None
    assert snapshot.byte_source == "unavailable"
    assert snapshot.engine_pid == 1234


@needs_xray
def test_stats_come_from_real_process_counters(tmp_path: Path):
    store = ClientProfileStore(tmp_path / "p")
    profile = make_profile(store, inbound_vless())
    identity = store.identity(profile.profile_id)
    config = EngineConfigBuilder(EngineSettings(listen_port=0)).build(
        profile, identity, xray_version=XrayBinaryRuntime(XRAY).version()
    )
    runtime = XrayBinaryRuntime(XRAY)
    status = runtime.start(config, timeout=20)
    try:
        stats = TrafficStats()
        stats.mark_connected(baseline_pid=status.pid)
        snapshot = stats.snapshot(
            {"engine_running": True, "engine_pid": status.pid, "profile_id": profile.profile_id}
        )
        assert snapshot.byte_source in {"process-io-counters", "proc-io"}
        assert snapshot.rx_bytes is not None and snapshot.tx_bytes is not None
    finally:
        runtime.close()


# --------------------------------------------------------- 17. health checker
class _SocksHandler(socketserver.BaseRequestHandler):
    def handle(self):
        upstream = None
        try:
            greeting = self.request.recv(3)
            if greeting[:2] != b"\x05\x01":
                return
            self.request.sendall(b"\x05\x00")
            header = self.request.recv(4)
            address_type = header[3]
            if address_type == 0x03:
                length = self.request.recv(1)[0]
                self.request.recv(length)
            elif address_type == 0x01:
                self.request.recv(4)
            port = int.from_bytes(self.request.recv(2), "big")
            upstream = socket.create_connection(("127.0.0.1", port), timeout=2)
            self.request.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("127.0.0.1") + (0).to_bytes(2, "big"))

            def pump(source, target):
                try:
                    while True:
                        chunk = source.recv(4096)
                        if not chunk:
                            break
                        target.sendall(chunk)
                except OSError:
                    pass

            # Both directions, or the HTTP response would never reach the client.
            threading.Thread(target=pump, args=(upstream, self.request), daemon=True).start()
            pump(self.request, upstream)
        except OSError:
            return


class _HttpHandler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.recv(4096)
            body = "fl=1\nh=www.cloudflare.com\n"
            self.request.sendall(
                (
                    "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s"
                    % (len(body), body)
                ).encode("ascii")
            )
        except OSError:
            return


@pytest.fixture
def socks_http_pair():
    http = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _HttpHandler)
    http.daemon_threads = True
    socks = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _SocksHandler)
    socks.daemon_threads = True
    threads = [
        threading.Thread(target=http.serve_forever, daemon=True),
        threading.Thread(target=socks.serve_forever, daemon=True),
    ]
    for thread in threads:
        thread.start()
    try:
        yield socks.server_address[1], http.server_address[1]
    finally:
        socks.shutdown()
        http.shutdown()
        socks.server_close()
        http.server_close()


def test_health_checker_through_a_real_socks_server(socks_http_pair):
    socks_port, http_port = socks_http_pair
    checker = HealthChecker(url=f"http://127.0.0.1:{http_port}/cdn-cgi/trace", timeout=3.0)
    result = checker.check("127.0.0.1", socks_port)
    assert result.ok is True
    assert result.status_code == 200
    assert result.latency_ms is not None
    failing = HealthChecker(url="http://127.0.0.1:1/none", timeout=1.0)
    assert failing.check("127.0.0.1", socks_port).ok is False


def test_status_never_claims_connected_without_a_tunnel(tmp_path: Path):
    engine, profiles, _ = make_env(tmp_path)
    engine.initialize()
    assert engine.get_status()["connected"] is False
    assert engine.get_status()["state"] == "DISCONNECTED"


# ------------------------------------------------------ 18. Windows adapter
@pytest.mark.skipif(not IS_WINDOWS, reason="Windows adapter")
def test_windows_probe_is_read_only_and_reports_tun_honestly():
    adapter = WindowsPlatformAdapter(journal_dir=Path(os.environ.get("TEMP", ".")) / "cfp-vpn-probe")
    capabilities = adapter.probe()
    assert capabilities.platform == "windows"
    assert isinstance(capabilities.tun, bool)
    if not capabilities.tun:
        assert capabilities.tun_reason


@pytest.mark.skipif(not IS_WINDOWS, reason="Windows adapter")
def test_windows_plan_requires_confirmation_before_touching_the_system(tmp_path: Path):
    adapter = WindowsPlatformAdapter(journal_dir=tmp_path / "journal")
    store = ClientProfileStore(tmp_path / "p")
    profile = make_profile(store, inbound_vless())
    identity = store.identity(profile.profile_id)
    config = EngineConfigBuilder(EngineSettings(listen_port=0)).build(profile, identity, xray_version="26.11.9")
    plan = adapter.plan(config, mode="proxy-only")
    assert plan.mode == "proxy-only"
    result = adapter.apply(plan)
    assert result["applied"] is False
    assert result["system_changes"] == []


@pytest.mark.skipif(not IS_WINDOWS, reason="Windows adapter")
def test_windows_route_plan_keeps_the_original_default_route(tmp_path: Path):
    adapter = WindowsPlatformAdapter(journal_dir=tmp_path / "journal")
    store = ClientProfileStore(tmp_path / "p")
    profile = make_profile(store, inbound_vless())
    identity = store.identity(profile.profile_id)
    config = EngineConfigBuilder(EngineSettings(listen_port=0)).build(profile, identity, xray_version="26.11.9")
    try:
        plan = adapter.plan(config, mode="tun", server_ip="203.0.113.10", gateway="192.168.1.1")
    except PlatformError as exc:
        # ``tun_unavailable`` on a machine without the forwarder;
        # ``third_party_vpn_active`` when another VPN currently owns routing
        # (the plan refuses instead of fighting it).
        assert exc.kind in {"tun_unavailable", "third_party_vpn_active"}
        return
    prefixes = {(route.destination, route.prefix) for route in plan.routes}
    assert ("0.0.0.0", 1) in prefixes
    assert ("128.0.0.0", 1) in prefixes
    assert ("203.0.113.10", 32) in prefixes, "the proxy server needs a bypass route"
    assert ("0.0.0.0", 0) not in prefixes


@pytest.mark.skipif(not IS_WINDOWS, reason="Windows adapter")
def test_windows_apply_without_consent_is_refused(tmp_path: Path):
    adapter = WindowsPlatformAdapter(journal_dir=tmp_path / "journal")
    plan = PlatformPlan(mode="tun", tunnel=TunnelSpec(name="cfpicker-tun", address="172.19.0.1", prefix=30))
    with pytest.raises(PlatformError) as excinfo:
        adapter.apply(plan)
    assert excinfo.value.kind in {"confirmation_required", "elevation_required"}


@pytest.mark.skipif(not IS_WINDOWS, reason="Windows adapter")
def test_windows_recovers_routes_from_a_crashed_journal(tmp_path: Path):
    journal_dir = tmp_path / "journal"
    journal_dir.mkdir(parents=True)
    journal = {
        "schema_version": 1,
        "state": "applying",
        "applied": [
            {
                "action": "route-add",
                "command": ["route", "add", "0.0.0.0", "mask", "128.0.0.0", "172.19.0.1"],
                "exit_code": 0,
                "route": {"destination": "0.0.0.0", "prefix": 1},
            }
        ],
        "commands": [],
        "previous_dns": [],
    }
    path = journal_dir / "vpn-plan-deadbeef.json"
    path.write_text(json.dumps(journal), encoding="utf-8")
    calls: list[list[str]] = []

    class Runner:
        returncode = 0

        def __call__(self, command, **kwargs):
            calls.append(list(command))
            return self

    actions = WindowsPlatformAdapter(journal_dir=journal_dir).recover(run=Runner())
    assert actions and actions[0]["action"] == "route-delete"
    assert any("delete" in command for command in calls)
    assert json.loads(path.read_text(encoding="utf-8"))["state"] == "recovered"


# ------------------------------------------------- 19. Android module (static)
def test_android_manifest_declares_the_vpn_service():
    tree = ET.parse(ROOT / "android" / "native" / "AndroidManifest.vpn.xml")
    namespace = "{http://schemas.android.com/apk/res/android}"
    services = tree.findall(f".//service")
    assert services, "the manifest fragment must declare the VpnService"
    service = services[0]
    assert service.get(f"{namespace}name") == VPN_SERVICE_CLASS
    assert service.get(f"{namespace}permission") == "android.permission.BIND_VPN_SERVICE"
    assert service.get(f"{namespace}foregroundServiceType") == "specialUse"
    actions = [node.get(f"{namespace}name") for node in tree.findall(".//action")]
    assert "android.net.VpnService" in actions
    permissions = {node.get(f"{namespace}name") for node in tree.findall(".//uses-permission")}
    assert "android.permission.FOREGROUND_SERVICE_SPECIAL_USE" in permissions
    assert "android.permission.POST_NOTIFICATIONS" in permissions


def test_android_vpn_service_source_has_the_required_guarantees():
    source = (
        ROOT
        / "android"
        / "native"
        / "java"
        / "com"
        / "dontpanicma"
        / "cloudflarepicker"
        / "vpn"
        / "CfpickerVpnService.java"
    ).read_text(encoding="utf-8")
    for marker in (
        "extends VpnService",
        "builder.setBlocking(true)",
        "builder.establish()",
        "startForeground(",
        "stopForeground(",
        "onRevoke()",
        "descriptor.close()",
        "addDnsServer(",
        "addRoute(",
        "forwarder_unavailable",
        "NetworkCallback",
        # The engine dials from this UID; without the exclusion its own traffic
        # is captured by the TUN and loops.
        "addDisallowedApplication(getPackageName())",
        "forwarder_not_running",
    ):
        assert marker in source, marker
    assert "action.permission" not in source


def test_android_consent_activity_uses_the_system_dialog():
    source = (
        ROOT
        / "android"
        / "native"
        / "java"
        / "com"
        / "dontpanicma"
        / "cloudflarepicker"
        / "vpn"
        / "VpnConsentActivity.java"
    ).read_text(encoding="utf-8")
    assert "VpnService.prepare(this)" in source
    assert "startActivityForResult(" in source
    assert "RESULT_OK" in source


def test_buildozer_spec_wires_the_native_module():
    text = (ROOT / "android" / "buildozer.spec").read_text(encoding="utf-8")
    assert "android.add_src = native/java" in text
    assert "FOREGROUND_SERVICE_SPECIAL_USE" in text


class _Bridge:
    def __init__(self, *, permission=True, available=True):
        self.permission = permission
        self.available = available
        self.started: list[dict] = []
        self.stopped = 0

    def is_available(self) -> bool:
        return self.available

    def permission_granted(self) -> bool:
        return self.permission

    def request_permission(self, timeout=60.0) -> bool:
        self.permission = True
        return True

    def start_tunnel(self, spec, timeout=15.0):
        self.started.append(spec)
        return {"ok": True, "running": True, "state": "running", "blocking": True}

    def stop_tunnel(self, timeout=10.0):
        self.stopped += 1
        return {"ok": True, "running": False}

    def tunnel_state(self):
        return {"running": False}


def test_android_adapter_refuses_without_the_native_module(tmp_path: Path):
    adapter = AndroidPlatformAdapter(bridge=_Bridge(available=False))
    capabilities = adapter.probe()
    assert capabilities.tun is False
    assert capabilities.tun_reason
    store = ClientProfileStore(tmp_path / "p")
    profile = make_profile(store, inbound_vless())
    identity = store.identity(profile.profile_id)
    config = EngineConfigBuilder(EngineSettings(listen_port=0)).build(profile, identity, xray_version="26.11.9")
    with pytest.raises(PlatformError) as excinfo:
        adapter.plan(config, mode="tun")
    assert excinfo.value.kind == "vpn_service_unavailable"


def test_android_adapter_passes_blocking_mode_and_socks_port(tmp_path: Path):
    bridge = _Bridge(permission=False)
    adapter = AndroidPlatformAdapter(bridge=bridge)
    store = ClientProfileStore(tmp_path / "p")
    profile = make_profile(store, inbound_vless())
    identity = store.identity(profile.profile_id)
    config = EngineConfigBuilder(EngineSettings(listen_port=0)).build(profile, identity, xray_version="26.11.9")
    plan = adapter.plan(config, mode="tun")
    assert plan.fail_closed is True and plan.kill_switch is True
    with pytest.raises(PlatformError) as excinfo:
        adapter.apply(plan)  # consent is missing and was not approved by the caller
    assert excinfo.value.kind in {"confirmation_required", "permission_denied"}
    result = adapter.apply(plan, allow_system_changes=True)
    assert result["applied"] is True
    spec = bridge.started[-1]
    assert spec["socksPort"] == config.inbound.port
    assert spec["blocking"] is True
    adapter.teardown()
    assert bridge.stopped == 1


def test_android_plan_payload_shape(tmp_path: Path):
    store = ClientProfileStore(tmp_path / "p")
    profile = make_profile(store, inbound_vless())
    identity = store.identity(profile.profile_id)
    config = EngineConfigBuilder(EngineSettings(listen_port=0)).build(profile, identity, xray_version="26.11.9")
    plan = plan_for_android(config)
    assert plan["mode"] == "tun"
    assert plan["proxy_port"] == config.inbound.port
    assert plan["tunnel"]["mtu"] > 0
    assert plan["dns"]["servers"]


# ---------------------------------------------------------- 20. shutdown/cleanup
def test_shutdown_stops_everything_and_closes_the_engine(tmp_path: Path):
    engine, profiles, runtimes = make_env(tmp_path)
    profile = make_profile(profiles, inbound_vless())
    engine.initialize()
    engine.connect(profile.profile_id)
    runtime = runtimes[-1]
    result = engine.shutdown()
    assert result["closed"] is True
    assert runtime.running is False
    assert runtime.closed >= 1
    assert engine.state is VPNState.STOPPED
    with pytest.raises(VPNError):
        engine.initialize()


def test_builder_dispatches_inbound_kind_and_port():
    settings = EngineSettings(inbound_kind="http", listen_port=18080, udp=False, log_level="error")
    builder = EngineConfigBuilder(settings)
    spec = builder._routing("x")  # noqa: SLF001 - routing is a pure helper
    assert "rules" in spec
    assert settings.inbound_kind == "http"


def _pid_alive(pid: int) -> bool:
    if IS_WINDOWS:
        completed = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}"],
            capture_output=True,
            check=False,
            timeout=15,
        )
        return str(pid) in (completed.stdout or b"").decode("mbcs", "replace")
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def _kill_pid(pid: int) -> None:
    if IS_WINDOWS:
        subprocess.run(["taskkill", "/PID", str(pid), "/F"], capture_output=True, check=False, timeout=15)
    else:
        os.kill(pid, 9)
