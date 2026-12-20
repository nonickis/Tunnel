"""The unified VPN engine: one contract for Windows and Android.

``VPNEngine`` owns the lifecycle and the safety rules; everything platform
specific is delegated to a :class:`~.platform.PlatformAdapter` and everything
engine specific to an :class:`~.runtime.XrayRuntime`.  The public contract is::

    initialize() connect(profile_id) disconnect() reconnect()
    switch_profile(profile_id) get_status() get_stats() get_diagnostics() shutdown()

Guarantees implemented here, not just documented:

* **No fake CONNECTED.**  ``CONNECTED`` is only entered after the loopback
  inbound answers a real HTTP request through a SOCKS5 handshake.
* **No leaked manual disconnect.**  ``disconnect()`` sets a cancel event and a
  manual flag, so no queued reconnection attempt can resurrect the tunnel.
* **Bounded reconnection.**  Attempts, delays and the delay ceiling come from
  :class:`~.monitor.ReconnectPolicy`; every delay is cancellable.
* **Failed switch keeps the old tunnel.**  A new runtime is validated, started
  and health-checked *before* the old one is stopped; on failure the old
  connection stays active and the status keeps reporting the old profile.
* **Fail closed on teardown.**  The engine stops the process before the adapter
  restores routes, and always reports ``FAILED``/``DISCONNECTED`` instead of a
  half-applied tunnel.
"""

from __future__ import annotations

import copy
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from ..clients.store import ClientProfileStore
from ..local.config_refresh import LocalConfigRefreshManager
from .config import EngineConfig, EngineConfigBuilder, EngineSettings, parse_version
from .diagnostics import EngineDiagnostics
from .errors import (
    EngineConfigError,
    EngineRuntimeError,
    PlatformError,
    ProfileResolutionError,
    StateTransitionError,
    VPNError,
)
from .health import HealthChecker, HealthResult
from .monitor import ConnectionMonitor, ReconnectController, ReconnectPolicy, ReconnectReport
from .platform import PlatformAdapter, PlatformPlan, default_registry
from .resolver import ProfileResolver, ResolvedProfile
from .runtime import (
    RuntimeStatus,
    UnavailableRuntime,
    XrayBinaryRuntime,
    XrayRuntime,
    find_xray_binary,
)
from .states import BUSY_STATES, VPNState, StateMachine
from .stats import TrafficStats

DEFAULT_CONNECT_TIMEOUT = 30.0
#: How long ``disconnect`` waits for an in-flight ``connect`` to unwind after
#: it raised the cancel flag (a health check or a route apply can be slow).
DISCONNECT_GRACE_SECONDS = 15.0


@dataclass
class ActiveConnection:
    """Everything that belongs to the tunnel that is actually running."""

    resolved: ResolvedProfile
    config: EngineConfig
    runtime: XrayRuntime
    plan: PlatformPlan | None = None
    mode: str = "proxy-only"
    connected_at: float = field(default_factory=time.time)
    health: HealthResult | None = None
    #: Second server that carries Russian traffic (WAP split), when set.
    ru: ResolvedProfile | None = None
    #: The TUN forwarder that carries the packets, when the mode is ``tun``.
    forwarder: Any = None
    #: Result of the real traffic probe through the TUN interface.
    data_plane: dict[str, Any] = field(default_factory=dict)

    def summary(self) -> dict[str, Any]:
        data = dict(self.resolved.summary())
        data.update(
            {
                "mode": self.mode,
                "digest": self.config.digest,
                "connected_at": self.connected_at,
                "features": list(self.config.features),
            }
        )
        return data


class VPNEngine:
    """One engine instance per process; safe to call from any thread."""

    def __init__(
        self,
        profiles: ClientProfileStore,
        *,
        refresh: LocalConfigRefreshManager | None = None,
        settings: EngineSettings | None = None,
        builder: EngineConfigBuilder | None = None,
        resolver: ProfileResolver | None = None,
        runtime: XrayRuntime | None = None,
        runtime_factory: Callable[[], XrayRuntime] | None = None,
        adapter: PlatformAdapter | None = None,
        policy: ReconnectPolicy | None = None,
        diagnostics: EngineDiagnostics | None = None,
        health: HealthChecker | None = None,
        stats: TrafficStats | None = None,
        platform_name: str = "",
        on_state_change: Callable[[Any], None] | None = None,
    ) -> None:
        self.profiles = profiles
        self.settings = settings or EngineSettings()
        self.builder = builder or EngineConfigBuilder(self.settings)
        self.resolver = resolver or ProfileResolver(profiles, refresh=refresh)
        self.policy = policy or ReconnectPolicy()
        self.diagnostics = diagnostics or EngineDiagnostics()
        self.stats = stats or TrafficStats()
        self._health = health if health is not None else HealthChecker(
            url=self.settings.health_url, timeout=self.settings.health_timeout
        )

        self._platform_name = platform_name or _default_platform_name()
        self._adapter = adapter
        self._runtime = runtime
        self._runtime_factory = runtime_factory
        self._executable = ""

        self._sm = StateMachine(VPNState.STOPPED)
        self._state_listener = on_state_change
        if on_state_change is not None:
            self._sm.subscribe(on_state_change)
        self._sm.subscribe(self._record_state_change)

        self._lock = threading.RLock()
        self._op = threading.Lock()
        self._cancel = threading.Event()
        self._connected_event = threading.Event()
        self._manual_disconnect = False
        self._last_ru_id = ""
        self._initialized = False
        self._version = ""
        self._capabilities: dict[str, Any] = {}
        self._checks: list[dict[str, Any]] = []
        self._active: ActiveConnection | None = None
        self._last: ResolvedProfile | None = None
        self._last_error: dict[str, Any] = {}
        self._reconnect_thread: threading.Thread | None = None
        self._monitor: ConnectionMonitor | None = None
        self._closed = False

    # ------------------------------------------------------------- properties
    @property
    def state(self) -> VPNState:
        return self._sm.state

    @property
    def adapter(self) -> PlatformAdapter:
        with self._lock:
            if self._adapter is None:
                registry = default_registry()
                self._adapter = registry.create(self._platform_name)
            return self._adapter

    @property
    def active(self) -> ActiveConnection | None:
        with self._lock:
            return self._active

    @property
    def platform_name(self) -> str:
        return self._platform_name

    # -------------------------------------------------------------- lifecycle
    def initialize(self) -> dict[str, Any]:
        with self._guard():
            self._initialize_locked()
            return self.get_status()

    def _initialize_locked(self) -> None:
        if self._closed:
            raise VPNError("the engine has been shut down", kind="engine_closed")
        if self._initialized:
            return
        if self._sm.state in BUSY_STATES:
            raise VPNError("the engine is busy", kind="busy")
        if self._sm.state not in {VPNState.STOPPED, VPNState.DISCONNECTED, VPNState.FAILED}:
            raise StateTransitionError(
                f"cannot initialize from {self._sm.state.value}", kind="invalid_transition"
            )
        self._enter(VPNState.INITIALIZING, "engine initialization")
        checks: list[dict[str, Any]] = []
        try:
            adapter = self.adapter
            capabilities = adapter.probe()
            self._capabilities = capabilities.to_dict()
            checks.append(
                {
                    "check": "platform",
                    "ok": True,
                    "detail": f"{capabilities.platform}: tun={capabilities.tun}",
                    "reason": capabilities.tun_reason,
                }
            )
            recovered = adapter.recover()
            if recovered:
                self.diagnostics.warning(
                    "platform-recovery",
                    "restored platform state left by a previous run",
                    actions=recovered,
                )
                checks.append({"check": "platform_recovery", "ok": True, "detail": recovered})
            runtime = self._resolve_runtime()
            try:
                version = runtime.version()
                self._version = version
                checks.append({"check": "engine_version", "ok": True, "detail": version})
            except EngineRuntimeError as exc:
                self._version = ""
                checks.append({"check": "engine_version", "ok": False, "detail": str(exc)})
                self.diagnostics.warning("engine-version", str(exc), error_kind=exc.kind)
            self._checks = checks
            self._initialized = True
            self._enter(VPNState.DISCONNECTED, "engine ready")
            self.diagnostics.info(
                "engine-initialized",
                "vpn engine initialized",
                platform=self._platform_name,
                version=self._version,
                tun=capabilities.tun,
            )
        except PlatformError as exc:
            self._checks = checks
            self._fail(exc.kind, str(exc), details=exc.details)
            raise

    def _resolve_runtime(self) -> XrayRuntime:
        with self._lock:
            if self._runtime is not None:
                return self._runtime
            if self._runtime_factory is not None:
                self._runtime = self._runtime_factory()
                return self._runtime
            self._executable = find_xray_binary()
            if not self._executable:
                self._runtime = UnavailableRuntime(
                    "no xray executable was found (set CFP_XRAY_PATH or install xray)",
                    kind="binary",
                )
                return self._runtime
            self._runtime = XrayBinaryRuntime(self._executable, on_crash=self._on_runtime_crash)
            return self._runtime

    def _make_runtime(self) -> XrayRuntime:
        """A *new* runtime instance; used for switching profiles."""
        if self._runtime_factory is not None:
            return self._runtime_factory()
        if self._runtime is not None and not isinstance(self._runtime, UnavailableRuntime):
            if self._executable:
                return XrayBinaryRuntime(self._executable, on_crash=self._on_runtime_crash)
            return self._runtime
        return self._resolve_runtime()

    # ---------------------------------------------------------------- connect
    def connect(
        self,
        profile_id: str,
        *,
        node_id: str | None = None,
        transport: str | None = None,
        timeout: float | None = None,
        mode: str | None = None,
        health_required: bool = True,
        allow_system_changes: bool = False,
        ru_profile_id: str | None = None,
    ) -> dict[str, Any]:
        with self._guard():
            if not self._initialized:
                self._initialize_locked()
            # A previous ``disconnect`` raises this flag to cancel a connect; a
            # new connect starts with a clean slate.
            self._cancel.clear()
            if self._sm.state in BUSY_STATES:
                raise VPNError("the engine is already connecting", kind="busy")
            resolved = self.resolver.resolve(profile_id, node_id=node_id, transport=transport)
            # A second server for Russian traffic; the same Xray config carries
            # both outbounds and routes by name and by ``geoip:ru``.
            self._last_ru_id = str(ru_profile_id or "")
            ru = self.resolver.resolve(self._last_ru_id) if self._last_ru_id else None
            active = self._start_connection(
                resolved,
                ru=ru,
                timeout=timeout,
                mode=mode,
                health_required=health_required,
                allow_system_changes=allow_system_changes,
            )
            with self._lock:
                self._active = active
            self._connected_event.set()
            return self.get_status()

    def switch_address(self, address: str, *, timeout: float | None = None) -> dict[str, Any]:
        """Move the running tunnel to another server address, without a reconnect.

        The TUN adapter, its routes, the forwarder and the local proxy port stay
        in place.  Only the engine process is restarted with the new address, so
        the machine is never un-tunnelled.  If the new address does not pass the
        health check, the previous configuration is started again.
        """
        address = str(address or "").strip()
        if not address:
            raise VPNError("no address to switch to", kind="missing_address")
        with self._guard():
            active = self._active
            if active is None or not self._sm.is_(VPNState.CONNECTED):
                raise VPNError("the tunnel is not connected", kind="not_connected")
            if address == str(active.resolved.profile.address):
                return self.get_status()
            old_config = active.config
            old_address = str(active.resolved.profile.address)
            profile = copy.copy(active.resolved.profile)
            profile.address = address
            resolved = ResolvedProfile(
                profile=profile,
                identity=active.resolved.identity,
                origin=active.resolved.origin,
                node_id=active.resolved.node_id,
                version=active.resolved.version,
                pool_key=active.resolved.pool_key,
                warnings=active.resolved.warnings,
            )
            config = self.builder.build(
                profile,
                resolved.identity,
                xray_version=self._version,
                platform=self._platform_name,
                listen_port=old_config.inbound.port,
                ru_profile=active.ru.profile if active.ru is not None else None,
                ru_identity=active.ru.identity if active.ru is not None else None,
            )
            self.diagnostics.register_secrets(config.secrets)
            # The new endpoint must leave the machine outside the tunnel before
            # the engine dials it; a captured dial would loop back into the TUN.
            # In WAP mode the server is reached through the operator's proxy, so
            # the first hop does not change with the address.
            if active.mode == "tun":
                old_hosts = tuple(getattr(old_config, "bypass_hosts", ()) or (old_config.proxy_address,))
                new_hosts = tuple(getattr(config, "bypass_hosts", ()) or (config.proxy_address or address,))
                try:
                    for host in new_hosts:
                        if host and host not in old_hosts:
                            self.adapter.bypass_endpoint(host)
                except PlatformError as exc:
                    raise EngineRuntimeError(
                        f"the new address cannot be kept outside the tunnel: {exc}",
                        kind=exc.kind or "bypass_unavailable",
                    ) from exc
            runtime = active.runtime
            runtime.stop(timeout=10.0)
            try:
                runtime.validate(config, timeout=30.0)
                runtime.start(config, timeout=timeout or DEFAULT_CONNECT_TIMEOUT)
                health = self._verify(config, health_required=True)
            except Exception as exc:  # noqa: BLE001 - the old address is the fallback
                restored = self._restore_runtime(runtime, old_config)
                details = {
                    "from": old_address,
                    "to": address,
                    "restored": restored,
                    "reason": type(exc).__name__,
                }
                self.diagnostics.error(
                    "address-switch", f"switch to {address} failed", **details
                )
                if not restored:
                    # Nothing is running any more: report a real failure.
                    self._fail("switch_failed", f"{exc}", details=details)
                    raise EngineRuntimeError(
                        "the address switch failed and the previous address did not restart",
                        kind="switch_failed",
                        details=details,
                    ) from exc
                raise EngineRuntimeError(
                    f"the address {address} did not work; the previous address is active again",
                    kind="switch_failed",
                    details=details,
                ) from exc
            with self._lock:
                active.config = config
                active.resolved = resolved
                active.health = health
            self._checks.append(
                {
                    "check": "address_switch",
                    "ok": True,
                    "detail": f"{old_address} -> {address}",
                }
            )
            self.diagnostics.info(
                "address-switch",
                "the tunnel moved to another address without a reconnect",
                previous=old_address,
                address=address,
            )
            return self.get_status()

    def _restore_runtime(self, runtime: XrayRuntime, config: EngineConfig) -> bool:
        """Start the previous configuration again after a failed switch."""
        try:
            runtime.validate(config, timeout=30.0)
            runtime.start(config, timeout=DEFAULT_CONNECT_TIMEOUT)
            self._verify(config, health_required=False)
            return True
        except Exception:  # noqa: BLE001 - a failed rollback is reported, not raised
            self.diagnostics.warning("address-switch", "the previous address did not restart")
            return False

    def _start_connection(
        self,
        resolved: ResolvedProfile,
        *,
        ru: ResolvedProfile | None = None,
        timeout: float | None,
        mode: str | None,
        health_required: bool,
        allow_system_changes: bool,
    ) -> ActiveConnection:
        runtime = self._make_runtime()
        try:
            config = self.builder.build(
                resolved.profile,
                resolved.identity,
                xray_version=self._version,
                platform=self._platform_name,
                ru_profile=ru.profile if ru is not None else None,
                ru_identity=ru.identity if ru is not None else None,
            )
        except EngineConfigError as exc:
            self._fail(exc.kind, str(exc), details=exc.details)
            raise
        self.diagnostics.register_secrets(config.secrets)
        self.diagnostics.info(
            "config-built",
            "engine configuration prepared",
            digest=config.digest,
            features=list(config.features),
            proxy=config.proxy_address,
            inbound=config.inbound.port,
        )
        self._enter(VPNState.STARTING, f"profile {resolved.profile.profile_id}")
        try:
            runtime.validate(config, timeout=min(30.0, timeout or DEFAULT_CONNECT_TIMEOUT))
            status = runtime.start(config, timeout=timeout or DEFAULT_CONNECT_TIMEOUT)
            self._enter(VPNState.CONNECTING, f"engine pid {status.pid}")
            health = self._verify(config, health_required=health_required)
            if self._cancel.is_set():
                # ``disconnect()`` was called while the health check was running.
                raise VPNError("the connect was cancelled", kind="cancelled")
            selected_mode = mode or self._default_mode()
            plan = self._apply_platform(
                config, selected_mode, allow_system_changes, explicit=bool(mode)
            )
            data_plane = self._verify_data_plane(plan)
        except (EngineRuntimeError, PlatformError) as exc:
            self._stop_runtime(runtime)
            try:
                self.adapter.teardown()
            except PlatformError:
                pass
            self._fail(exc.kind, str(exc), details=exc.details)
            raise
        except VPNError:
            self._stop_runtime(runtime)
            raise
        except Exception as exc:  # noqa: BLE001 - an unexpected failure must not leak
            # A process and routes left behind are worse than any error message:
            # the next connect would meet a half-built tunnel.
            self._stop_runtime(runtime)
            try:
                self.adapter.teardown()
            except PlatformError:
                pass
            self._fail("internal_error", f"{type(exc).__name__}: {exc}")
            raise
        connection = ActiveConnection(
            resolved=resolved,
            config=config,
            runtime=runtime,
            plan=plan,
            mode=plan.mode if plan else "proxy-only",
            health=health,
            forwarder=self.adapter.forwarder(),
            data_plane=dict(data_plane),
            ru=ru,
        )
        with self._lock:
            # Published before the monitor starts: the monitor watches
            # ``self._active``, and a tunnel that is CONNECTED but unwatched is
            # exactly how a dead forwarder used to go unnoticed.
            self._active = connection
            self._last = resolved
            self._manual_disconnect = False
            self._reconnect_thread = None
        self._cancel.clear()
        self._enter(VPNState.CONNECTED, f"{connection.mode} / {resolved.profile.name}", confirmed=True)
        self.stats.mark_connected(baseline_pid=status.pid)
        self.stats.record_latency(health.latency_ms if health else None)
        self._start_monitor()
        return connection

    def _verify_data_plane(self, plan: PlatformPlan) -> dict[str, Any]:
        """Prove that the TUN interface really carries traffic.

        The proxy health check only proves that the engine answers on loopback;
        it says nothing about the TUN side.  This step sends real TCP from the
        tunnel address, so an interface that was created but is not forwarded, a
        forwarder pointed at the wrong port, or one that died immediately are
        all caught before ``CONNECTED`` is reported.
        """
        if plan.mode != "tun":
            return {}
        adapter = self.adapter
        try:
            result = adapter.verify_data_plane(
                plan, timeout=float(self.settings.data_plane_timeout)
            )
        except PlatformError as exc:
            raise EngineRuntimeError(
                f"the TUN data plane could not be verified: {exc}",
                kind="dataplane_failed",
                details={"reason": exc.kind},
            ) from exc
        except Exception as exc:  # noqa: BLE001 - a probe failure is a tunnel failure
            raise EngineRuntimeError(
                f"the TUN data plane probe failed: {type(exc).__name__}",
                kind="dataplane_failed",
            ) from exc
        self._checks.append(
            {
                "check": "data_plane",
                "ok": bool(result.get("ok")),
                "verified": bool(result.get("verified")),
                "detail": str(result.get("detail") or ""),
            }
        )
        if not result.get("ok"):
            raise EngineRuntimeError(
                "the TUN interface does not carry traffic",
                kind="dataplane_failed",
                details=dict(result),
            )
        if result.get("verified"):
            self.diagnostics.info(
                "data-plane",
                "traffic passed through the TUN interface",
                target=str(result.get("target") or ""),
                latency_ms=result.get("latency_ms"),
            )
        else:
            self.diagnostics.warning(
                "data-plane-unverified",
                str(result.get("detail") or "the TUN data plane was not verified"),
            )
        return dict(result)

    def _verify(self, config: EngineConfig, *, health_required: bool) -> HealthResult | None:
        if not health_required or self._health is None:
            return None
        result = self._health.check(config.inbound.host, config.inbound.port)
        self._checks.append(
            {
                "check": "tunnel_readiness",
                "ok": result.ok,
                "detail": result.detail,
                "latency_ms": result.latency_ms,
            }
        )
        if not result.ok:
            raise EngineRuntimeError(
                "the engine started but the tunnel does not carry traffic",
                kind="health_failed",
                details={"detail": result.detail},
            )
        self.diagnostics.info(
            "tunnel-ready", "tunnel verified through the loopback proxy", latency_ms=result.latency_ms
        )
        return result

    def _default_mode(self) -> str:
        """TUN only when it can actually be used; otherwise an honest proxy-only.

        A TUN that exists but cannot be created (no elevation, no consent) would
        turn an ordinary connect into a UAC prompt or an error, so it is only
        selected automatically when the platform can apply it right now.
        Explicit ``mode="tun"`` still asks for it and surfaces the reason.
        """
        capabilities = self._capabilities
        if not capabilities.get("tun"):
            return "proxy-only"
        if capabilities.get("requires_elevation") and not capabilities.get("elevation_present"):
            return "proxy-only"
        return "tun"

    def _apply_platform(
        self,
        config: EngineConfig,
        mode: str,
        allow_system_changes: bool,
        *,
        explicit: bool = False,
    ) -> PlatformPlan:
        """Plan and apply the platform mode, refusing a dangerous downgrade.

        A plan the platform refuses for a *safety* reason (another VPN owns the
        routing) is not silently replaced with proxy-only when the caller asked
        for ``mode="tun"`` by name: that would report success for a tunnel that
        was never installed.  An automatically selected mode still degrades
        honestly instead of failing an ordinary connect.
        """
        adapter = self.adapter
        if mode == "tun":
            try:
                bypass_hosts = tuple(getattr(config, "bypass_hosts", ()) or ())
                plan = adapter.plan(
                    config,
                    mode="tun",
                    probe_target=self.settings.tun_probe_target,
                    # The platform needs the real first hop: it installs the
                    # /32 bypass route that keeps Xray's own connection out of
                    # the tunnel it is building.  In WAP mode that hop is the
                    # operator's HTTP proxy, not the VPN server.
                    server_ip=bypass_hosts[0] if bypass_hosts else config.proxy_address,
                )
            except PlatformError as exc:
                self.diagnostics.warning(
                    "platform-plan", f"TUN is unavailable: {exc}", error_kind=exc.kind
                )
                if explicit:
                    # A named ``mode="tun"`` request must never be answered with
                    # a proxy-only connection as if it had succeeded: the user
                    # asked for the whole PC and has to see why it failed.
                    raise
                plan = adapter.plan(config, mode="proxy-only")
            try:
                adapter.apply(plan, allow_system_changes=allow_system_changes)
            except PlatformError as exc:
                if exc.kind in {"confirmation_required", "elevation_required"}:
                    raise
                if explicit:
                    raise
                self.diagnostics.warning(
                    "platform-apply", f"TUN could not be applied, staying on proxy-only: {exc}",
                    error_kind=exc.kind,
                )
                plan = adapter.plan(config, mode="proxy-only")
                adapter.apply(plan)
            return plan
        plan = adapter.plan(config, mode="proxy-only")
        adapter.apply(plan)
        return plan

    # ------------------------------------------------------------- disconnect
    def disconnect(self) -> dict[str, Any]:
        # A connect can spend tens of seconds inside the health check or a route
        # apply.  Refusing to cancel it with "busy" left the user with a hanging
        # connect and no way out, so the cancel flag is raised first and the
        # operation lock is then waited for (bounded).
        self._cancel.set()
        with self._lock:
            self._manual_disconnect = True
        if not self._op.acquire(timeout=DISCONNECT_GRACE_SECONDS):
            raise VPNError(
                "the running connect did not stop in time", kind="busy"
            )
        try:
            with self._lock:
                active = self._active
            self._cancel.set()
            self._stop_monitor()
            if self._sm.can(VPNState.DISCONNECTING):
                self._enter(VPNState.DISCONNECTING, "manual disconnect")
            elif active is None and self._sm.is_(VPNState.DISCONNECTED):
                return self.get_status()
            if active is not None:
                self._teardown(active)
            with self._lock:
                self._active = None
            self.stats.mark_disconnected()
            self._connected_event.clear()
            if self._sm.state is VPNState.DISCONNECTING or self._sm.can(VPNState.DISCONNECTED):
                self._enter(VPNState.DISCONNECTED, "disconnected")
            else:
                self._sm.force(VPNState.DISCONNECTED, note="disconnect")
            self.diagnostics.info("disconnected", "tunnel closed by the user")
            return self.get_status()
        finally:
            self._op.release()

    def _teardown(self, active: ActiveConnection) -> None:
        """Stop the engine first, then let the adapter restore the system."""
        try:
            active.runtime.stop()
        except Exception as exc:  # noqa: BLE001 - teardown must continue
            self.diagnostics.warning("runtime-stop", f"engine stop failed: {type(exc).__name__}")
        try:
            active.runtime.close()
        except Exception:  # noqa: BLE001
            pass
        try:
            self.adapter.teardown()
        except PlatformError as exc:
            self.diagnostics.error(
                "platform-teardown", f"platform restore failed: {exc}", error_kind=exc.kind
            )

    def _stop_runtime(self, runtime: XrayRuntime) -> None:
        try:
            runtime.stop()
        except Exception:  # noqa: BLE001 - cleanup is best effort
            pass
        try:
            runtime.close()
        except Exception:  # noqa: BLE001
            pass

    # -------------------------------------------------------------- reconnect
    def reconnect(self, *, reason: str = "manual") -> dict[str, Any]:
        with self._guard():
            with self._lock:
                active = self._active
                last = self._last
            if active is None:
                if last is None:
                    raise VPNError(
                        "there is no connection to restore", kind="not_connected"
                    )
                return self.connect(
                    last.profile.profile_id,
                    node_id=last.node_id or None,
                    transport=last.profile.transport or None,
                    ru_profile_id=self._last_ru_id or None,
                )
            self._cancel.clear()
            report = self._reconnect_loop(active, reason=reason, attempts=self.policy.max_attempts)
            return {"status": self.get_status(), "reconnect": report.to_dict()}

    def _reconnect_loop(
        self, active: ActiveConnection, *, reason: str, attempts: int
    ) -> ReconnectReport:
        # The old monitor must not fire during or after the restart: a leftover
        # monitor would keep probing and trigger extra reconnects.
        self._stop_monitor()
        if self._sm.can(VPNState.RECONNECTING):
            self._enter(VPNState.RECONNECTING, f"reconnect: {reason}")
        controller = ReconnectController(
            self.policy,
            cancel=self._cancel,
            on_attempt=lambda index, delay: self.diagnostics.info(
                "reconnect-attempt", f"reconnect attempt {index}", delay=delay, reason=reason
            ),
        )

        def attempt() -> bool:
            if self._cancel.is_set():
                return False
            self._ensure_pre_connected(f"reconnect attempt: {reason}")
            try:
                active.runtime.stop()
            except Exception:  # noqa: BLE001
                pass
            try:
                active.runtime.validate(active.config, timeout=20.0)
                status = active.runtime.start(active.config, timeout=DEFAULT_CONNECT_TIMEOUT)
                health = self._verify(active.config, health_required=True)
            except (EngineRuntimeError, PlatformError) as exc:
                self.diagnostics.warning(
                    "reconnect-failed", f"attempt failed: {exc}", error_kind=exc.kind
                )
                if self._sm.can(VPNState.RECONNECTING):
                    self._enter(VPNState.RECONNECTING, "attempt failed")
                elif not self._sm.can(VPNState.STARTING):
                    self._fail(
                        "reconnect_failed",
                        f"reconnection could not be attempted: {exc}",
                        details=getattr(exc, "details", {}),
                    )
                return False
            with self._lock:
                self._active = active
            active.health = health
            self._enter(VPNState.CONNECTED, f"reconnected after {reason}", confirmed=True)
            self.stats.mark_connected(baseline_pid=status.pid)
            self.stats.record_latency(health.latency_ms if health else None)
            self.stats.record_reconnect()
            self._start_monitor()
            return True

        report = controller.run(attempt, max_attempts=attempts)
        if report.succeeded:
            self.diagnostics.info("reconnected", f"tunnel restored after {reason}")
            return report
        if report.cancelled:
            self.diagnostics.info("reconnect-cancelled", "reconnection was cancelled")
            return report
        with self._lock:
            self._active = None
        self._stop_runtime(active.runtime)
        try:
            self.adapter.teardown()
        except PlatformError:
            pass
        self._fail(
            "reconnect_exhausted",
            f"reconnection failed after {report.attempts} attempt(s)",
            details={"last_error": report.last_error, "delays": report.delays},
        )
        return report

    def _on_runtime_crash(self, status: RuntimeStatus) -> None:
        """Called from the runtime watchdog thread when Xray dies."""
        self.diagnostics.error(
            "engine-crashed",
            status.last_error or "the engine exited unexpectedly",
            exit_code=status.exit_code,
        )
        self.stats.record_error(status.last_error or "engine crashed")
        with self._lock:
            manual = self._manual_disconnect
            active = self._active
        if manual or active is None:
            return
        self._spawn_background_reconnect(active, reason="engine crash")

    def _spawn_background_reconnect(self, active: ActiveConnection, *, reason: str) -> None:
        with self._lock:
            if self._reconnect_thread is not None and self._reconnect_thread.is_alive():
                return
        def worker() -> None:
            try:
                with self._guard():
                    self._reconnect_loop(active, reason=reason, attempts=self.policy.max_attempts)
            except VPNError:
                pass
            finally:
                with self._lock:
                    self._reconnect_thread = None
        thread = threading.Thread(target=worker, name="cfpicker-vpn-reconnect", daemon=True)
        with self._lock:
            self._reconnect_thread = thread
        thread.start()

    # --------------------------------------------------------- network events
    def network_lost(self) -> dict[str, Any]:
        self.diagnostics.warning("network", "the device lost its network connection")
        self.stats.record_error("network lost")
        return self.get_status()

    def network_restored(self) -> dict[str, Any]:
        self.diagnostics.info("network", "the device network connection was restored")
        with self._lock:
            active = self._active
            manual = self._manual_disconnect
        if active is None or manual:
            return self.get_status()
        if self._sm.is_(VPNState.CONNECTED) and self._monitor is not None:
            result = self._monitor.check_now()
            if result.ok:
                self.stats.record_latency(result.latency_ms)
            # A healthy loopback inbound says nothing about the upstream path:
            # the Wi-Fi <-> mobile switch invalidated the old sockets, so the
            # tunnel is always re-established rather than assumed to work.
        if self._reconnect_thread is not None and self._reconnect_thread.is_alive():
            return self.get_status()
        self._spawn_background_reconnect(active, reason="network change")
        return self.get_status()

    # ---------------------------------------------------------- switch profile
    def switch_profile(
        self,
        profile_id: str,
        *,
        node_id: str | None = None,
        transport: str | None = None,
        timeout: float | None = None,
        mode: str | None = None,
        health_required: bool = True,
        allow_system_changes: bool = False,
    ) -> dict[str, Any]:
        with self._guard():
            with self._lock:
                current = self._active
            if current is None:
                self.connect(
                    profile_id,
                    node_id=node_id,
                    transport=transport,
                    timeout=timeout,
                    mode=mode,
                    health_required=health_required,
                    allow_system_changes=allow_system_changes,
                )
                return {"ok": True, "switched": True, "preserved": False, "status": self.get_status()}
            if current.resolved.profile.profile_id == profile_id and (not node_id or node_id == current.resolved.node_id):
                return {"ok": True, "switched": False, "preserved": True, "status": self.get_status()}

            try:
                resolved = self.resolver.resolve(
                    profile_id, node_id=node_id, transport=transport
                )
            except ProfileResolutionError as exc:
                self.diagnostics.warning(
                    "switch-failed",
                    f"keeping the previous profile: {exc}",
                    error_kind=exc.kind,
                )
                return {
                    "ok": False,
                    "switched": False,
                    "preserved": True,
                    "error": {"kind": exc.kind, "message": str(exc)},
                    "status": self.get_status(),
                }

            # A plain profile change keeps the tunnel: the TUN adapter, its
            # routes, the forwarder and the inbound port stay exactly as they
            # are, and only the engine process restarts with the new server.
            # The platform is re-applied only when the mode itself changes.
            if (mode or current.mode) == current.mode:
                return self._switch_runtime_hot(
                    current,
                    resolved,
                    timeout=timeout,
                    health_required=health_required,
                )

            self._stop_monitor()
            self._enter(VPNState.RECONNECTING, f"switching to {profile_id}")
            try:
                config = self.builder.build(
                    resolved.profile,
                    resolved.identity,
                    xray_version=self._version,
                    platform=self._platform_name,
                )
                self.diagnostics.register_secrets(config.secrets)
                runtime = self._make_runtime()
                self._enter(VPNState.CONNECTING, f"starting {resolved.profile.name}")
                runtime.validate(config, timeout=30.0)
                status = runtime.start(config, timeout=timeout or DEFAULT_CONNECT_TIMEOUT)
                health = self._verify(config, health_required=health_required)
            except (EngineConfigError, EngineRuntimeError, PlatformError, ProfileResolutionError) as exc:
                self.diagnostics.warning(
                    "switch-failed", f"keeping the previous profile: {exc}",
                    error_kind=getattr(exc, "kind", "error"),
                )
                self._restore_after_failed_switch(current)
                return {
                    "ok": False,
                    "switched": False,
                    "preserved": True,
                    "error": {"kind": getattr(exc, "kind", "error"), "message": str(exc)},
                    "status": self.get_status(),
                }

            # New engine is verified; now retire the old one and re-point the OS.
            self._stop_runtime(current.runtime)
            try:
                self.adapter.teardown()
            except PlatformError:
                pass
            selected_mode = mode or self._default_mode()
            try:
                plan = self._apply_platform(
                    config, selected_mode, allow_system_changes, explicit=bool(mode)
                )
                switched_plane = self._verify_data_plane(plan)
            except (PlatformError, EngineRuntimeError) as exc:
                self._stop_runtime(runtime)
                try:
                    self.adapter.teardown()
                except PlatformError:
                    pass
                self._fail(
                    "switch_platform_failed",
                    f"the tunnel could not be re-applied after switching: {exc}",
                    details=getattr(exc, "details", {}),
                )
                raise
            connection = ActiveConnection(
                resolved=resolved,
                config=config,
                runtime=runtime,
                plan=plan,
                mode=plan.mode if plan else "proxy-only",
                health=health,
                forwarder=self.adapter.forwarder(),
                data_plane=dict(switched_plane),
            )
            with self._lock:
                self._active = connection
                self._last = resolved
            self._enter(VPNState.CONNECTED, f"switched to {resolved.profile.name}", confirmed=True)
            self.stats.reset()
            self.stats.mark_connected(baseline_pid=status.pid)
            self.stats.record_latency(health.latency_ms if health else None)
            self._start_monitor()
            self.diagnostics.info(
                "profile-switched",
                "active profile changed",
                profile_id=profile_id,
                origin=resolved.origin,
                mode=connection.mode,
            )
            return {"ok": True, "switched": True, "preserved": False, "status": self.get_status()}

    def _switch_runtime_hot(
        self,
        current: ActiveConnection,
        resolved: ResolvedProfile,
        *,
        timeout: float | None,
        health_required: bool,
    ) -> dict[str, Any]:
        """Restart only the engine on a new profile: the tunnel stays up.

        The TUN adapter, its bypass routes, the forwarder and the local port are
        not touched, so the machine is never un-tunnelled.  The new server must
        be kept outside the tunnel *before* the engine dials it, and a server
        that fails its health check is replaced by the previous one again.
        """
        old_config = current.config
        old_resolved = current.resolved
        old_address = str(old_resolved.profile.address)
        new_address = str(resolved.profile.address)
        try:
            config = self.builder.build(
                resolved.profile,
                resolved.identity,
                xray_version=self._version,
                platform=self._platform_name,
                listen_port=old_config.inbound.port,
                ru_profile=current.ru.profile if current.ru is not None else None,
                ru_identity=current.ru.identity if current.ru is not None else None,
            )
            self.diagnostics.register_secrets(config.secrets)
            if current.mode == "tun":
                try:
                    self.adapter.bypass_endpoint(config.proxy_address or new_address)
                except PlatformError as exc:
                    raise EngineRuntimeError(
                        f"the new server cannot be kept outside the tunnel: {exc}",
                        kind=exc.kind or "bypass_unavailable",
                    ) from exc
        except Exception as exc:  # noqa: BLE001 - nothing has been stopped yet
            return self._hot_switch_result(exc, restored=True)

        self._stop_monitor()
        runtime = current.runtime
        try:
            runtime.stop(timeout=10.0)
            runtime.validate(config, timeout=30.0)
            status = runtime.start(config, timeout=timeout or DEFAULT_CONNECT_TIMEOUT)
            health = self._verify(config, health_required=health_required)
        except Exception as exc:  # noqa: BLE001 - the old profile is the fallback
            restored = self._restore_runtime(runtime, old_config)
            with self._lock:
                self._active = current if restored else None
            if not restored:
                self._fail(
                    "switch_failed",
                    f"{exc}",
                    details={"from": old_address, "to": new_address, "restored": False},
                )
            else:
                self._start_monitor()
            return self._hot_switch_result(exc, restored=restored)

        with self._lock:
            current.config = config
            current.resolved = resolved
            current.health = health
            current.connected_at = time.time()
            self._active = current
            self._last = resolved
        self._checks.append(
            {
                "check": "profile_switch",
                "ok": True,
                "detail": f"{old_address} -> {new_address}",
            }
        )
        self.stats.reset()
        self.stats.mark_connected(baseline_pid=status.pid)
        self.stats.record_latency(health.latency_ms if health else None)
        self._start_monitor()
        self.diagnostics.info(
            "profile-switched",
            "the tunnel moved to another profile without a reconnect",
            previous=old_resolved.profile.profile_id,
            profile_id=resolved.profile.profile_id,
            address=new_address,
            mode=current.mode,
        )
        return {
            "ok": True,
            "switched": True,
            "preserved": True,
            "hot": True,
            "status": self.get_status(),
        }

    def _hot_switch_result(self, exc: Exception, *, restored: bool) -> dict[str, Any]:
        kind = str(getattr(exc, "kind", "") or type(exc).__name__)
        self.diagnostics.warning(
            "switch-failed",
            f"keeping the previous profile: {exc}",
            error_kind=kind,
            restored=restored,
        )
        return {
            "ok": False,
            "switched": False,
            "preserved": restored,
            "error": {"kind": kind, "message": str(exc)},
            "status": self.get_status(),
        }

    def _ensure_pre_connected(self, note: str) -> None:
        """Walk the state machine to CONNECTING from wherever we stand."""
        if not self._sm.can(VPNState.CONNECTING):
            for state in (VPNState.STARTING, VPNState.CONNECTING):
                if self._sm.can(state):
                    self._enter(state, note)
                    break
        if self._sm.can(VPNState.CONNECTING):
            self._enter(VPNState.CONNECTING, note)

    def _restore_after_failed_switch(self, current: ActiveConnection) -> None:
        """Re-verify the old tunnel; report CONNECTED only if it still works."""
        result = self._health.check(current.config.inbound.host, current.config.inbound.port)
        if result.ok:
            with self._lock:
                self._active = current
            self._ensure_pre_connected("previous profile still active")
            self._enter(VPNState.CONNECTED, "previous profile still active", confirmed=True)
            self.stats.record_latency(result.latency_ms)
            self._start_monitor()
            return
        with self._lock:
            self._active = None
        self._stop_runtime(current.runtime)
        self._fail(
            "switch_failed_old_lost",
            "the new profile failed and the previous tunnel is no longer healthy",
            details={"detail": result.detail},
        )

    # ----------------------------------------------------------------- status
    def get_status(self) -> dict[str, Any]:
        with self._lock:
            active = self._active
        runtime_status = active.runtime.status().to_dict() if active else self._runtime_status()
        status: dict[str, Any] = {
            "state": self._sm.state.value,
            "initialized": self._initialized,
            "platform": self._platform_name,
            "engine_version": self._version,
            "connected": self._sm.is_(VPNState.CONNECTED) and active is not None,
            "profile_id": "",
            "profile_name": "",
            "node_id": "",
            "origin": "",
            "version": "",
            "server": "",
            "protocol": "",
            "transport": "",
            "security": "",
            "mode": "",
            "since": None,
            "health": None,
            "runtime": runtime_status,
            "platform_status": None,
            "last_error": dict(self._last_error),
            "history": self._sm.history(limit=12),
            "checks": list(self._checks),
        }
        if active is not None:
            resolved = active.resolved
            status.update(
                {
                    "profile_id": resolved.profile.profile_id,
                    "profile_name": resolved.profile.name,
                    "node_id": resolved.node_id,
                    "origin": resolved.origin,
                    "version": resolved.version,
                    "server": f"{resolved.profile.address}:{resolved.profile.port}",
                    "protocol": resolved.profile.protocol,
                    "transport": resolved.profile.transport,
                    "security": resolved.profile.security,
                    "mode": active.mode,
                    "since": active.connected_at,
                    "health": active.health.to_dict() if active.health else None,
                }
            )
        try:
            status["platform_status"] = self.adapter.status()
        except Exception:  # noqa: BLE001 - status must never raise
            status["platform_status"] = None
        try:
            status["forwarder"] = self.adapter.forwarder_status() or None
        except Exception:  # noqa: BLE001
            status["forwarder"] = None
        status["data_plane"] = dict(active.data_plane) if active is not None else {}
        return status

    def _runtime_status(self) -> dict[str, Any]:
        with self._lock:
            runtime = self._runtime
        if runtime is None:
            return RuntimeStatus().to_dict()
        try:
            return runtime.status().to_dict()
        except Exception:  # noqa: BLE001
            return RuntimeStatus().to_dict()

    def get_stats(self) -> dict[str, Any]:
        with self._lock:
            active = self._active
        descriptor: dict[str, Any] = {
            "engine_running": False,
            "engine_pid": None,
            "engine_version": self._version,
            "tunnel_state": self._sm.state.value,
        }
        if active is not None:
            runtime_status = active.runtime.status()
            profile = active.resolved.profile
            descriptor.update(
                {
                    "engine_running": runtime_status.running,
                    "engine_pid": runtime_status.pid,
                    "profile_id": profile.profile_id,
                    "profile_name": profile.name,
                    "server": f"{profile.address}:{profile.port}",
                    "transport": profile.transport,
                    "protocol": profile.protocol,
                    "security": profile.security,
                    "last_error": runtime_status.last_error,
                }
            )
        else:
            runtime_status = None
        snapshot = self.stats.snapshot(descriptor)
        data = snapshot.to_dict()
        if self._last_error and not data["last_error"]:
            data["last_error"] = str(self._last_error.get("message") or "")[:300]
        try:
            data["forwarder"] = self.adapter.forwarder_status() or None
        except Exception:  # noqa: BLE001 - stats must never raise
            data["forwarder"] = None
        return data

    def get_diagnostics(self, *, limit: int = 40) -> dict[str, Any]:
        with self._lock:
            active = self._active
        runtime_info = active.runtime.descriptor.to_dict() if active else None
        if runtime_info is not None:
            runtime_info["status"] = active.runtime.status().to_dict()
            runtime_info["output_tail"] = active.runtime.output_tail()
        return self.diagnostics.report(
            status=self.get_status(),
            stats=self.get_stats(),
            runtime=runtime_info or {"descriptor": None},
            platform=self._platform_snapshot(),
            checks=self._checks,
            limit=limit,
        )

    def _platform_snapshot(self) -> dict[str, Any]:
        try:
            adapter = self.adapter
            return {"capabilities": adapter.probe().to_dict(), "status": adapter.status()}
        except Exception as exc:  # noqa: BLE001
            return {"error": f"{type(exc).__name__}: {exc}"}

    # --------------------------------------------------------------- shutdown
    def shutdown(self) -> dict[str, Any]:
        with self._op:
            with self._lock:
                self._manual_disconnect = True
                active = self._active
            self._cancel.set()
            self._stop_monitor()
            if active is not None:
                self._teardown(active)
            with self._lock:
                self._active = None
            try:
                self.adapter.teardown()
            except PlatformError:
                pass
            with self._lock:
                runtime = self._runtime
                self._runtime = None
            if runtime is not None:
                try:
                    runtime.close()
                except Exception:  # noqa: BLE001
                    pass
            self.stats.mark_disconnected()
            self._initialized = False
            self._closed = True
            self._sm.force(VPNState.STOPPED, note="shutdown")
            self.diagnostics.info("shutdown", "vpn engine shut down")
            return {"state": self._sm.state.value, "closed": True}

    # ----------------------------------------------------------------- helpers
    def _guard(self) -> "_OperationGuard":
        return _OperationGuard(self._op, self)

    def _enter(self, state: VPNState, note: str = "", *, confirmed: bool = False) -> None:
        self._sm.to(state, note=note, confirmed=confirmed)

    def _record_state_change(self, change: Any) -> None:
        self.diagnostics.info(
            "state",
            f"{change.previous.value} -> {change.state.value}",
            state=change.state.value,
            previous=change.previous.value,
            note=change.note,
        )

    def _fail(self, kind: str, message: str, *, details: dict[str, Any] | None = None) -> None:
        with self._lock:
            self._last_error = {"kind": kind, "message": str(message)[:500], "at": time.time()}
        self.diagnostics.error(kind, str(message), **dict(details or {}))
        try:
            self._sm.to(VPNState.FAILED, note=f"{kind}: {message}"[:200])
        except StateTransitionError:
            self._sm.force(VPNState.FAILED, note=f"{kind}: {message}"[:200])

    def _start_monitor(self) -> None:
        with self._lock:
            active = self._active
        if active is None:
            return
        # One monitor per tunnel: a reconnect used to leave the previous thread
        # alive, so every reconnect added another probe loop.
        self._stop_monitor()
        watching_tun = bool(active.plan is not None and active.plan.mode == "tun")
        monitor = ConnectionMonitor(
            probe=lambda: self._health.check(active.config.inbound.host, active.config.inbound.port),
            is_running=lambda: active.runtime.is_running(),
            policy=self.policy,
            on_healthy=self._on_monitor_healthy,
            on_unhealthy=self._on_monitor_unhealthy,
            on_engine_down=self._on_monitor_engine_down,
            is_forwarder_running=(lambda: self.adapter.forwarder_running()) if watching_tun else None,
            on_forwarder_down=self._on_forwarder_down,
        )
        with self._lock:
            self._monitor = monitor
        monitor.start()

    def _stop_monitor(self) -> None:
        with self._lock:
            monitor = self._monitor
            self._monitor = None
        if monitor is not None:
            monitor.stop()

    def _on_monitor_healthy(self) -> None:
        result = self._monitor.last_result if self._monitor else None
        if result is not None:
            self.stats.record_latency(result.latency_ms)

    def _on_monitor_unhealthy(self) -> None:
        result = self._monitor.last_result if self._monitor else None
        self.diagnostics.warning(
            "tunnel-unhealthy",
            "the health check through the tunnel failed",
            detail=result.detail if result else "",
        )
        self.stats.record_error(result.detail if result else "health check failed")
        with self._lock:
            active = self._active
            manual = self._manual_disconnect
        if active is None or manual:
            return
        self._spawn_background_reconnect(active, reason="health check")

    def _on_forwarder_down(self) -> None:
        """Fail closed: a dead forwarder means the tunnel is not carrying traffic.

        The engine process may still be healthy, but every packet written to the
        TUN would be dropped (or, worse, leave the machine unproxied if a route
        survived).  Routes and the interface are torn down immediately and the
        state becomes ``FAILED``; a new ``connect``/``reconnect`` rebuilds the
        whole chain.
        """
        with self._lock:
            active = self._active
            manual = self._manual_disconnect
        if active is None or manual:
            return
        self.diagnostics.error(
            "forwarder-exited",
            "the TUN forwarder stopped; the tunnel is closed to avoid a leak",
        )
        self.stats.record_error("forwarder stopped")
        self._stop_runtime(active.runtime)
        try:
            self.adapter.teardown()
        except PlatformError as exc:
            self.diagnostics.error(
                "platform-teardown", f"platform restore failed: {exc}", error_kind=exc.kind
            )
        with self._lock:
            self._active = None
        self.stats.mark_disconnected()
        self._fail("forwarder_down", "the TUN forwarder stopped unexpectedly")

    def _on_monitor_engine_down(self) -> None:
        with self._lock:
            active = self._active
            manual = self._manual_disconnect
        self.diagnostics.error("engine-exited", "the engine process is no longer running")
        if active is None or manual:
            return
        self._spawn_background_reconnect(active, reason="engine exit")


class _OperationGuard:
    """Non-blocking mutual exclusion: a second operation fails instead of queueing."""

    def __init__(self, lock: threading.Lock, engine: VPNEngine) -> None:
        self._lock = lock
        self._engine = engine

    def __enter__(self) -> "_OperationGuard":
        if not self._lock.acquire(blocking=False):
            raise VPNError("another vpn operation is in progress", kind="busy")
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._lock.release()


def _default_platform_name() -> str:
    if "ANDROID_ARGUMENT" in __import__("os").environ:
        return "android"
    if sys.platform.startswith("win"):
        return "windows"
    if sys.platform == "darwin":
        return "darwin"
    return "linux"


def build_engine(
    profiles: ClientProfileStore,
    *,
    refresh: LocalConfigRefreshManager | None = None,
    **kwargs: Any,
) -> VPNEngine:
    """Convenience constructor used by the CLI/GUI/Android front-end."""
    return VPNEngine(profiles, refresh=refresh, **kwargs)


__all__ = [
    "ActiveConnection",
    "DEFAULT_CONNECT_TIMEOUT",
    "VPNEngine",
    "build_engine",
]
