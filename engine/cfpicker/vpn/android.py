"""Android platform adapter: VpnService contract and its native bridge.

Android cannot use the Windows/desktop path at all: the TUN interface is a file
descriptor owned by a ``VpnService``, not something a Python process can create.
The adapter therefore talks to a small, explicit native contract:

    requestPermission()  -> Intent based consent (user must accept)
    startTunnel(plan)    -> establishes Builder + TUN + routes + DNS, foreground
    stopTunnel()         -> releases the descriptor and stops the service
    tunnelState()        -> JSON describing fd/state/error

:class:`JniusBridge` implements that contract through ``pyjnius`` against
``com.dontpanicma.cloudflarepicker.vpn.CfpickerVpnService``.  The ``turn``
rules the adapter enforces:

* without a bridge (desktop tests, or an APK where the module was not built) it
  raises ``platform_unavailable`` -- it never fakes a tun0;
* ``fail_closed`` mode is requested so a dead engine blackholes traffic instead
  of leaking it to the carrier network;
* the descriptor is always released, including after a crash in the engine.
"""

from __future__ import annotations

import json
import os
import sys
import time
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from .config import EngineConfig
from .errors import PlatformError
from .forwarder import ForwarderStatus, TunForwarder, TunForwarderConfig
from .platform import (
    DnsSpec,
    PlatformAdapter,
    PlatformCapabilities,
    PlatformPlan,
    TunnelSpec,
    default_routes,
)

VPN_SERVICE_CLASS = "com.dontpanicma.cloudflarepicker.vpn.CfpickerVpnService"
TUN_ADDRESS = "10.111.222.1"
TUN_PREFIX = 32
TUN_MTU = 1500
DNS_SERVERS = ("1.1.1.1", "1.0.0.1")


@runtime_checkable
class NativeTunnelBridge(Protocol):
    """The three calls the engine needs from the Android native layer."""

    def is_available(self) -> bool: ...

    def permission_granted(self) -> bool: ...

    def request_permission(self, timeout: float = 60.0) -> bool: ...

    def start_tunnel(self, spec: dict[str, Any], timeout: float = 15.0) -> dict[str, Any]: ...

    def stop_tunnel(self, timeout: float = 10.0) -> dict[str, Any]: ...

    def tunnel_state(self) -> dict[str, Any]: ...


class JniusBridge:
    """``pyjnius`` binding to the packaged VpnService (Android runtime only)."""

    def __init__(self, service_class: str = VPN_SERVICE_CLASS) -> None:
        self.service_class = service_class
        self._autoclass: Any = None

    # ------------------------------------------------------------------ setup
    def _service(self) -> Any:
        if self._autoclass is None:
            try:
                from jnius import autoclass  # type: ignore[import-not-found]
            except Exception as exc:  # noqa: BLE001 - desktop or missing pyjnius
                raise PlatformError(
                    "pyjnius is not available in this runtime", kind="bridge_unavailable"
                ) from exc
            try:
                self._autoclass = autoclass(self.service_class)
            except Exception as exc:  # noqa: BLE001 - class not packaged
                raise PlatformError(
                    f"{self.service_class} is not packaged in this build", kind="service_missing"
                ) from exc
        return self._autoclass

    def is_available(self) -> bool:
        try:
            self._service()
            return True
        except PlatformError:
            return False

    def _activity(self) -> Any:
        """The running Kivy activity, needed to host the consent dialog."""
        try:
            from jnius import autoclass  # type: ignore[import-not-found]

            return autoclass("org.kivy.android.PythonActivity").mActivity
        except Exception as exc:  # noqa: BLE001 - desktop or missing p4a activity
            raise PlatformError(
                "the Python activity is not available in this runtime", kind="bridge_unavailable"
            ) from exc

    def permission_granted(self) -> bool:
        return bool(self._service().permissionGranted(self._activity()))

    def request_permission(self, timeout: float = 60.0) -> bool:
        return bool(self._service().requestPermission(self._activity(), int(timeout * 1000)))

    def start_tunnel(self, spec: dict[str, Any], timeout: float = 15.0) -> dict[str, Any]:
        payload = self._service().startTunnel(json.dumps(spec), float(timeout))
        return json.loads(str(payload or "{}"))

    def stop_tunnel(self, timeout: float = 10.0) -> dict[str, Any]:
        payload = self._service().stopTunnel(float(timeout))
        return json.loads(str(payload or "{}"))

    def tunnel_state(self) -> dict[str, Any]:
        payload = self._service().tunnelState()
        return json.loads(str(payload or "{}"))


def is_android_runtime() -> bool:
    return bool(os.environ.get("ANDROID_ARGUMENT")) or "ANDROID_STORAGE" in os.environ


class AndroidPlatformAdapter(PlatformAdapter):
    """TUN through VpnService, or an explicit refusal when it is unavailable."""

    name = "android"

    def __init__(self, *, bridge: NativeTunnelBridge | None = None) -> None:
        self._bridge = bridge if bridge is not None else JniusBridge()
        self._active = False
        self._last_state: dict[str, Any] = {}
        self._forwarder: _ServiceForwarder | None = None

    # ------------------------------------------------------------------ probe
    def probe(self) -> PlatformCapabilities:
        available = False
        reason = ""
        try:
            available = bool(self._bridge.is_available())
        except PlatformError as exc:
            reason = str(exc)
        except Exception as exc:  # noqa: BLE001 - a broken bridge must not crash the probe
            reason = f"{type(exc).__name__}"
        if available:
            reason = "VpnService module is packaged"
        elif not reason:
            reason = "the VpnService module is not available in this build"
        return PlatformCapabilities(
            platform="android",
            tun=available,
            tun_reason=reason,
            requires_elevation=False,
            elevation_present=True,  # VpnService consent replaces root
            route_control=available,
            dns_control=available,
            kill_switch=available,
            foreground_service=available,
            data_plane_probe=True,
            notes=(
                "VpnService consent is requested through an Activity Intent",
                "setBlocking(true) is used so a dead engine cannot leak traffic",
                "the tunnel runs in a foreground service with a persistent notification",
            ),
        )

    # ------------------------------------------------------------------- plan
    def plan(
        self,
        config: EngineConfig,
        *,
        mode: str = "tun",
        packages: list[str] | None = None,
        excluded: list[str] | None = None,
        probe_target: str = "",
    ) -> PlatformPlan:
        if mode == "proxy-only":
            return PlatformPlan(
                mode="proxy-only",
                notes=(f"loopback proxy on 127.0.0.1:{config.inbound.port}",),
            )
        if mode != "tun":
            raise PlatformError(f"unknown mode {mode!r}", kind="mode_unsupported")
        capabilities = self.probe()
        if not capabilities.tun:
            raise PlatformError(
                capabilities.tun_reason, kind="vpn_service_unavailable"
            )
        notes = [
            "the TUN descriptor is owned by CfpickerVpnService and released on stop",
            "blocking mode is enabled: no route means no traffic, not a leak",
        ]
        if packages:
            notes.append(f"only {len(packages)} package(s) are routed through the tunnel")
        return PlatformPlan(
            mode="tun",
            proxy_port=config.inbound.port,
            tunnel=TunnelSpec(name="tun0", address=TUN_ADDRESS, prefix=TUN_PREFIX, mtu=TUN_MTU),
            routes=default_routes("", interface="tun0", metric=0),
            dns=DnsSpec(servers=DNS_SERVERS, interface="tun0", through_tunnel=True),
            kill_switch=True,
            requires_elevation=False,
            probe_targets=(probe_target,) if probe_target else (),
            notes=tuple(notes),
            fail_closed=True,
        )

    # ------------------------------------------------------------------ apply
    def apply(self, plan: PlatformPlan, *, allow_system_changes: bool = False) -> dict[str, Any]:
        if plan.mode == "proxy-only":
            self._active = True
            return {"mode": "proxy-only", "applied": False, "system_changes": []}
        capabilities = self.probe()
        if not capabilities.tun:
            raise PlatformError(capabilities.tun_reason, kind="vpn_service_unavailable")
        try:
            if not self._bridge.permission_granted():
                if not allow_system_changes:
                    raise PlatformError(
                        "the VPN consent dialog requires an explicit user confirmation",
                        kind="confirmation_required",
                        details={"plan": plan.to_dict()},
                    )
                if not self._bridge.request_permission():
                    raise PlatformError("the user denied the VPN consent", kind="permission_denied")
            spec = {
                "mode": plan.mode,
                "socksPort": int(plan.proxy_port),
                "probeTarget": plan.probe_targets[0] if plan.probe_targets else "",
                "tunnel": plan.tunnel.to_dict() if plan.tunnel else None,
                "routes": [item.to_dict() for item in plan.routes],
                "dns": plan.dns.to_dict() if plan.dns else None,
                "blocking": bool(plan.fail_closed),
                "killSwitch": bool(plan.kill_switch),
            }
            forwarder = _ServiceForwarder(self._bridge, spec)
            forwarder.start(timeout=20.0)
        except PlatformError:
            raise
        except Exception as exc:  # noqa: BLE001 - native failures become typed errors
            raise PlatformError(
                f"the VpnService could not start the tunnel: {type(exc).__name__}",
                kind="tunnel_start_failed",
            ) from exc
        self._forwarder = forwarder
        self._last_state = forwarder.state()
        self._active = True
        return {
            "mode": "tun",
            "applied": True,
            "system_changes": [dict(self._last_state)],
            "forwarder": forwarder.status().to_dict(),
        }

    # --------------------------------------------------------------- teardown
    def teardown(self) -> dict[str, Any]:
        forwarder = self._forwarder
        self._forwarder = None
        if forwarder is not None:
            stopped = forwarder.stop()
            self._active = False
            self._last_state = {}
            return {"restored": True, "system_changes": [stopped.to_dict()]}
        try:
            result = self._bridge.stop_tunnel()
        except Exception as exc:  # noqa: BLE001 - teardown must always clear local state
            result = {"ok": False, "error": type(exc).__name__}
        self._active = False
        self._last_state = {}
        return {"restored": True, "system_changes": [dict(result or {})]}

    def forwarder(self) -> TunForwarder | None:
        return self._forwarder

    def verify_data_plane(self, plan: PlatformPlan, *, timeout: float = 8.0) -> dict[str, Any]:
        """Report what the VpnService measured, without inventing a proof.

        The service excludes this app from its own VPN: the engine dials the
        server from the same UID, and a captured dial loops back into the TUN.
        An excluded socket bypasses the tunnel, so the app cannot probe its own
        datapath -- the service reports ``verified=false`` with that reason and
        the engine records ``data-plane-unverified``.  Evidence of user traffic
        has to come from outside the app.
        """
        state: dict[str, Any] = {}
        if self._forwarder is not None:
            state = self._forwarder.state()
        probe = dict(state.get("dataPlane") or {})
        if not probe:
            return {
                "ok": True,
                "verified": False,
                "detail": "the VpnService did not report a data plane probe",
                "targets": list(plan.probe_targets),
            }
        probe.setdefault("ok", True)
        probe["verified"] = bool(probe.get("verified", probe.get("ok", False)))
        return probe

    # ------------------------------------------------------------------ status
    def status(self) -> dict[str, Any]:
        state = dict(self._last_state)
        if not state and self._forwarder is not None:
            state = self._forwarder.state()
        if not state:
            try:
                state = dict(self._bridge.tunnel_state() or {})
            except Exception:  # noqa: BLE001 - status must never raise
                state = {}
        return {
            "adapter": self.name,
            "active": self._active,
            "mode": "tun" if self._active else "proxy-only",
            "tunnel": state,
            "forwarder": self._forwarder.status().to_dict() if self._forwarder else None,
            "platform_runtime": "android" if is_android_runtime() else sys.platform,
        }

    def recover(self) -> list[dict[str, Any]]:
        """Android restarts the service itself; release a stale fd if one exists."""
        try:
            state = self._bridge.tunnel_state()
        except Exception:  # noqa: BLE001
            return []
        if state.get("running"):
            try:
                self._bridge.stop_tunnel()
                return [{"action": "stale-tunnel-stopped", "state": state}]
            except Exception:  # noqa: BLE001
                return [{"action": "stale-tunnel-stop-failed", "state": state}]
        return []


class _ServiceForwarder(TunForwarder):
    """The VpnService tunnel plus its native forwarder, owned by the service.

    The descriptor never reaches Python: ``VpnService`` creates it, hands the
    fd to ``hev-socks5-tunnel`` inside the same process and closes it only after
    the native thread has been joined -- so nothing can write to a closed fd.
    """

    kind = "android-vpnservice"

    def __init__(self, bridge: NativeTunnelBridge, spec: dict[str, Any]) -> None:
        self._bridge = bridge
        self._spec = dict(spec)
        tunnel = spec.get("tunnel") or {}
        self._status = ForwarderStatus(
            kind=self.kind, tun_name=str(tunnel.get("name") or "tun0")
        )
        self._config: TunForwarderConfig | None = None
        self._last: dict[str, Any] = {}

    @property
    def config(self) -> TunForwarderConfig | None:
        return self._config

    def state(self) -> dict[str, Any]:
        try:
            return dict(self._bridge.tunnel_state() or {})
        except Exception:  # noqa: BLE001 - status must never raise
            return {}

    def start(
        self, config: TunForwarderConfig | None = None, *, timeout: float = 20.0
    ) -> ForwarderStatus:
        self._config = config
        result = dict(self._bridge.start_tunnel(self._spec, timeout=timeout) or {})
        self._last = result
        self._status.started_at = time.time()
        if not result.get("ok", True):
            error = str(result.get("error") or "tunnel_start_failed")
            raise PlatformError(
                f"the VpnService could not start the tunnel: {error}",
                kind=error if error in _FORWARDER_ERRORS else "tunnel_start_failed",
                details=result,
            )
        return self.status()

    def stop(self, *, timeout: float = 10.0) -> ForwarderStatus:
        try:
            self._last = dict(self._bridge.stop_tunnel(timeout=timeout) or {})
        except Exception as exc:  # noqa: BLE001 - teardown must clear local state
            self._last = {"ok": False, "error": type(exc).__name__}
        self._status.running = False
        self._status.stopped_at = time.time()
        return self.status()

    def is_running(self) -> bool:
        state = self.state()
        if state:
            return bool(state.get("running"))
        return bool(self._status.running)

    def status(self) -> ForwarderStatus:
        state = self.state()
        data = ForwarderStatus(**vars(self._status))
        if state:
            data.running = bool(state.get("running"))
            data.adapter_up = data.running
            data.last_error = str(state.get("error") or data.last_error)
        stats = dict(state.get("forwarderStats") or {})
        for key in ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets"):
            if key in stats:
                try:
                    setattr(data, key, int(stats[key]))
                except (TypeError, ValueError):
                    continue
        if stats:
            data.counters_source = "hev-stats"
        return data


_FORWARDER_ERRORS = {"forwarder_unavailable", "bridge_unavailable", "service_missing"}


def plan_for_android(config: EngineConfig, *, mode: str = "tun") -> dict[str, Any]:
    """Plan JSON handed to the Java service (also used by the static tests)."""
    return AndroidPlatformAdapter(bridge=_AlwaysAvailableBridge()).plan(config, mode=mode).to_dict()


class _AlwaysAvailableBridge:
    """Plan-only bridge for building the payload without a device."""

    def is_available(self) -> bool:
        return True

    def permission_granted(self) -> bool:
        return False

    def request_permission(self, timeout: float = 60.0) -> bool:
        return False

    def start_tunnel(self, spec: dict[str, Any], timeout: float = 15.0) -> dict[str, Any]:
        raise PlatformError("plan-only bridge cannot start a tunnel", kind="bridge_unavailable")

    def stop_tunnel(self, timeout: float = 10.0) -> dict[str, Any]:
        return {"ok": False}

    def tunnel_state(self) -> dict[str, Any]:
        return {}


__all__ = [
    "DNS_SERVERS",
    "AndroidPlatformAdapter",
    "JniusBridge",
    "NativeTunnelBridge",
    "TUN_ADDRESS",
    "TUN_MTU",
    "TUN_PREFIX",
    "VPN_SERVICE_CLASS",
    "is_android_runtime",
    "plan_for_android",
]
