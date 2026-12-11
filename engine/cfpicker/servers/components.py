"""Component management foundation: one contract for agent, 3x-ui and Auto-Picker.

The adapter layer is deliberately thin.  It does not keep a second state store:
``status()`` reads the same per-component timestamps that
``ServerService.refresh_dashboard`` already persists in ``agent_snapshot.json``
(``last_success_at``, ``last_attempt_at``, ``safe_error_message``), while
``discover/inspect/health/diagnostics`` perform live, read-only calls through
the existing ``AgentClient``.

Every operation is addressed by ``server_id`` + ``component_id`` and every
adapter declares only capabilities that are actually implemented.  Unknown
facts stay ``None``/``"unknown"``; they are never coerced to ``STOPPED`` or
``NOT_INSTALLED``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from typing import Any, Protocol

from .agent_client import AgentAPIError
from .errors import SSHConnectionError, SSHTimeout
from .models import now_iso

COMPONENT_IDS = ("agent", "xui", "autopicker")

READ_OPERATIONS = ("discover", "inspect", "health", "status", "diagnostics")

ERROR_KINDS = (
    "authentication",
    "network",
    "permission",
    "unsupported",
    "configuration",
    "service",
    "timeout",
    "internal",
)

_SECRET_PATTERNS = (
    re.compile(r"(?i)bearer\s+[^\s\"']+"),
    re.compile(r"(?i)(token|password|passphrase|secret)\s*[=:]\s*[^\s\"',;]+"),
    re.compile(r"pbkdf2_sha256[^\s\"']*"),
)


def safe_component_text(value: Any, limit: int = 240) -> str:
    """Diagnostics are shown and logged: never carry a credential."""
    text = str(value or "")
    for pattern in _SECRET_PATTERNS:
        text = pattern.sub("<redacted>", text)
    return text[:limit]


_AGENT_KIND_MAP = {
    "credential": "configuration",  # missing local agent token, not a rejected one
    "token": "configuration",  # agent-side token file is missing/unreadable
    "auth": "authentication",
    "permission": "permission",
    "forbidden": "permission",
    "unsupported": "unsupported",
    "not_configured": "configuration",
    "config": "configuration",
    "configuration": "configuration",
    "network": "network",
    "ssh": "network",
    "timeout": "timeout",
    "service": "service",
    "api": "service",
    "format": "service",
}


class ComponentError(RuntimeError):
    """Typed, secret-free component failure."""

    def __init__(
        self,
        kind: str,
        message: str,
        *,
        component_id: str = "",
        server_id: str = "",
        status: int = 0,
    ) -> None:
        self.kind = kind if kind in ERROR_KINDS else "internal"
        self.component_id = component_id
        self.server_id = server_id
        self.status = int(status or 0)
        super().__init__(safe_component_text(message))

    def as_dict(self) -> dict[str, Any]:
        return {
            "component_id": self.component_id,
            "server_id": self.server_id,
            "kind": self.kind,
            "status": self.status,
            "message": str(self),
        }


def classify_error(exc: BaseException, *, component_id: str = "") -> ComponentError:
    """Normalise any component boundary failure to one typed error."""
    if isinstance(exc, ComponentError):
        return exc
    if isinstance(exc, AgentAPIError):
        status = int(getattr(exc, "status", 0) or 0)
        kind = str(getattr(exc, "kind", "") or "")
        if status == 401:
            mapped = "authentication"
        elif status == 403:
            mapped = "permission"
        elif status in {404, 405, 501}:
            mapped = "unsupported"
        elif status >= 500:
            mapped = "service"
        else:
            mapped = _AGENT_KIND_MAP.get(kind, "internal")
        return ComponentError(
            mapped,
            f"{component_id or 'component'} request failed: {exc}",
            component_id=component_id,
            status=status,
        )
    if isinstance(exc, SSHTimeout):
        return ComponentError("timeout", "component request timed out", component_id=component_id)
    if isinstance(exc, SSHConnectionError):
        return ComponentError("network", "component host is unreachable", component_id=component_id)
    if isinstance(exc, TimeoutError):
        return ComponentError("timeout", "component request timed out", component_id=component_id)
    if isinstance(exc, (PermissionError,)):
        return ComponentError("permission", "component access denied", component_id=component_id)
    if isinstance(exc, (ConnectionError, OSError)):
        return ComponentError("network", "component network failure", component_id=component_id)
    if isinstance(exc, (ValueError, TypeError, KeyError)):
        return ComponentError("internal", "component returned an unexpected payload", component_id=component_id)
    return ComponentError(
        "internal",
        f"component failure: {type(exc).__name__}",
        component_id=component_id,
    )


@dataclass(frozen=True)
class ComponentStatus:
    server_id: str
    component_id: str
    installed: bool | None = None
    running: bool | None = None
    health: str = "unknown"  # ok | degraded | error | unknown
    version: str = ""
    last_check: str = ""
    last_success: str = ""
    last_error: str = ""
    operation_state: str = "idle"
    capabilities: tuple[str, ...] = field(default_factory=tuple)
    configuration: str = "unknown"  # ok | missing | invalid | unknown
    error_kind: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "server_id": self.server_id,
            "component_id": self.component_id,
            "installed": self.installed,
            "running": self.running,
            "health": self.health,
            "version": self.version,
            "last_check": self.last_check,
            "last_success": self.last_success,
            "last_error": self.last_error,
            "operation_state": self.operation_state,
            "capabilities": list(self.capabilities),
            "configuration": self.configuration,
            "error_kind": self.error_kind,
        }


class ComponentAdapter(Protocol):
    component_id: str
    capabilities: tuple[str, ...]

    def discover(self) -> dict[str, Any]: ...
    def inspect(self) -> dict[str, Any]: ...
    def health(self) -> dict[str, Any]: ...
    def status(self) -> ComponentStatus: ...
    def diagnostics(self) -> dict[str, Any]: ...


class _BaseAdapter:
    component_id = ""
    #: Read operations are mandatory; mutation names appear only when real.
    capabilities: tuple[str, ...] = READ_OPERATIONS

    def __init__(self, service: Any, server_id: str) -> None:
        self.service = service
        self.server_id = server_id

    # ------------------------------------------------------------------ helpers
    def _client(self):
        return self.service.agent_client(self.server_id)

    def _component_state(self, name: str) -> dict[str, Any]:
        dashboard = self.service.agent_dashboard(self.server_id)
        components = dashboard.get("components")
        if not isinstance(components, dict):
            return {}
        state = components.get(name)
        return state if isinstance(state, dict) else {}

    @staticmethod
    def _health_from_status(status: str) -> str:
        return {
            "ONLINE": "ok",
            "STALE": "degraded",
            "ERROR": "error",
            "NOT_CONFIGURED": "unknown",
        }.get(status, "unknown")

    def _stored_status(
        self,
        *,
        installed: bool | None,
        running: bool | None,
        version: str = "",
        configuration: str = "unknown",
        live_error: ComponentError | None = None,
    ) -> ComponentStatus:
        state = self._component_state(self.component_id)
        status = str(state.get("status") or "")
        health = self._health_from_status(status)
        last_check = str(state.get("last_attempt_at") or "")
        last_error = str(state.get("safe_error_message") or "")[:240]
        error_kind = str(state.get("error_kind") or "")
        if live_error is not None and not status:
            # No refresh recorded yet: the live read is the only trustworthy
            # fact, and it is explicitly timestamped as a fresh check.
            health = "error"
            last_check = last_check or now_iso()
            last_error = last_error or str(live_error)
            error_kind = error_kind or live_error.kind
        return ComponentStatus(
            server_id=self.server_id,
            component_id=self.component_id,
            installed=installed,
            running=running,
            health=health,
            version=version,
            last_check=last_check,
            last_success=str(state.get("last_success_at") or ""),
            last_error=last_error,
            operation_state="idle",
            capabilities=tuple(self.capabilities),
            configuration=configuration,
            error_kind=error_kind,
        )

    def _require_read_capability(self, operation: str) -> None:
        if operation not in self.capabilities:
            raise ComponentError(
                "unsupported",
                f"{self.component_id} does not support {operation}",
                component_id=self.component_id,
                server_id=self.server_id,
            )


class AgentAdapter(_BaseAdapter):
    component_id = "agent"
    capabilities = READ_OPERATIONS + (
        "install",
        "restart",
        "repair",
        "update",
        "rollback",
        "uninstall",
    )

    def discover(self) -> dict[str, Any]:
        try:
            record = self.service.get(self.server_id)
            state = self.service.agent_state(self.server_id)
        except Exception as exc:  # noqa: BLE001
            raise classify_error(exc, component_id=self.component_id) from None
        agent_status = str(getattr(record, "agent_status", "") or "unknown")
        if agent_status == "not_installed":
            installed: bool | None = False
        elif agent_status == "unknown" and not state.get("last_operation"):
            installed = None  # never installed by this app, unknown otherwise
        else:
            installed = True
        if agent_status == "running":
            running: bool | None = True
        elif agent_status in {"stopped", "error"}:
            running = False
        else:
            running = None
        return {
            "server_id": self.server_id,
            "component_id": self.component_id,
            "installed": installed,
            "running": running,
            "agent_status": agent_status,
            "version": str(state.get("version") or getattr(record, "agent_version", "") or ""),
            "install_dir": str(state.get("install_dir") or ""),
            "service_name": str(state.get("service_name") or ""),
            "last_operation": str(state.get("last_operation") or ""),
            "ownership": self._ownership(),
        }

    def _ownership(self) -> dict[str, Any] | None:
        try:
            return self.service.agent_ownership(self.server_id)
        except Exception:  # noqa: BLE001 - ownership is advisory for status
            return None

    def health(self) -> dict[str, Any]:
        self._require_read_capability("health")
        try:
            return self._client().health()
        except Exception as exc:  # noqa: BLE001
            raise classify_error(exc, component_id=self.component_id) from None

    def inspect(self) -> dict[str, Any]:
        result: dict[str, Any] = {"discovery": self.discover()}
        try:
            result["health"] = self.health()
        except ComponentError as exc:
            result["health_error"] = exc.as_dict()
        result["checked_at"] = now_iso()
        return result

    def status(self) -> ComponentStatus:
        discovery = self.discover()
        state = self._component_state("agent")
        status = str(state.get("status") or "")
        running = discovery.get("running")
        if status == "ONLINE":
            running = True
        elif status in {"ERROR", "NOT_CONFIGURED"}:
            running = False if running is not None else running
        probe_error: ComponentError | None = None
        probed = False
        try:
            # A recorded status can be stale after the unit stopped or the host
            # became unreachable, so the current process state is probed.
            self.health()
            probed = True
        except ComponentError as exc:
            probe_error = exc
        result = self._stored_status(
            installed=discovery.get("installed"),
            running=running,
            version=str(discovery.get("version") or ""),
            configuration="ok" if discovery.get("installed") else "unknown",
            live_error=probe_error,
        )
        if probed:
            return replace(result, health="ok", last_check=result.last_check or now_iso())
        if probe_error is not None:
            # An unreachable agent cannot be reported as "running"; only a
            # persisted ERROR/NOT_CONFIGURED proves it is down.
            running = False if status in {"ERROR", "NOT_CONFIGURED"} else None
            return replace(result, running=running, last_check=now_iso())
        return result

    def diagnostics(self) -> dict[str, Any]:
        discovery = self.discover()
        return {
            "component_id": self.component_id,
            "server_id": self.server_id,
            "installed": discovery.get("installed"),
            "running": discovery.get("running"),
            "version": discovery.get("version"),
            "service_name": discovery.get("service_name"),
            "last_operation": discovery.get("last_operation"),
            "ownership": discovery.get("ownership"),
            "checked_at": now_iso(),
            "note": "no token, config contents or private paths beyond the install tree",
        }


class XuiAdapter(_BaseAdapter):
    component_id = "xui"
    #: ``connections``/``capabilities`` are read-only additions for the
    #: protocol/transport compatibility layer (#21.12.8).
    capabilities = READ_OPERATIONS + ("connections", "capabilities")

    def discover(self) -> dict[str, Any]:
        try:
            status = self._client().xui_status()
        except Exception as exc:  # noqa: BLE001
            error = classify_error(exc, component_id=self.component_id)
            # An API failure is not proof that 3x-ui is absent; a credential
            # problem does say its configuration is unusable.
            return {
                "server_id": self.server_id,
                "component_id": self.component_id,
                "installed": None,
                "running": None,
                "version": "",
                "configuration": "missing"
                if error.kind == "configuration"
                else "invalid"
                if error.kind == "authentication"
                else "unknown",
                "error": error.as_dict(),
            }
        available = status.get("available")
        if available is True:
            installed: bool | None = True
            running: bool | None = True
            configuration = "ok"
        elif status.get("error_kind") in {"unsupported", "not_configured"}:
            installed = None
            running = None
            configuration = "missing"
        else:
            installed = None
            running = None
            configuration = "invalid" if status.get("error_kind") == "token" else "unknown"
        return {
            "server_id": self.server_id,
            "component_id": self.component_id,
            "installed": installed,
            "running": running,
            "version": str(status.get("version") or ""),
            "inbound_count": status.get("inbound_count"),
            "configuration": configuration,
            "error": (
                {"kind": classify_error(AgentAPIError(str(status.get("error") or ""), kind=str(status.get("error_kind") or "api")), component_id=self.component_id).kind, "message": str(status.get("error") or "")[:240]}
                if status.get("error")
                else None
            ),
        }

    def inspect(self) -> dict[str, Any]:
        client = self._client()
        try:
            inbounds = client.xui_inbounds()
            clients = client.xui_clients()
        except Exception as exc:  # noqa: BLE001
            raise classify_error(exc, component_id=self.component_id) from None
        return {
            "component_id": self.component_id,
            "server_id": self.server_id,
            "inbound_count": len(inbounds.get("inbounds") or []) if isinstance(inbounds, dict) else 0,
            "client_count": len(clients.get("clients") or []) if isinstance(clients, dict) else 0,
            "checked_at": now_iso(),
        }

    def health(self) -> dict[str, Any]:
        try:
            status = self._client().xui_status()
        except Exception as exc:  # noqa: BLE001
            raise classify_error(exc, component_id=self.component_id) from None
        return {
            "available": bool(status.get("available")),
            "version": status.get("version") or "",
            "error": str(status.get("error") or "")[:240],
            "error_kind": str(status.get("error_kind") or ""),
            "checked_at": now_iso(),
        }

    def status(self) -> ComponentStatus:
        discovery = self.discover()
        state = self._component_state("xui")
        stored = self._health_from_status(str(state.get("status") or ""))
        if discovery.get("installed") is True:
            health = "ok"
        elif stored != "unknown":
            health = stored
        elif discovery.get("error"):
            health = "error"
        else:
            health = "unknown"
        live_kind = str((discovery.get("error") or {}).get("kind") or "")
        live_error = (
            ComponentError(live_kind or "internal", str((discovery.get("error") or {}).get("message") or ""), component_id=self.component_id)
            if discovery.get("error") and live_kind
            else None
        )
        result = self._stored_status(
            installed=discovery.get("installed"),
            running=discovery.get("running"),
            version=str(discovery.get("version") or ""),
            configuration=str(discovery.get("configuration") or "unknown"),
            live_error=live_error,
        )
        return replace(result, health=health) if health != "unknown" else result

    def connections(self) -> dict[str, Any]:
        """Lossless normalised connections for this server's own panel."""
        try:
            return self._client().xui_connections()
        except Exception as exc:  # noqa: BLE001
            raise classify_error(exc, component_id=self.component_id) from None

    def connection_capabilities(self, *, refresh: bool = False) -> dict[str, Any]:
        """Observed protocols/transports for this server, cached per server."""
        try:
            return self.service.xui_capabilities(self.server_id, refresh=refresh)
        except Exception as exc:  # noqa: BLE001
            raise classify_error(exc, component_id=self.component_id) from None

    def diagnostics(self) -> dict[str, Any]:
        discovery = self.discover()
        return {
            "component_id": self.component_id,
            "server_id": self.server_id,
            "installed": discovery.get("installed"),
            "running": discovery.get("running"),
            "version": discovery.get("version"),
            "configuration": discovery.get("configuration"),
            "error": discovery.get("error"),
            "checked_at": now_iso(),
            "note": "no x-ui token or database contents are read",
        }


class AutoPickerAdapter(_BaseAdapter):
    component_id = "autopicker"
    capabilities = READ_OPERATIONS

    def discover(self) -> dict[str, Any]:
        try:
            snapshot = self._client().snapshot()
        except Exception as exc:  # noqa: BLE001
            error = classify_error(exc, component_id=self.component_id)
            return {
                "component_id": self.component_id,
                "server_id": self.server_id,
                "installed": None,
                "running": None,
                "version": "",
                "configuration": "unknown",
                "error": error.as_dict(),
            }
        status = snapshot.get("status") if isinstance(snapshot.get("status"), dict) else {}
        available = snapshot.get("available") is not False and status.get("available") is not False
        version = str(status.get("api_version") or "")
        return {
            "component_id": self.component_id,
            "server_id": self.server_id,
            "installed": True if available else None,
            "running": True if available else None,
            "version": version,
            "configuration": "ok"
            if available
            else "missing"
            if str(snapshot.get("error_kind") or "") in {"token", "config", "not_configured"}
            else "unknown",
            "contract": snapshot.get("contract") or "",
            "device_count": len(snapshot.get("devices") or []),
            "error": None
            if available
            else {"kind": "configuration", "message": str(snapshot.get("error") or "")[:240]},
        }

    def inspect(self) -> dict[str, Any]:
        snapshot = self._client().snapshot()
        return {
            "component_id": self.component_id,
            "server_id": self.server_id,
            "device_count": len(snapshot.get("devices") or []),
            "pool_counts": {
                key: len(value) if isinstance(value, list) else 0
                for key, value in (snapshot.get("pools") or {}).items()
            },
            "checked_at": now_iso(),
        }

    def health(self) -> dict[str, Any]:
        snapshot = self._client().snapshot()
        return {
            "available": snapshot.get("available") is not False,
            "error": str(snapshot.get("error") or "")[:240],
            "error_kind": str(snapshot.get("error_kind") or ""),
            "checked_at": now_iso(),
        }

    def status(self) -> ComponentStatus:
        discovery = self.discover()
        state = self._component_state("autopicker")
        live_error = None
        if discovery.get("error"):
            live_error = ComponentError(
                str((discovery.get("error") or {}).get("kind") or "internal"),
                str((discovery.get("error") or {}).get("message") or ""),
                component_id=self.component_id,
            )
        base = self._stored_status(
            installed=discovery.get("installed"),
            running=discovery.get("running"),
            version=str(discovery.get("version") or ""),
            configuration=str(discovery.get("configuration") or "unknown"),
            live_error=live_error,
        )
        if base.health != "unknown" or not discovery.get("error"):
            return base
        return ComponentStatus(
            server_id=base.server_id,
            component_id=base.component_id,
            installed=base.installed,
            running=base.running,
            health="error",
            version=base.version,
            last_check=base.last_check or now_iso(),
            last_success=base.last_success,
            last_error=base.last_error or str((discovery.get("error") or {}).get("message") or ""),
            operation_state=base.operation_state,
            capabilities=base.capabilities,
            configuration=base.configuration,
            error_kind=str((discovery.get("error") or {}).get("kind") or ""),
        )

    def diagnostics(self) -> dict[str, Any]:
        discovery = self.discover()
        return {
            "component_id": self.component_id,
            "server_id": self.server_id,
            "installed": discovery.get("installed"),
            "running": discovery.get("running"),
            "version": discovery.get("version"),
            "contract": discovery.get("contract"),
            "error": discovery.get("error"),
            "checked_at": now_iso(),
            "note": "no Auto-Picker token or database rows are read",
        }


ADAPTERS = {
    "agent": AgentAdapter,
    "xui": XuiAdapter,
    "autopicker": AutoPickerAdapter,
}


def build_adapter(component_id: str, service: Any, server_id: str) -> ComponentAdapter:
    try:
        factory = ADAPTERS[component_id]
    except KeyError:
        raise ComponentError(
            "unsupported",
            f"unknown component: {component_id}",
            component_id=component_id,
            server_id=server_id,
        ) from None
    return factory(service, server_id)


__all__ = [
    "ADAPTERS",
    "COMPONENT_IDS",
    "ERROR_KINDS",
    "READ_OPERATIONS",
    "AgentAdapter",
    "AutoPickerAdapter",
    "ComponentAdapter",
    "ComponentError",
    "ComponentStatus",
    "XuiAdapter",
    "build_adapter",
    "classify_error",
    "safe_component_text",
]
