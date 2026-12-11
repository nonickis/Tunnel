"""Server records and server-scoped data models.

The registry document contains only connection *metadata*; passwords, private
keys and passphrases live in the OS secure store.  Every model has a public
``to_dict`` that is safe to export and display.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

AUTH_METHODS = ("password", "private_key", "agent")
SERVER_STATUSES = (
    "unknown",
    "online",
    "offline",
    "auth_failed",
    "host_key_untrusted",
    "host_key_changed",
    "timeout",
    "error",
)
AGENT_STATUSES = (
    "unknown",
    "not_installed",
    "installed",
    "running",
    "stopped",
    "error",
    "update_available",
    "rollback_available",
)
_SECRET_KEYS = {
    "password",
    "passphrase",
    "private_key",
    "private_key_path",
    "api_token",
    "token",
    "secret",
    "uuid",
    "subscription_url",
}
_HOST_RE = re.compile(r"^[A-Za-z0-9_.:-]+$")


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def normalize_host(host: str) -> str:
    """Canonical form of a host for endpoint comparison.

    This is *not* a unique server identity: it only makes accidental repeats
    of the same endpoint comparable.  IPv6 brackets are dropped, IPv4-mapped
    IPv6 collapses to IPv4, addresses are compressed and hostnames are
    case-folded with a single trailing dot removed.  An invalid value is
    returned unchanged so validation can report it.
    """
    value = str(host or "").strip()
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1].strip()
    if value.endswith(".") and value.count(".") > 1:
        value = value[:-1]
    elif value.endswith("."):
        value = value[:-1]
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return value.casefold()
    if address.version == 6 and address.ipv4_mapped is not None:
        return str(address.ipv4_mapped)
    return str(address)


def endpoint_key(host: str, port: int) -> tuple[str, int]:
    """Comparable SSH endpoint; never a global server identity."""
    return (normalize_host(host), int(port))


def _clean_host(host: str) -> str:
    value = (host or "").strip()
    if not value or len(value) > 253 or not _HOST_RE.match(value):
        raise ValueError("host must be a hostname or IP address")
    try:
        ipaddress.ip_address(value)
    except ValueError:
        if value.startswith("-") or value.endswith("-") or ".." in value:
            raise ValueError("host is not a valid hostname") from None
    return value


def sanitize(value: Any) -> Any:
    """Recursively remove fields that must never leave a server namespace."""
    if isinstance(value, dict):
        return {
            str(key): sanitize(item)
            for key, item in value.items()
            if str(key).lower() not in _SECRET_KEYS
        }
    if isinstance(value, list):
        return [sanitize(item) for item in value]
    if isinstance(value, tuple):
        return [sanitize(item) for item in value]
    return value


@dataclass
class ServerRecord:
    server_id: str
    name: str
    host: str
    port: int = 22
    username: str = "root"
    auth_method: str = "password"
    credential_ref: str = ""
    created_at: str = field(default_factory=now_iso)
    updated_at: str = field(default_factory=now_iso)
    last_connected_at: str = ""
    last_health_check: str = ""
    status: str = "unknown"
    agent_status: str = "unknown"
    agent_version: str = ""
    capabilities: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    hostname: str = ""
    os_name: str = ""
    os_version: str = ""
    architecture: str = ""
    kernel: str = ""
    cpu_count: int | None = None
    memory_total: int | None = None
    disk_total: int | None = None
    public_ip: str = ""
    uptime: str = ""
    schema_version: int = 1

    @property
    def endpoint(self) -> tuple[str, int]:
        return endpoint_key(self.host, self.port)

    @property
    def endpoint_label(self) -> str:
        host = normalize_host(self.host)
        if ":" in host:
            host = f"[{host}]"
        return f"{host}:{int(self.port)}"

    def validate(self) -> list[str]:
        issues: list[str] = []
        if not str(self.name or "").strip():
            issues.append("name must not be empty")
        elif len(self.name.strip()) > 80:
            issues.append("name is too long (maximum 80)")
        try:
            _clean_host(self.host)
        except ValueError as exc:
            issues.append(str(exc))
        if not isinstance(self.port, int) or isinstance(self.port, bool):
            issues.append("port must be an integer")
        elif not 1 <= self.port <= 65535:
            issues.append("port must be between 1 and 65535")
        username = str(self.username or "").strip()
        if not username or len(username) > 64 or any(ch.isspace() for ch in username):
            issues.append("username must be a non-empty value without spaces")
        if self.auth_method not in AUTH_METHODS:
            issues.append(f"auth_method must be one of {list(AUTH_METHODS)}")
        if self.auth_method in {"password", "private_key"} and not str(
            self.credential_ref or ""
        ).strip():
            issues.append("credential_ref is required for this auth method")
        if self.credential_ref and (
            "/" in self.credential_ref or "\\" in self.credential_ref or ".." in self.credential_ref
        ):
            issues.append("credential_ref is not a safe reference")
        if self.status not in SERVER_STATUSES:
            issues.append(f"status must be one of {list(SERVER_STATUSES)}")
        if self.agent_status not in AGENT_STATUSES:
            issues.append(f"agent_status must be one of {list(AGENT_STATUSES)}")
        if not isinstance(self.metadata, dict):
            issues.append("metadata must be an object")
        if self.public_ip:
            try:
                ipaddress.ip_address(self.public_ip)
            except ValueError:
                issues.append("public_ip is not a valid IP address")
        return issues

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "server_id": self.server_id,
            "name": self.name,
            "host": self.host,
            "port": int(self.port),
            "username": self.username,
            "auth_method": self.auth_method,
            "credential_ref": self.credential_ref,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "last_connected_at": self.last_connected_at,
            "last_health_check": self.last_health_check,
            "status": self.status,
            "agent_status": self.agent_status,
            "agent_version": self.agent_version,
            "capabilities": list(self.capabilities),
            "metadata": sanitize(self.metadata),
            "hostname": self.hostname,
            "os_name": self.os_name,
            "os_version": self.os_version,
            "architecture": self.architecture,
            "kernel": self.kernel,
            "cpu_count": self.cpu_count,
            "memory_total": self.memory_total,
            "disk_total": self.disk_total,
            "public_ip": self.public_ip,
            "uptime": self.uptime,
        }

    def to_public(self) -> dict[str, Any]:
        return sanitize(self.to_dict())

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ServerRecord":
        if not isinstance(data, dict):
            raise ValueError("server record must be an object")
        try:
            record = cls(
                server_id=str(data["server_id"]),
                name=str(data.get("name") or ""),
                host=str(data.get("host") or ""),
                port=int(data.get("port", 22)),
                username=str(data.get("username") or "root"),
                auth_method=str(data.get("auth_method") or "password"),
                credential_ref=str(data.get("credential_ref") or ""),
                created_at=str(data.get("created_at") or now_iso()),
                updated_at=str(data.get("updated_at") or now_iso()),
                last_connected_at=str(data.get("last_connected_at") or ""),
                last_health_check=str(data.get("last_health_check") or ""),
                status=str(data.get("status") or "unknown"),
                agent_status=str(data.get("agent_status") or "unknown"),
                agent_version=str(data.get("agent_version") or ""),
                capabilities=[str(x) for x in (data.get("capabilities") or [])],
                metadata=dict(data.get("metadata") or {}),
                hostname=str(data.get("hostname") or ""),
                os_name=str(data.get("os_name") or ""),
                os_version=str(data.get("os_version") or ""),
                architecture=str(data.get("architecture") or ""),
                kernel=str(data.get("kernel") or ""),
                cpu_count=int(data["cpu_count"]) if data.get("cpu_count") is not None else None,
                memory_total=int(data["memory_total"]) if data.get("memory_total") is not None else None,
                disk_total=int(data["disk_total"]) if data.get("disk_total") is not None else None,
                public_ip=str(data.get("public_ip") or ""),
                uptime=str(data.get("uptime") or ""),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"invalid server record: {exc}") from None
        issues = record.validate()
        if issues:
            raise ValueError("; ".join(issues))
        return record


@dataclass(frozen=True)
class SystemInfo:
    os_name: str = ""
    os_version: str = ""
    #: Structural facts from /etc/os-release (never inferred from a title).
    os_id: str = ""
    os_id_like: tuple[str, ...] = ()
    os_codename: str = ""
    architecture: str = ""
    kernel: str = ""
    hostname: str = ""
    uptime: str = ""
    cpu_count: int | None = None
    cpu_load: str = ""
    memory_total: int | None = None
    memory_free: int | None = None
    disk_total: int | None = None
    disk_free: int | None = None
    public_ip: str = ""

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


@dataclass(frozen=True)
class NetworkInfo:
    dns_ok: bool = False
    outbound_https_ok: bool = False
    interfaces: tuple[str, ...] = ()
    open_local_ports: tuple[int, ...] = ()
    systemd: bool = False
    #: ``systemctl --version`` output and whether PID 1 actually answers.
    systemd_version: str = ""
    systemd_running: bool = False
    python: str = ""
    docker: str = ""
    # Read-only facts used by the onboarding preflight.  Collected with
    # ``id -u``, ``sudo -n true`` and ``command -v``; never used to escalate.
    is_root: bool = False
    sudo_available: bool = False
    package_manager: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "dns_ok": self.dns_ok,
            "outbound_https_ok": self.outbound_https_ok,
            "interfaces": list(self.interfaces),
            "open_local_ports": list(self.open_local_ports),
            "systemd": self.systemd,
            "systemd_version": self.systemd_version,
            "systemd_running": self.systemd_running,
            "python": self.python,
            "docker": self.docker,
            "is_root": self.is_root,
            "sudo_available": self.sudo_available,
            "package_manager": self.package_manager,
        }


@dataclass(frozen=True)
class InstalledComponent:
    component_id: str
    installed: bool
    evidence: str = ""
    version: str = ""
    path: str = ""
    api_available: bool = False

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


@dataclass(frozen=True)
class ServiceInfo:
    name: str
    active: bool
    state: str = ""
    enabled: bool = False

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


@dataclass(frozen=True)
class ServerInspectionReport:
    server_id: str
    inspected_at: str
    system: SystemInfo
    network: NetworkInfo
    installed_components: tuple[InstalledComponent, ...] = ()
    services: tuple[ServiceInfo, ...] = ()
    #: Package state for the agent dependencies (apt targets only).
    packages: tuple[dict[str, Any], ...] = ()
    warnings: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()

    def component(self, component_id: str) -> InstalledComponent | None:
        return next(
            (item for item in self.installed_components if item.component_id == component_id),
            None,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "server_id": self.server_id,
            "inspected_at": self.inspected_at,
            "system": self.system.to_dict(),
            "resources": {
                "cpu_count": self.system.cpu_count,
                "cpu_load": self.system.cpu_load,
                "memory_total": self.system.memory_total,
                "memory_free": self.system.memory_free,
                "disk_total": self.system.disk_total,
                "disk_free": self.system.disk_free,
            },
            "network": self.network.to_dict(),
            "installed_components": [item.to_dict() for item in self.installed_components],
            "services": [item.to_dict() for item in self.services],
            "packages": [dict(item) for item in self.packages],
            "warnings": list(self.warnings),
            "errors": list(self.errors),
        }


@dataclass(frozen=True)
class ClientRecord:
    client_id: str
    label: str
    uuid: str
    enabled: bool = True
    created_at: str = ""
    expiry: str = ""
    traffic_limit: int | None = None
    subscription_id: str = ""
    inbounds: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


@dataclass(frozen=True)
class SubscriptionRecord:
    subscription_id: str
    label: str
    url: str
    status: str = "unknown"
    last_sync: str = ""

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


@dataclass(frozen=True)
class AgentInfo:
    version: str = ""
    install_dir: str = ""
    service_name: str = ""
    health_url: str = ""
    status: str = "unknown"
    package_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


__all__ = [
    "AGENT_STATUSES",
    "AUTH_METHODS",
    "AgentInfo",
    "ClientRecord",
    "InstalledComponent",
    "NetworkInfo",
    "SERVER_STATUSES",
    "ServiceInfo",
    "ServerInspectionReport",
    "ServerRecord",
    "SubscriptionRecord",
    "SystemInfo",
    "endpoint_key",
    "normalize_host",
    "now_iso",
    "sanitize",
]
