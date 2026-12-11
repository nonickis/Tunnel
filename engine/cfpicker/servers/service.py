"""Facade used by Desktop and Android.

It is the single place that combines the registry, server repositories, SSH
connection policy, discovery and agent lifecycle.  The UIs never construct
SSH clients or write server JSON themselves.
"""

from __future__ import annotations

import json
import secrets
import threading
from pathlib import Path
from typing import Any, Callable

from .agent import AgentLifecycle, AgentPackage, AgentState, InstallProfile
from .agent_client import AgentAPIError, AgentClient, client_for_connection, load_agent_token, save_agent_token
from .agent_package import AGENT_VERSION, build_agent_archive
from .autopicker_package import AutoPickerInstaller
from .components import COMPONENT_IDS, ComponentAdapter, build_adapter
from .credentials import SSHCredentials
from .discovery import Inspector
from .errors import (
    AgentLifecycleError,
    OperationError,
    ServerBusy,
    ServerNotFound,
    ServerRegistryError,
    ServerValidationError,
    SSHConnectionError,
)
from .health import classify_failure, snapshot_from_error, snapshot_from_inspection
from .installer import AgentInstaller
from .models import ServerRecord, now_iso
from .onboarding import OnboardingOrchestrator, onboarding_profiles_document
from .operations import Operation, OperationManager, safe_error_text
from .ownership import assert_owner, read_ownership
from .registry import ServerRegistry
from .repository import ServerDataRepository
from .ssh import KnownHostsStore, SSHConfig, SSHConnection, SSHOptions, SSHTransport


DASHBOARD_COMPONENTS = (
    "agent",
    "system",
    "services",
    "xui",
    "autopicker",
    "pools",
    "history",
)

DASHBOARD_STATUSES = frozenset({
    "ONLINE",
    "ERROR",
    "STALE",
    "NOT_CONFIGURED",
    "LOADING",
})


class ServiceOnboardingPorts:
    """Adapter that gives the orchestrator exactly the service surface it needs.

    The orchestrator never imports ``ServerService``; Desktop, Android and tests
    all drive the same sequence through this port.
    """

    def __init__(self, service: "ServerService", server_id: str, *, trust_new: bool = False) -> None:
        self.service = service
        self.server_id = server_id
        self.trust_new = bool(trust_new)

    # ---------------------------------------------------------------- context
    def record(self) -> dict[str, Any]:
        record = self.service.get(self.server_id)
        data = record.to_public()
        data["credentials_present"] = bool(
            record.auth_method == "agent"
            or self.service.registry.credentials.has(record.credential_ref)
        )
        return data

    def connect(self) -> None:
        self.service.connect(self.server_id, trust_new=self.trust_new)

    def inspect(self) -> dict[str, Any]:
        return self.service.inspect(self.server_id)

    def install_agent(self) -> dict[str, Any]:
        return self.service.install_real_agent(self.server_id)

    def install_autopicker(self) -> dict[str, Any]:
        return self.service.install_real_autopicker(self.server_id)

    def agent_health(self) -> dict[str, Any]:
        return self.service.agent_client(self.server_id).health()

    def agent_snapshot(self) -> dict[str, Any]:
        return self.service.agent_client(self.server_id).snapshot()

    def xui_status(self) -> dict[str, Any]:
        return self.service.agent_client(self.server_id).xui_status()

    def save_discovery(self, document: dict[str, Any]) -> None:
        self.service.repository(self.server_id).put_document(
            "onboarding_discovery.json", document
        )

    def update_registry(self, fields: dict[str, Any]) -> None:
        record = self.service.get(self.server_id)
        metadata = dict(record.metadata)
        incoming = fields.get("metadata")
        if isinstance(incoming, dict):
            onboarding = incoming.get("onboarding")
            if isinstance(onboarding, dict):
                metadata["onboarding"] = onboarding
            for key, value in incoming.items():
                if key != "onboarding":
                    metadata[key] = value
        payload = {key: value for key, value in fields.items() if key != "metadata"}
        payload["metadata"] = metadata
        self.service.registry.update_runtime(self.server_id, payload)

    def refresh_dashboard(self) -> dict[str, Any]:
        return self.service.refresh_dashboard(self.server_id)


class ServerService:
    def __init__(
        self,
        registry: ServerRegistry | None = None,
        *,
        transport_factory: Callable[[], SSHTransport] | None = None,
        operations: OperationManager | None = None,
        emit: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.registry = registry or ServerRegistry()
        self.transport_factory = transport_factory
        self._connections: dict[str, SSHConnection] = {}
        # One agent install/upgrade per server at a time.  Two concurrent
        # installers would both rewrite the config, unit and venv of the same
        # host and could leave a hash/config mismatch behind.
        self._install_locks: dict[str, threading.Lock] = {}
        self._install_guard = threading.Lock()
        self._operations = operations or OperationManager(
            repositories=lambda server_id: self.repository(server_id),
            emit=emit,
        )
        self._emit = emit or (lambda _event: None)

    # ------------------------------------------------------------------ records
    def list(self) -> list[dict[str, Any]]:
        return self.registry.list()

    def get(self, server_id: str) -> ServerRecord:
        return self.registry.get(server_id)

    def add(
        self,
        name: str,
        host: str,
        port: int,
        username: str,
        auth_method: str,
        credentials: SSHCredentials | None = None,
        allow_duplicate: bool = False,
        **fields: Any,
    ) -> ServerRecord:
        """Create a card, refusing an accidental repeat of host + SSH port.

        ``allow_duplicate=True`` is the explicit "separate profile" action: it
        never copies credentials, tokens or host keys from the existing card.
        """
        record = ServerRecord(
            server_id="",
            name=name,
            host=host,
            port=port,
            username=username,
            auth_method=auth_method,
            **fields,
        )
        return self.registry.add(
            record, credentials, allow_duplicate=allow_duplicate
        )

    def find_endpoint(self, host: str, port: int) -> list[ServerRecord]:
        return self.registry.find_endpoint(host, port)

    def fingerprint_peers(self, server_id: str) -> list[dict[str, Any]]:
        """Other cards whose pinned host key matches this card's fingerprint.

        Two names/addresses that reach the same machine share a key.  This is a
        warning only: cards are never merged and the fingerprint is never used
        as a global identity.
        """
        own = self.fingerprint(server_id)
        if not own:
            return []
        peers: list[dict[str, Any]] = []
        for item in self.registry.list():
            other_id = str(item.get("server_id") or "")
            if not other_id or other_id == server_id:
                continue
            if self.fingerprint(other_id) == own:
                peers.append(
                    {
                        "server_id": other_id,
                        "name": item.get("name") or other_id,
                        "host": item.get("host") or "",
                        "port": item.get("port") or 22,
                    }
                )
        return peers

    def update(
        self,
        server_id: str,
        changes: dict[str, Any],
        credentials: SSHCredentials | None = None,
    ) -> ServerRecord:
        record = self.registry.update(server_id, changes, credentials=credentials)
        if credentials is not None or "auth_method" in changes or "credential_ref" in changes:
            self.disconnect(server_id)
        return record

    def rename(self, server_id: str, name: str) -> ServerRecord:
        return self.registry.rename(server_id, name)

    def remove(self, server_id: str, *, allow_active: bool = False) -> None:
        self.disconnect(server_id)
        self.registry.remove(server_id, allow_active=allow_active)

    def set_active(self, server_id: str) -> ServerRecord:
        return self.registry.set_active(server_id)

    def active(self) -> ServerRecord | None:
        return self.registry.active()

    def validate(self, **fields: Any) -> list[str]:
        return self.registry.validate(**fields)

    def repository(self, server_id: str) -> ServerDataRepository:
        return ServerDataRepository(server_id, self.registry.server_dir(server_id))

    # -------------------------------------------------------------- connections
    def _known_hosts(self, server_id: str) -> KnownHostsStore:
        return KnownHostsStore(self.registry.server_dir(server_id) / "known_hosts.json")

    def connection(
        self,
        server_id: str,
        *,
        credentials: SSHCredentials | None = None,
        options: SSHOptions | None = None,
        transport: SSHTransport | None = None,
    ) -> SSHConnection:
        if server_id in self._connections:
            if credentials is None:
                return self._connections[server_id]
            self._connections[server_id].disconnect()
        record = self.registry.get(server_id)
        material = credentials
        if material is None:
            if record.auth_method == "agent":
                material = SSHCredentials()
            else:
                material = self.registry.credentials.load(record.credential_ref)
        normalized = SSHConfig(
            host=record.host,
            port=record.port,
            username=record.username,
            auth_method=record.auth_method,
            credential_ref=record.credential_ref,
        )
        opts = options or SSHOptions(
            known_hosts_path=self.registry.server_dir(server_id) / "known_hosts.json"
        )
        connection = SSHConnection(
            normalized,
            material,
            options=opts,
            known_hosts=self._known_hosts(server_id),
            transport=transport or (self.transport_factory() if self.transport_factory else None),
        )
        self._connections[server_id] = connection
        return connection

    def connect(
        self,
        server_id: str,
        *,
        trust_new: bool = False,
        replace_host_key: bool = False,
        credentials: SSHCredentials | None = None,
    ) -> dict[str, Any]:
        existing = self._connections.get(server_id)
        if (
            existing is not None
            and existing.is_connected()
            and credentials is None
            and not replace_host_key
        ):
            return existing.get_connection_info()
        if existing is not None:
            existing.disconnect()
            self._connections.pop(server_id, None)
        connection = self.connection(server_id, credentials=credentials)
        try:
            connection.connect(
                trust_new=trust_new, replace_host_key=replace_host_key,
                credentials=credentials,
            )
        except BaseException as exc:
            health = snapshot_from_error(server_id, exc)
            self.repository(server_id).save_health(health.to_dict())
            self._set_status(server_id, health.status, connected=False)
            self._event("server_operation_failed", server_id, safe_error_text(exc))
            raise
        info = connection.get_connection_info()
        fingerprint = connection.get_server_fingerprint()
        record = self.registry.get(server_id)
        record.status = "online"
        record.last_connected_at = now_iso()
        record.last_health_check = record.last_health_check or now_iso()
        self._write_record(record)
        self._set_status(server_id, "online", connected=True)
        self._event("server_connected", server_id, fingerprint.fingerprint if fingerprint else "")
        peers = self.fingerprint_peers(server_id)
        if peers:
            # Same host key behind a different host/port: warn, never merge.
            names = ", ".join(str(peer.get("name") or peer.get("server_id")) for peer in peers)
            self._event(
                "server_fingerprint_shared",
                server_id,
                f"same SSH host key as {names}; cards stay independent",
            )
        left = connection
        del left
        return info

    def disconnect(self, server_id: str) -> None:
        connection = self._connections.pop(server_id, None)
        if connection is not None:
            connection.disconnect()
            self._event("server_disconnected", server_id)

    def is_connected(self, server_id: str) -> bool:
        connection = self._connections.get(server_id)
        return bool(connection and connection.is_connected())

    def connection_info(self, server_id: str) -> dict[str, Any]:
        connection = self._connections.get(server_id)
        if connection is None:
            record = self.registry.get(server_id)
            return {
                "host": record.host,
                "port": record.port,
                "username": record.username,
                "auth_method": record.auth_method,
                "connected": False,
                "fingerprint": "",
                "known_hosts_path": str(self._known_hosts(server_id).path),
            }
        return connection.get_connection_info()

    def fingerprint(self, server_id: str) -> str:
        connection = self._connections.get(server_id)
        if connection is None:
            known = self._known_hosts(server_id).get(
                self.registry.get(server_id).host, self.registry.get(server_id).port
            )
            return known.fingerprint if known else ""
        fp = connection.get_server_fingerprint()
        return fp.fingerprint if fp else ""

    def diagnose(self, server_id: str) -> dict[str, Any]:
        """Stage-by-stage SSH diagnostics; never includes credentials."""
        return self.connection(server_id).diagnose()

    # ----------------------------------------------------------------- inspection
    def inspect(self, server_id: str, *, connect: bool = True) -> dict[str, Any]:
        if connect and not self.is_connected(server_id):
            self.connect(server_id)
        connection = self.connection(server_id)
        report = Inspector(connection).inspect(server_id)
        data = report.to_dict()
        repo = self.repository(server_id)
        repo.put_document("inspection.json", data)
        repo.save_health(
            snapshot_from_inspection(
                server_id,
                report,
                host_key=self.fingerprint(server_id),
            ).to_dict()
        )
        record = self.registry.get(server_id)
        record.status = "online"
        record.last_health_check = report.inspected_at
        record.hostname = report.system.hostname
        record.os_name = report.system.os_name
        record.os_version = report.system.os_version
        record.architecture = report.system.architecture
        record.kernel = report.system.kernel
        record.cpu_count = report.system.cpu_count
        record.memory_total = report.system.memory_total
        record.disk_total = report.system.disk_total
        record.public_ip = report.system.public_ip
        record.uptime = report.system.uptime
        component = report.component("cloudflare-picker-agent")
        if component and component.installed:
            record.agent_status = "installed"
        elif report.component("cloudflare-picker-agent"):
            record.agent_status = "not_installed"
        self._write_record(record)
        self._event("server_inspected", server_id, report.system.os_name)
        return data

    def last_inspection(self, server_id: str) -> dict[str, Any] | None:
        data = self.repository(server_id).get_document("inspection.json", None)
        return data if isinstance(data, dict) else None

    # -------------------------------------------------------------------- agent
    def agent_lifecycle(
        self,
        server_id: str,
        *,
        package: AgentPackage | None = None,
        profile: InstallProfile | None = None,
        on_step: Callable[[str, str, dict[str, Any]], None] | None = None,
        cancel: Callable[[], bool] | None = None,
    ) -> AgentLifecycle:
        if not self.is_connected(server_id):
            self.connect(server_id)
        return AgentLifecycle(
            self.connection(server_id),
            profile=profile,
            package=package,
            server_id=server_id,
            state_path=self.registry.server_dir(server_id) / "agent.json",
            on_step=on_step,
            cancel=cancel,
        )

    def agent_state(self, server_id: str) -> dict[str, Any]:
        path = self.registry.server_dir(server_id) / "agent.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return AgentState().to_dict()
        return data if isinstance(data, dict) else AgentState().to_dict()

    # ------------------------------------------------------- real agent runtime
    def install_real_agent(
        self,
        server_id: str,
        *,
        force: bool = False,
        takeover: bool = False,
        on_step: Callable[[str, str, dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        """Install the dependency-free agent archive over SSH.

        The plaintext bearer token is generated locally, stored only in the
        per-server encrypted credential file, and never placed in server.json.
        One host runs one agent: a different card that already owns the host
        marker is refused before a new token or config is produced.
        """
        install_lock = self._agent_install_lock(server_id)
        if not install_lock.acquire(blocking=False):
            raise ServerBusy(f"agent install is already running for server {server_id}")
        try:
            return self._install_real_agent_locked(
                server_id, force=force, takeover=takeover, on_step=on_step
            )
        finally:
            install_lock.release()

    def _agent_install_lock(self, server_id: str) -> threading.Lock:
        with self._install_guard:
            return self._install_locks.setdefault(server_id, threading.Lock())

    def agent_ownership(self, server_id: str) -> dict[str, Any] | None:
        """Who owns the agent installation on this host (``None`` unclaimed)."""
        if not self.is_connected(server_id):
            self.connect(server_id)
        owner = read_ownership(self.connection(server_id))
        return owner.to_public() if owner is not None else None

    def _require_agent_owner(self, server_id: str) -> None:
        """Every mutating agent operation is owner-only."""
        if not self.is_connected(server_id):
            self.connect(server_id)
        assert_owner(read_ownership(self.connection(server_id)), server_id)

    def _install_real_agent_locked(
        self,
        server_id: str,
        *,
        force: bool,
        takeover: bool,
        on_step: Callable[[str, str, dict[str, Any]], None] | None,
    ) -> dict[str, Any]:
        if not self.is_connected(server_id):
            self.connect(server_id)
        # Preflight the host marker before a new local token is generated, so a
        # refused duplicate profile leaves no fresh credential behind either.
        owner = read_ownership(self.connection(server_id))
        assert_owner(owner, server_id, takeover=takeover)
        record = self.registry.get(server_id)
        try:
            existing = load_agent_token(self.registry.server_dir(server_id))
            token = str(existing.get("token") or "")
        except AgentAPIError:
            token = ""
        if not token:
            token = "cfa_" + secrets.token_urlsafe(36)
        # Persist before touching the server: a failed install can be retried
        # with the same token instead of creating a config/auth mismatch.
        save_agent_token(self.registry.server_dir(server_id), token)
        archive = build_agent_archive()
        installer = AgentInstaller(
            self.connection(server_id),
            server_id=server_id,
            token=token,
            archive=archive,
            server_name=record.name,
            endpoint=f"{record.host}:{record.port}",
            takeover=takeover,
            on_step=on_step,
        )
        state = installer.install(force=force)
        self._save_agent_state(server_id, state)
        self._agent_changed(
            server_id,
            AgentState(
                status=str(state.get("status") or "running"),
                version=str(state.get("version") or ""),
                install_dir=str(state.get("install_dir") or ""),
                service_name=str(state.get("service_name") or ""),
                last_operation="install",
                updated_at=now_iso(),
                health=dict(state.get("health") or {}),
            ),
        )
        return state

    def upgrade_real_agent(self, server_id: str) -> dict[str, Any]:
        """Install a new archive over the existing agent, with rollback on failure."""
        self._require_agent_owner(server_id)
        material = load_agent_token(self.registry.server_dir(server_id))
        token = str(material.get("token") or "")
        if not token:
            raise AgentAPIError("agent token is not installed for this server", kind="credential")
        installer = AgentInstaller(
            self.connection(server_id), server_id=server_id, token=token,
            archive=build_agent_archive(),
        )
        state = installer.upgrade()
        self._save_agent_state(server_id, state)
        self._agent_changed(
            server_id,
            AgentState(status="running", version=str(state.get("version") or AGENT_VERSION), last_operation="upgrade"),
        )
        return state

    def rollback_real_agent(self, server_id: str) -> dict[str, Any]:
        self._require_agent_owner(server_id)
        material = load_agent_token(self.registry.server_dir(server_id))
        token = str(material.get("token") or "")
        if not token:
            raise AgentAPIError("agent token is not installed for this server", kind="credential")
        state = AgentInstaller(
            self.connection(server_id), server_id=server_id, token=token,
            archive=build_agent_archive(),
        ).rollback()
        self._save_agent_state(server_id, state)
        self._agent_changed(
            server_id,
            AgentState(status="running", version=str(state.get("version") or AGENT_VERSION), last_operation="rollback"),
        )
        return state

    def uninstall_real_agent(self, server_id: str, *, remove_data: bool = False) -> dict[str, Any]:
        """Remove only the agent unit/install tree; never 3x-ui or Auto-Picker."""
        self._require_agent_owner(server_id)
        material = load_agent_token(self.registry.server_dir(server_id))
        token = str(material.get("token") or "")
        state = AgentInstaller(
            self.connection(server_id), server_id=server_id,
            token=token or "temporary-uninstall-token", archive=build_agent_archive(),
        ).uninstall(remove_data=remove_data)
        self._save_agent_state(server_id, state)
        self._agent_changed(server_id, AgentState(status="not_installed", last_operation="uninstall"))
        return state

    def install_real_autopicker(
        self,
        server_id: str,
        *,
        confirm: bool = True,
    ) -> dict[str, Any]:
        """Install cf-auto-picker-server only when the target has no instance.

        The existing :class:`AutoPickerInstaller` owns the probe, the plan and
        the checksum verification.  An already installed instance is reported
        and never overwritten; the caller (onboarding) only reaches this for a
        profile that explicitly installs Auto-Picker.
        """
        if not self.is_connected(server_id):
            self.connect(server_id)
        installer = AutoPickerInstaller(self.connection(server_id))
        plan = installer.plan()
        if plan.facts.existing_install:
            return {
                "status": "existing",
                "version": installer.version,
                "detail": "already installed; left untouched",
            }
        if plan.blocked_reason:
            raise OperationError(plan.blocked_reason)
        outcome = installer.install(confirm=confirm)
        data = outcome.as_dict()
        self._event("server_agent_changed", server_id, f"autopicker:{outcome.status}")
        return data

    def _save_agent_state(self, server_id: str, state: dict[str, Any]) -> None:
        path = self.registry.server_dir(server_id) / "agent.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    def agent_client(self, server_id: str) -> AgentClient:
        """Create an authenticated client over the existing SSH connection."""
        if not self.is_connected(server_id):
            self.connect(server_id)
        material = load_agent_token(self.registry.server_dir(server_id))
        token = str(material.get("token") or "")
        if not token:
            raise AgentAPIError("agent token is not installed for this server", kind="credential")
        endpoint = str(material.get("endpoint") or "127.0.0.1:8765")
        try:
            host, _, port_text = endpoint.rpartition(":")
            port = int(port_text)
        except ValueError:
            host, port = "127.0.0.1", 8765
        return client_for_connection(
            self.connection(server_id), token, host=host or "127.0.0.1", port=port
        )

    def refresh_dashboard(self, server_id: str, *, client: AgentClient | None = None) -> dict[str, Any]:
        """Refresh each dashboard component independently.

        A failed component never replaces its last successful payload: old data
        is returned and its state becomes STALE (or NOT_CONFIGURED when there
        was nothing to preserve).  Other components continue normally.
        """
        repo = self.repository(server_id)
        previous = repo.get_document("agent_snapshot.json", {})
        previous = previous if isinstance(previous, dict) else {}
        previous_components = previous.get("components")
        previous_components = (
            previous_components if isinstance(previous_components, dict) else {}
        )
        attempt_at = now_iso()
        result: dict[str, Any] = {
            "server_id": server_id,
            "updated_at": attempt_at,
            "started_at": attempt_at,
        }
        # Keep the last successful payload in the response; GUI code that has
        # not been updated yet still sees data rather than an empty dashboard.
        for field in (
            "health",
            "system",
            "services",
            "xui_status",
            "xui_inbounds",
            "xui_clients",
            "autopicker",
            "autopicker_pools",
            "autopicker_history",
        ):
            if field in previous:
                result[field] = previous[field]
        for field, document, default in (
            ("xui_inbounds", "xui_inbounds.json", []),
            ("xui_clients", "xui_clients.json", {}),
            ("autopicker_pools", "autopicker_pools.json", {}),
            ("autopicker_history", "autopicker_history.json", []),
        ):
            if field not in result:
                stored = repo.get_document(document, None)
                if stored is not None:
                    result[field] = stored if stored != default else default

        components: dict[str, dict[str, Any]] = {}
        errors: list[str] = []

        def old_state(name: str) -> dict[str, Any]:
            value = previous_components.get(name)
            return value if isinstance(value, dict) else {}

        def has_old_data(name: str) -> bool:
            if old_state(name).get("status") in {"ONLINE", "STALE"}:
                return True
            if name == "agent":
                return isinstance(result.get("health"), dict) and bool(result["health"])
            if name == "system":
                return isinstance(result.get("system"), dict) and bool(result["system"])
            if name == "services":
                return isinstance(result.get("services"), dict)
            if name == "xui":
                return all(isinstance(result.get(key), (dict, list)) for key in (
                    "xui_status", "xui_inbounds", "xui_clients"
                ))
            if name == "autopicker":
                return isinstance(result.get("autopicker"), dict) and bool(result["autopicker"])
            if name == "pools":
                return isinstance(result.get("autopicker_pools"), dict)
            if name == "history":
                return isinstance(result.get("autopicker_history"), list)
            return False

        def mark_ok(name: str) -> None:
            components[name] = {
                "status": "ONLINE",
                "last_success_at": attempt_at,
                "last_attempt_at": attempt_at,
                "error_kind": "",
                "safe_error_message": "",
                "data_updated_at": attempt_at,
            }

        def mark_failed(name: str, exc: BaseException) -> None:
            prior = old_state(name)
            kind = str(getattr(exc, "kind", "api") or "api")
            has_data = has_old_data(name)
            if has_data:
                status = "STALE"
                last_success = (
                    prior.get("last_success_at")
                    or prior.get("data_updated_at")
                    or previous.get("updated_at")
                    or ""
                )
                data_updated = prior.get("data_updated_at") or last_success
            else:
                status = "NOT_CONFIGURED" if kind in {"credential", "config", "token"} else "ERROR"
                last_success = ""
                data_updated = ""
            message = safe_error_text(exc)[:240]
            components[name] = {
                "status": status,
                "last_success_at": last_success,
                "last_attempt_at": attempt_at,
                "error_kind": kind,
                "safe_error_message": message,
                "data_updated_at": data_updated,
            }
            errors.append(f"{name}: {message}")

        try:
            client = client or self.agent_client(server_id)
        except AgentAPIError as exc:
            client = None
            setup_error: BaseException = exc
        else:
            setup_error = AgentAPIError("agent client unavailable", kind="network")

        if client is None:
            for name in DASHBOARD_COMPONENTS:
                mark_failed(name, setup_error)
        else:
            try:
                result["health"] = client.health()
            except Exception as exc:  # noqa: BLE001 - component boundary
                mark_failed("agent", exc)
            else:
                mark_ok("agent")

            for name, key, call in (
                ("system", "system", client.system),
                ("services", "services", client.services),
            ):
                try:
                    result[key] = call()
                except Exception as exc:  # noqa: BLE001
                    mark_failed(name, exc)
                else:
                    mark_ok(name)

            try:
                xui_status = client.xui_status()
                xui_inbounds = client.xui_inbounds()
                xui_clients = client.xui_clients()
            except Exception as exc:  # noqa: BLE001
                mark_failed("xui", exc)
            else:
                result["xui_status"] = xui_status
                result["xui_inbounds"] = xui_inbounds
                result["xui_clients"] = xui_clients
                repo.put_document("xui_inbounds.json", xui_inbounds)
                repo.put_document("xui_clients.json", xui_clients)
                if isinstance(xui_clients, dict) and isinstance(xui_clients.get("clients"), list):
                    repo.replace_clients(xui_clients["clients"])
                mark_ok("xui")

            prior_snapshot = previous.get("autopicker")
            prior_snapshot = prior_snapshot if isinstance(prior_snapshot, dict) else {}
            try:
                snapshot = client.snapshot()
            except Exception as exc:  # noqa: BLE001
                mark_failed("autopicker", exc)
                mark_failed("pools", exc)
                mark_failed("history", exc)
            else:
                auto_available = snapshot.get("available") is not False
                auto_error = AgentAPIError(
                    str(snapshot.get("error") or "Auto-Picker unavailable"),
                    kind=str(snapshot.get("error_kind") or "api"),
                )
                if auto_available:
                    result["autopicker"] = snapshot
                    mark_ok("autopicker")
                    devices = snapshot.get("devices")
                    if isinstance(devices, list):
                        repo.put_document("devices.json", devices)
                else:
                    result["autopicker"] = prior_snapshot or result.get("autopicker", {})
                    mark_failed("autopicker", auto_error)

                pools = snapshot.get("pools") if auto_available else None
                if isinstance(pools, dict):
                    result["autopicker_pools"] = pools
                    repo.put_document("autopicker_pools.json", pools)
                    mark_ok("pools")
                else:
                    result["autopicker_pools"] = prior_snapshot.get("pools") or result.get(
                        "autopicker_pools", {}
                    )
                    mark_failed("pools", auto_error)

                history = snapshot.get("history") if auto_available else None
                history_error = snapshot.get("history_error")
                if isinstance(history, list) and not history_error:
                    result["autopicker_history"] = history
                    repo.put_document("autopicker_history.json", history)
                    mark_ok("history")
                else:
                    result["autopicker_history"] = prior_snapshot.get("history") or result.get(
                        "autopicker_history", []
                    )
                    error = AgentAPIError(
                        str(history_error or "Auto-Picker history unavailable"),
                        kind=str(snapshot.get("history_error_kind") or "api"),
                    )
                    mark_failed("history", error)

                # Do not replace old sub-payloads with empty values inside the
                # compatibility snapshot either.
                if auto_available:
                    stored = dict(snapshot)
                    if components["pools"]["status"] != "ONLINE":
                        stored["pools"] = result.get("autopicker_pools", {})
                    if components["history"]["status"] != "ONLINE":
                        stored["history"] = result.get("autopicker_history", [])
                    result["autopicker"] = stored
                    repo.put_document("autopicker_snapshot.json", stored)

        # SSH itself is not an agent component, but the dashboard must show it.
        # Uses the cached connection only; a refresh never opens a new session.
        info = self.connection_info(server_id)
        result["ssh"] = {
            "status": "ONLINE" if info.get("connected") else "ERROR",
            "host": info.get("host") or "",
            "port": info.get("port") or 22,
            "fingerprint": info.get("fingerprint") or "",
        }
        result["components"] = components
        result["errors"] = errors
        repo.put_document("agent_snapshot.json", result)
        record = self.registry.get(server_id)
        agent_state = components.get("agent", {}).get("status", "ERROR")
        if agent_state == "ONLINE":
            record.agent_status = "running"
            record.agent_version = str(
                (result.get("health") or {}).get("agent_version") or record.agent_version
            )
        else:
            # ServerRecord has no STALE state; component status carries the
            # distinction between stale data and a failure.
            record.agent_status = "error"
        self._write_record(record)
        self._event("server_dashboard_refreshed", server_id, "; ".join(errors)[:300])
        return result

    def agent_dashboard(self, server_id: str) -> dict[str, Any]:
        repo = self.repository(server_id)
        snapshot = repo.get_document("agent_snapshot.json", {})
        return snapshot if isinstance(snapshot, dict) else {}

    # ------------------------------------------------------------- components
    def component_adapter(
        self, server_id: str, component_id: str
    ) -> ComponentAdapter:
        """Addressable adapter: the card must exist before any component call."""
        self.registry.get(server_id)
        return build_adapter(component_id, self, server_id)

    def component_status(self, server_id: str, component_id: str) -> dict[str, Any]:
        """Independent, per-component status; unknown facts stay unknown."""
        return self.component_adapter(server_id, component_id).status().to_dict()

    def components_status(self, server_id: str) -> list[dict[str, Any]]:
        """One failing component never hides the state of another."""
        result: list[dict[str, Any]] = []
        for component_id in COMPONENT_IDS:
            adapter = self.component_adapter(server_id, component_id)
            try:
                result.append(adapter.status().to_dict())
            except Exception as exc:  # noqa: BLE001 - per-component boundary
                from .components import classify_error

                error = classify_error(exc, component_id=component_id)
                result.append({
                    "server_id": server_id,
                    "component_id": component_id,
                    "installed": None,
                    "running": None,
                    "health": "error",
                    "error_kind": error.kind,
                    "last_error": str(error)[:240],
                })
        return result

    def component_diagnostics(
        self, server_id: str, component_id: str
    ) -> dict[str, Any]:
        return self.component_adapter(server_id, component_id).diagnostics()

    # ------------------------------------------------ xui/xray capabilities
    XUI_CAPABILITIES_FILE = "xui_capabilities.json"
    XUI_CAPABILITIES_TTL = 3600

    def xui_capabilities(
        self,
        server_id: str,
        *,
        refresh: bool = False,
        ttl: int | None = None,
    ) -> dict[str, Any]:
        """Per-server observed protocols/transports, cached on disk.

        The cache lives in the server's own directory, so two cards never
        share capabilities.  A failed refresh returns the last observation with
        ``stale=True`` instead of pretending the component has no features.
        """
        self.registry.get(server_id)
        from .components import classify_error, safe_component_text

        path = self.registry.server_dir(server_id) / self.XUI_CAPABILITIES_FILE
        cached: dict[str, Any] = {}
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            cached = loaded if isinstance(loaded, dict) else {}
        except (OSError, ValueError):
            cached = {}
        max_age = self.XUI_CAPABILITIES_TTL if ttl is None else max(0, int(ttl))
        if cached and not refresh and self._capabilities_fresh(cached, max_age):
            return {**cached, "server_id": server_id, "stale": False}
        try:
            payload = self.agent_client(server_id).xui_capabilities()
        except Exception as exc:  # noqa: BLE001 - status is a report, not a raise
            error = classify_error(exc, component_id="xui")
            safe = safe_component_text(str(error), 200)
            if cached:
                return {
                    **cached,
                    "server_id": server_id,
                    "stale": True,
                    "error": safe,
                    "error_kind": error.kind,
                }
            return {
                "server_id": server_id,
                "available": False,
                "xray_version": "",
                "panel_version": "",
                "capabilities": {},
                "discovered_at": "",
                "stale": True,
                "error": safe,
                "error_kind": error.kind,
            }
        document = {
            "schema_version": 1,
            "server_id": server_id,
            "available": bool(payload.get("available")),
            "xray_version": str(payload.get("xray_version") or ""),
            "panel_version": str(payload.get("panel_version") or ""),
            "capabilities": payload.get("capabilities")
            if isinstance(payload.get("capabilities"), dict)
            else {},
            "discovered_at": now_iso(),
            "error": "",
            "error_kind": "",
        }
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            temporary = path.with_suffix(".json.tmp")
            temporary.write_text(
                json.dumps(document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
            )
            temporary.replace(path)
        except OSError:
            # A cache write failure must not hide a successful observation.
            pass
        return {**document, "stale": False}

    @staticmethod
    def _capabilities_fresh(document: dict[str, Any], max_age: int) -> bool:
        from datetime import datetime, timezone

        raw = str(document.get("discovered_at") or "")
        if not raw:
            return False
        try:
            stamp = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            return False
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=timezone.utc)
        age = (datetime.now(timezone.utc) - stamp).total_seconds()
        return 0 <= age < max_age

    def agent_backup(self, server_id: str, scopes: list[str] | None = None) -> dict[str, Any]:
        return self.agent_client(server_id).create_backup(scopes)

    def agent_restore(self, server_id: str, backup_id: str) -> dict[str, Any]:
        return self.agent_client(server_id).restore_backup(backup_id)

    def install_agent(
        self,
        server_id: str,
        package: AgentPackage,
        *,
        force: bool = False,
        cancel: Callable[[], bool] | None = None,
    ) -> dict[str, Any]:
        lifecycle = self.agent_lifecycle(server_id, package=package, cancel=cancel)
        state = lifecycle.install(force=force)
        self._agent_changed(server_id, state)
        return state.to_dict()

    def upgrade_agent(self, server_id: str, package: AgentPackage) -> dict[str, Any]:
        lifecycle = self.agent_lifecycle(server_id, package=package)
        state = lifecycle.upgrade()
        self._agent_changed(server_id, state)
        return state.to_dict()

    def rollback_agent(self, server_id: str) -> dict[str, Any]:
        lifecycle = self.agent_lifecycle(server_id)
        state = lifecycle.rollback()
        self._agent_changed(server_id, state)
        return state.to_dict()

    def restart_agent(self, server_id: str) -> dict[str, Any]:
        lifecycle = self.agent_lifecycle(server_id)
        state = lifecycle.restart()
        self._agent_changed(server_id, state)
        return state.to_dict()

    def backup_agent(self, server_id: str, target: Path | str) -> dict[str, Any]:
        lifecycle = self.agent_lifecycle(server_id)
        return lifecycle.backup(target)

    def restore_agent(self, server_id: str, source: Path | str) -> dict[str, Any]:
        lifecycle = self.agent_lifecycle(server_id)
        state = lifecycle.restore(source)
        self._agent_changed(server_id, state)
        return state.to_dict()

    def _agent_changed(self, server_id: str, state: AgentState) -> None:
        record = self.registry.get(server_id)
        record.agent_status = state.status
        record.agent_version = state.version
        self._write_record(record)
        self._event("server_agent_changed", server_id, state.status)

    # -------------------------------------------------------------- server data
    def clients(self, server_id: str) -> list[dict[str, Any]]:
        return self.repository(server_id).clients()

    def subscriptions(self, server_id: str) -> list[dict[str, Any]]:
        return self.repository(server_id).subscriptions()

    def scans(self, server_id: str, *, limit: int = 100) -> list[dict[str, Any]]:
        return self.repository(server_id).scans(limit=limit)

    def operations(self, server_id: str, *, limit: int = 100) -> list[dict[str, Any]]:
        return self.repository(server_id).operations(limit=limit)

    def sync_clients(self, server_id: str, clients: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return self.repository(server_id).replace_clients(clients)

    def sync_subscriptions(
        self, server_id: str, subscriptions: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        return self.repository(server_id).replace_subscriptions(subscriptions)

    def settings(self, server_id: str) -> dict[str, Any]:
        return self.repository(server_id).settings()

    def save_settings(self, server_id: str, settings: dict[str, Any]) -> dict[str, Any]:
        return self.repository(server_id).save_settings(settings)

    def pool(self, server_id: str) -> dict[str, Any]:
        return self.repository(server_id).pool()

    def save_pool(self, server_id: str, pool: dict[str, Any]) -> dict[str, Any]:
        return self.repository(server_id).save_pool(pool)

    def backups(self, server_id: str) -> list[dict[str, Any]]:
        return self.repository(server_id).backups()

    def add_backup(self, server_id: str, backup: dict[str, Any]) -> list[dict[str, Any]]:
        repo = self.repository(server_id)
        entries = repo.backups()
        entries.append(dict(backup))
        return repo.replace_backups(entries)

    def health(self, server_id: str) -> dict[str, Any]:
        """Read the last health snapshot without touching the VPS."""
        return self.repository(server_id).health()

    def record_scan(self, server_id: str, scan: dict[str, Any]) -> dict[str, Any]:
        return self.repository(server_id).append_scan(scan)

    def history(self, server_id: str) -> dict[str, Any]:
        repo = self.repository(server_id)
        return {
            "settings": repo.settings(),
            "clients": repo.clients(),
            "subscriptions": repo.subscriptions(),
            "scans": repo.scans(),
            "pool": repo.pool(),
            "operations": repo.operations(),
            "dashboard": repo.get_document("agent_snapshot.json", {}),
            "inbounds": repo.get_document("xui_inbounds.json", []),
            "devices": repo.get_document("devices.json", []),
        }

    # --------------------------------------------------------------- onboarding
    def onboarding_profiles(self) -> list[dict[str, Any]]:
        return onboarding_profiles_document()

    def onboarding_orchestrator(
        self,
        server_id: str,
        *,
        trust_new: bool = False,
        emit: Callable[[dict[str, Any]], None] | None = None,
    ) -> OnboardingOrchestrator:
        """One resumable orchestrator bound to this server's own state file."""
        self.registry.get(server_id)
        return OnboardingOrchestrator(
            server_id,
            ports=ServiceOnboardingPorts(self, server_id, trust_new=trust_new),
            state_path=self.registry.server_dir(server_id) / "onboarding.json",
            emit=emit or self._emit,
        )

    def preflight(self, server_id: str, *, trust_new: bool = False) -> dict[str, Any]:
        """Read-only diagnostics for the wizard; persists the report per server."""
        orchestrator = self.onboarding_orchestrator(server_id, trust_new=trust_new)
        result = orchestrator.preflight()
        self.repository(server_id).put_document("preflight.json", result)
        components = {
            item.get("component_id"): bool(item.get("installed"))
            for item in result.get("components") or []
            if isinstance(item, dict)
        }
        system = result.get("system") or {}
        network = result.get("network") or {}
        fields: dict[str, Any] = {
            "status": "online" if result.get("trusted_host_key") else "offline",
            "last_health_check": result.get("checked_at") or now_iso(),
        }
        for field, key in (
            ("hostname", "hostname"),
            ("os_name", "os_name"),
            ("os_version", "os_version"),
            ("architecture", "architecture"),
            ("kernel", "kernel"),
            ("cpu_count", "cpu_count"),
            ("memory_total", "memory_total"),
            ("disk_total", "disk_total"),
            ("public_ip", "public_ip"),
            ("uptime", "uptime"),
        ):
            if system.get(key) not in (None, ""):
                fields[field] = system.get(key)
        if components:
            if components.get("cloudflare-picker-agent"):
                fields["agent_status"] = "installed"
            else:
                fields["agent_status"] = "not_installed"
        fields["metadata"] = {
            **dict(self.registry.get(server_id).metadata),
            "preflight": {
                "checked_at": result.get("checked_at") or "",
                "ok": bool(result.get("ok")),
                "systemd": bool(network.get("systemd")),
                "python": bool(network.get("python")),
                "package_manager": network.get("package_manager") or "",
                "privileged": bool(
                    network.get("is_root") or network.get("sudo_available")
                ),
                "profile_suggestion": result.get("profile_suggestion") or "",
            },
        }
        try:
            self.registry.update_runtime(server_id, fields)
        except ServerValidationError:
            pass
        self._event(
            "server_inspected",
            server_id,
            f"preflight: {result.get('profile_suggestion') or ''}",
        )
        return result

    def last_preflight(self, server_id: str) -> dict[str, Any]:
        data = self.repository(server_id).get_document("preflight.json", {})
        return data if isinstance(data, dict) else {}

    def onboarding_state(self, server_id: str) -> dict[str, Any]:
        return self.onboarding_orchestrator(server_id).load().to_dict()

    def onboarding_report(self, server_id: str) -> dict[str, Any]:
        return self.onboarding_orchestrator(server_id).report()

    def onboarding_discovery(self, server_id: str) -> dict[str, Any]:
        data = self.repository(server_id).get_document("onboarding_discovery.json", {})
        return data if isinstance(data, dict) else {}

    def start_onboarding(
        self,
        server_id: str,
        profile_id: str = "",
        *,
        trust_new: bool = False,
        cancellable: bool = True,
    ) -> Operation:
        """Run/resume onboarding as one cancellable, persisted operation."""
        self.registry.get(server_id)

        def work(operation: Operation, cancel: Any) -> dict[str, Any]:
            def forward(event: dict[str, Any]) -> None:
                self._emit(event)
                if event.get("event") == "server_onboarding_step":
                    self._operations.progress(
                        operation,
                        percent=int(event.get("completion") or 0),
                        step=str(event.get("step_title") or event.get("step") or ""),
                    )

            orchestrator = self.onboarding_orchestrator(
                server_id, trust_new=trust_new, emit=forward
            )
            state = orchestrator.run(
                profile_id=profile_id,
                resume=True,
                cancel=cancel.is_set,
            )
            if state.status == "cancelled":
                raise OperationError("onboarding cancelled")
            return state.to_dict()

        return self._operations.start(
            server_id, "vps_onboarding", work, cancellable=cancellable
        )

    def run_onboarding(
        self,
        server_id: str,
        profile_id: str = "",
        *,
        trust_new: bool = False,
    ) -> Operation:
        """Synchronous onboarding, used by CLI/tests; blocks until it finishes."""
        self.registry.get(server_id)

        def work(operation: Operation, cancel: Any) -> dict[str, Any]:
            def forward(event: dict[str, Any]) -> None:
                self._emit(event)
                if event.get("event") == "server_onboarding_step":
                    self._operations.progress(
                        operation,
                        percent=int(event.get("completion") or 0),
                        step=str(event.get("step_title") or event.get("step") or ""),
                    )

            orchestrator = self.onboarding_orchestrator(
                server_id, trust_new=trust_new, emit=forward
            )
            state = orchestrator.run(
                profile_id=profile_id,
                resume=True,
                cancel=cancel.is_set,
            )
            if state.status == "cancelled":
                raise OperationError("onboarding cancelled")
            return state.to_dict()

        return self._operations.run_sync(server_id, "vps_onboarding", work).operation

    def retry_onboarding_step(self, server_id: str, step_id: str) -> Operation:
        """Re-run one failed stage and everything after it (successes are kept)."""
        self.registry.get(server_id)

        def work(operation: Operation, cancel: Any) -> dict[str, Any]:
            def forward(event: dict[str, Any]) -> None:
                self._emit(event)
                if event.get("event") == "server_onboarding_step":
                    self._operations.progress(
                        operation,
                        percent=int(event.get("completion") or 0),
                        step=str(event.get("step_title") or event.get("step") or ""),
                    )

            orchestrator = self.onboarding_orchestrator(server_id, emit=forward)
            state = orchestrator.retry(step_id, cancel=cancel.is_set)
            if state.status == "cancelled":
                raise OperationError("onboarding cancelled")
            return state.to_dict()

        return self._operations.run_sync(
            server_id, "vps_onboarding_retry", work
        ).operation

    def cancel_onboarding(self, server_id: str) -> int:
        return self._operations.cancel_server(server_id)

    # -------------------------------------------------------------- operations
    def start_operation(
        self,
        server_id: str,
        operation_type: str,
        work: Callable[[Operation, Any], Any],
        *,
        cancellable: bool = True,
    ) -> Operation:
        self.registry.get(server_id)
        return self._operations.start(
            server_id,
            operation_type,
            work,
            cancellable=cancellable,
        )

    def run_operation(
        self,
        server_id: str,
        operation_type: str,
        work: Callable[[Operation, Any], Any],
        *,
        cancellable: bool = True,
    ) -> Operation:
        return self._operations.run_sync(
            server_id, operation_type, work, cancellable=cancellable
        ).operation

    def cancel_operation(self, operation_id: str) -> bool:
        return self._operations.cancel(operation_id)

    def close(self) -> None:
        """Cancel unfinished work and close every SSH session."""
        self._operations.cancel_all()
        for server_id in list(self._connections):
            self.disconnect(server_id)

    def wait_operation(self, operation_id: str, timeout: float | None = None) -> Operation:
        return self._operations.wait(operation_id, timeout)

    # ---------------------------------------------------------------- internals
    def _set_status(self, server_id: str, status: str, *, connected: bool) -> None:
        try:
            record = self.registry.get(server_id)
        except ServerRegistryError:
            return
        record.status = status
        if connected:
            record.last_connected_at = now_iso()
        self._write_record(record)

    def _write_record(self, record: ServerRecord) -> None:
        # Serialised with registry writes and atomically replaced.  Only runtime
        # fields are accepted; credentials never enter this document.
        self.registry.update_runtime(
            record.server_id,
            {
                "status": record.status,
                "last_connected_at": record.last_connected_at,
                "last_health_check": record.last_health_check,
                "agent_status": record.agent_status,
                "agent_version": record.agent_version,
                "hostname": record.hostname,
                "os_name": record.os_name,
                "os_version": record.os_version,
                "architecture": record.architecture,
                "kernel": record.kernel,
                "cpu_count": record.cpu_count,
                "memory_total": record.memory_total,
                "disk_total": record.disk_total,
                "public_ip": record.public_ip,
                "uptime": record.uptime,
                "capabilities": record.capabilities,
                "metadata": record.metadata,
            },
        )

    def _event(self, kind: str, server_id: str, detail: str = "") -> None:
        try:
            name = self.registry.get(server_id).name
        except ServerRegistryError:
            name = server_id
        self._emit(
            {
                "event": kind,
                "server_id": server_id,
                "server_name": name,
                "detail": detail,
            }
        )


__all__ = ["ServerService"]
