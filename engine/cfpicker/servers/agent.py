"""Auto-Picker agent install/upgrade/rollback lifecycle.

The lifecycle is transport agnostic: it uses the SSH engine's ``execute`` and
``upload_file`` methods.  Tests use the mock transport; the production UI asks
for explicit confirmation before running an install.  The agent exposes a local
HTTP API with fixed endpoints; this module never creates a remote command API.
"""

from __future__ import annotations

import hashlib
import json
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .errors import AgentLifecycleError
from .models import now_iso
from .ssh import SSHConnection, quote_argument

STEP_NAMES = (
    "inspect",
    "prerequisites",
    "prepare_directory",
    "transfer",
    "verify_package",
    "create_runtime",
    "create_config",
    "create_service",
    "start_service",
    "health_check",
    "register",
)


@dataclass(frozen=True)
class InstallProfile:
    agent_version: str = "1.0.0"
    supported_os: tuple[str, ...] = ("ubuntu", "debian", "almalinux", "rocky", "centos")
    supported_arch: tuple[str, ...] = ("x86_64", "aarch64", "arm64")
    install_dir: str = "/opt/cloudflare-picker-agent"
    service_name: str = "cloudflare-picker-agent"
    runtime: str = "python3"
    required_permissions: tuple[str, ...] = ("root",)
    config_schema: int = 1
    health_endpoint: str = "http://127.0.0.1:8765/health"
    upgrade_policy: str = "backup-and-verify"
    rollback_policy: str = "restore-previous-on-failure"

    def to_dict(self) -> dict[str, Any]:
        return {
            "agent_version": self.agent_version,
            "supported_os": list(self.supported_os),
            "supported_arch": list(self.supported_arch),
            "install_dir": self.install_dir,
            "service_name": self.service_name,
            "runtime": self.runtime,
            "required_permissions": list(self.required_permissions),
            "config_schema": self.config_schema,
            "health_endpoint": self.health_endpoint,
            "upgrade_policy": self.upgrade_policy,
            "rollback_policy": self.rollback_policy,
        }


@dataclass(frozen=True)
class AgentPackage:
    version: str
    filename: str
    data: bytes
    supported_os: tuple[str, ...] = ("ubuntu", "debian")
    supported_arch: tuple[str, ...] = ("x86_64", "aarch64")
    sha256: str = ""

    @classmethod
    def from_bytes(
        cls,
        data: bytes,
        *,
        version: str,
        filename: str = "cloudflare_picker_agent.py",
        supported_os: tuple[str, ...] = ("ubuntu", "debian"),
        supported_arch: tuple[str, ...] = ("x86_64", "aarch64"),
    ) -> "AgentPackage":
        digest = hashlib.sha256(data).hexdigest()
        return cls(version, filename, data, supported_os, supported_arch, digest)


@dataclass
class AgentState:
    status: str = "not_installed"
    version: str = ""
    install_dir: str = ""
    service_name: str = ""
    last_operation: str = ""
    updated_at: str = ""
    health: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


class AgentLifecycle:
    def __init__(
        self,
        connection: SSHConnection,
        *,
        profile: InstallProfile | None = None,
        package: AgentPackage | None = None,
        server_id: str = "",
        state_path: Path | None = None,
        on_step: Callable[[str, str, dict[str, Any]], None] | None = None,
        cancel: Callable[[], bool] | None = None,
    ) -> None:
        self.connection = connection
        self.profile = profile or InstallProfile()
        self.package = package
        self.server_id = server_id
        self.state_path = state_path
        self.on_step = on_step
        self._cancel = cancel or (lambda: False)
        self._state = self._load_state()

    def _load_state(self) -> AgentState:
        if self.state_path and self.state_path.is_file():
            try:
                data = json.loads(self.state_path.read_text(encoding="utf-8"))
                return AgentState(**data)
            except (OSError, ValueError, TypeError):
                pass
        return AgentState(
            install_dir=self.profile.install_dir,
            service_name=self.profile.service_name,
        )

    def state(self) -> AgentState:
        return self._state

    def _check_cancel(self) -> None:
        if self._cancel():
            raise AgentLifecycleError("operation cancelled")

    def _step(self, step: str, status: str, detail: dict[str, Any] | None = None) -> None:
        self._check_cancel()
        if self.on_step:
            self.on_step(step, status, detail or {})

    def _run(self, command: str, *, timeout: float = 30.0, allow_failure: bool = False):
        if not self.connection.is_connected():
            raise AgentLifecycleError("SSH connection is not open")
        result = self.connection.execute_command(command, timeout=timeout)
        if result.exit_status != 0 and not allow_failure:
            # Command text is generated from fixed profile fields, never user
            # input; stderr is bounded by the SSH engine.
            raise AgentLifecycleError(
                f"remote step failed ({step_name(command)}): {result.stderr.strip()[:240]}"
            )
        return result

    def _require_package(self) -> AgentPackage:
        if self.package is None:
            raise AgentLifecycleError("agent package is not configured")
        if not self.package.data:
            raise AgentLifecycleError("agent package is empty")
        actual = hashlib.sha256(self.package.data).hexdigest()
        if self.package.sha256 and actual != self.package.sha256:
            raise AgentLifecycleError("agent package checksum does not match")
        return AgentPackage(
            version=self.package.version,
            filename=self.package.filename,
            data=self.package.data,
            supported_os=self.package.supported_os,
            supported_arch=self.package.supported_arch,
            sha256=actual,
        )

    def _prerequisites(self) -> dict[str, str]:
        checks = {
            "systemd": "command -v systemctl",
            "python": "command -v python3",
            "sha256": "command -v sha256sum",
            "curl": "command -v curl",
        }
        result = {}
        for name, command in checks.items():
            result[name] = "ok" if self._run(command, allow_failure=True).exit_status == 0 else "missing"
        if any(value != "ok" for value in result.values()):
            raise AgentLifecycleError(
                "prerequisites missing: "
                + ", ".join(name for name, value in result.items() if value != "ok")
            )
        arch = self._run("uname -m").stdout.strip()
        os_release = self._run("cat /etc/os-release").stdout.lower()
        if arch not in self.profile.supported_arch and arch not in self.package.supported_arch:
            raise AgentLifecycleError(f"unsupported architecture: {arch or 'unknown'}")
        if not any(item in os_release for item in self.profile.supported_os):
            raise AgentLifecycleError("unsupported operating system")
        return {"systemd": "ok", "python": "ok", "sha256": "ok", "curl": "ok", "arch": arch}

    def _remote_install_path(self) -> str:
        name = Path(self.package.filename).name if self.package else "agent.py"
        candidate = f"{self.profile.install_dir}/{name}"
        if ".." in candidate or candidate.count("/") > 8:
            raise AgentLifecycleError("unsafe agent install path")
        return candidate

    def _service_unit(self) -> str:
        return (
            "[Unit]\n"
            "Description=Cloudflare Auto-Picker Agent\n"
            "After=network-online.target\n\n"
            "[Service]\n"
            f"WorkingDirectory={self.profile.install_dir}\n"
            f"ExecStart={self.profile.runtime} {self.profile.install_dir}/agent.py\n"
            "Restart=on-failure\n"
            "NoNewPrivileges=true\n"
            "PrivateTmp=true\n\n"
            "[Install]\n"
            "WantedBy=multi-user.target\n"
        )

    def _health(self) -> dict[str, Any]:
        result = self._run(
            f"curl -fsS --max-time 15 {quote_argument(self.profile.health_endpoint)}",
            allow_failure=True,
        )
        ok = result.exit_status == 0
        body: dict[str, Any] = {}
        try:
            parsed = json.loads(result.stdout)
            if isinstance(parsed, dict):
                body = parsed
        except ValueError:
            pass
        return {"ok": ok, "status": result.exit_status, "body": body}

    def install(self, *, force: bool = False) -> AgentState:
        package = self._require_package()
        self._step("inspect", "running")
        if self._state.status == "running" and not force:
            self._step("inspect", "skipped", {"reason": "already installed"})
            return self._state
        existing = self._run(
            f"test -f {quote_argument(self.profile.install_dir + '/agent.py')}",
            allow_failure=True,
        ).exit_status == 0
        if existing and not force:
            self._state.status = "installed"
            self._state.version = self._state.version or package.version
            self._save_state()
            self._step("inspect", "skipped", {"reason": "already installed"})
            return self._state
        self._step("inspect", "ok", {"installed": existing})
        self._step("prerequisites", "running")
        prerequisites = self._prerequisites()
        self._step("prerequisites", "ok", prerequisites)
        self._step("prepare_directory", "running")
        self._run(f"mkdir -p {quote_argument(self.profile.install_dir)}")
        self._step("prepare_directory", "ok")

        remote_tmp = f"/tmp/cfp-agent-{package.version}-{self.server_id[:8]}.py"
        with tempfile.TemporaryDirectory(prefix="cfp-agent-") as temporary:
            local = Path(temporary) / package.filename
            local.write_bytes(package.data)
            self._step("transfer", "running", {"size": len(package.data)})
            try:
                self.connection.upload_file(local, remote_tmp)
            except Exception as exc:
                self._step("transfer", "failed", {"reason": type(exc).__name__})
                raise AgentLifecycleError(
                    f"agent transfer failed: {type(exc).__name__}"
                ) from None
            self._step("transfer", "ok")

        self._step("verify_package", "running")
        remote_sum = self._run(f"sha256sum {quote_argument(remote_tmp)}", allow_failure=True)
        if remote_sum.exit_status != 0 or package.sha256 not in remote_sum.stdout:
            self._run(f"rm -f {quote_argument(remote_tmp)}", allow_failure=True)
            self._step("verify_package", "failed", {"reason": "checksum mismatch"})
            raise AgentLifecycleError("agent package checksum mismatch on server")
        self._step("verify_package", "ok", {"sha256": package.sha256})

        self._step("create_runtime", "running")
        try:
            self._run(
                f"install -m 0755 {quote_argument(remote_tmp)} "
                f"{quote_argument(self._remote_install_path())}"
            )
        finally:
            self._run(f"rm -f {quote_argument(remote_tmp)}", allow_failure=True)
        self._step("create_runtime", "ok")

        self._step("create_config", "running")
        config = {
            "schema_version": self.profile.config_schema,
            "server_id": self.server_id,
            "mode": "local-api",
            "health_endpoint": self.profile.health_endpoint,
        }
        with tempfile.TemporaryDirectory(prefix="cfp-agent-config-") as temporary:
            local_config = Path(temporary) / "config.json"
            local_config.write_text(json.dumps(config, indent=2), encoding="utf-8")
            self.connection.upload_file(local_config, f"{self.profile.install_dir}/config.json")
        self._step("create_config", "ok")

        self._step("create_service", "running")
        with tempfile.TemporaryDirectory(prefix="cfp-agent-unit-") as temporary:
            unit = Path(temporary) / "agent.service"
            unit.write_text(self._service_unit(), encoding="utf-8")
            remote_unit = f"/etc/systemd/system/{self.profile.service_name}.service"
            self.connection.upload_file(unit, remote_unit)
        self._run("systemctl daemon-reload")
        self._run(f"systemctl enable {quote_argument(self.profile.service_name)}")
        self._step("create_service", "ok")

        self._step("start_service", "running")
        self._run(f"systemctl restart {quote_argument(self.profile.service_name)}")
        self._step("start_service", "ok")

        self._step("health_check", "running")
        health = self._health()
        if not health["ok"]:
            self._step("health_check", "failed", health)
            raise AgentLifecycleError("agent health check failed after install")
        self._step("health_check", "ok", health)

        self._step("register", "running")
        self._state = AgentState(
            status="running",
            version=package.version,
            install_dir=self.profile.install_dir,
            service_name=self.profile.service_name,
            last_operation="install",
            updated_at=now_iso(),
            health=health,
        )
        self._save_state()
        self._step("register", "ok")
        return self._state

    def check_update(self) -> dict[str, Any]:
        current = self._state.version
        return {
            "current": current,
            "available": self.package.version if self.package else "",
            "update_available": bool(self.package and self.package.version != current),
        }

    def upgrade(self) -> AgentState:
        package = self._require_package()
        if not self._state.version:
            raise AgentLifecycleError("agent is not installed")
        if self._state.version == package.version:
            return self._state
        previous = AgentState(**self._state.to_dict())
        backup = f"{self.profile.install_dir}.previous"
        self._step("upgrade_backup", "running")
        self._run(f"rm -rf {quote_argument(backup)}")
        self._run(f"cp -a {quote_argument(self.profile.install_dir)} {quote_argument(backup)}")
        self._step("upgrade_backup", "ok")
        try:
            self._state.version = ""
            result = self.install(force=True)
            result.last_operation = "upgrade"
            self._save_state()
            return result
        except Exception:
            self._step("upgrade", "failed", {"rollback": True})
            self._state = previous
            self.rollback()
            raise

    def rollback(self) -> AgentState:
        backup = f"{self.profile.install_dir}.previous"
        self._step("rollback", "running")
        exists = self._run(f"test -d {quote_argument(backup)}").exit_status == 0
        if not exists:
            raise AgentLifecycleError("no agent backup is available")
        self._run(f"rm -rf {quote_argument(self.profile.install_dir)}")
        self._run(f"mv {quote_argument(backup)} {quote_argument(self.profile.install_dir)}")
        self._run(f"systemctl restart {quote_argument(self.profile.service_name)}")
        health = self._health()
        if not health["ok"]:
            raise AgentLifecycleError("rollback health check failed")
        self._state.status = "running"
        self._state.last_operation = "rollback"
        self._state.updated_at = now_iso()
        self._save_state()
        self._step("rollback", "ok", health)
        return self._state

    def restart(self) -> AgentState:
        self._step("restart", "running")
        self._run(f"systemctl restart {quote_argument(self.profile.service_name)}")
        health = self._health()
        if not health["ok"]:
            raise AgentLifecycleError("agent health check failed after restart")
        self._state.status = "running"
        self._state.last_operation = "restart"
        self._save_state()
        self._step("restart", "ok", health)
        return self._state

    def uninstall(self) -> AgentState:
        """Explicit agent removal; registry deletion never calls this."""
        self._step("uninstall", "running")
        self._run(
            f"systemctl disable --now {quote_argument(self.profile.service_name)}",
            allow_failure=True,
        )
        self._run(
            f"rm -f /etc/systemd/system/{quote_argument(self.profile.service_name)}.service",
            allow_failure=True,
        )
        self._run(f"rm -rf {quote_argument(self.profile.install_dir)}", allow_failure=True)
        self._run("systemctl daemon-reload", allow_failure=True)
        self._state = AgentState(
            status="not_installed",
            install_dir=self.profile.install_dir,
            service_name=self.profile.service_name,
            last_operation="uninstall",
            updated_at=now_iso(),
        )
        self._save_state()
        self._step("uninstall", "ok")
        return self._state

    def backup(self, local_path: Path | str) -> dict[str, Any]:
        """Create a verified agent archive remotely, then download it."""
        target = Path(local_path)
        remote = f"/tmp/cfp-agent-backup-{self.server_id[:8]}.tgz"
        self._step("backup", "running")
        self._run(
            f"tar -C {quote_argument(self.profile.install_dir)} -czf "
            f"{quote_argument(remote)} ."
        )
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            self.connection.download_file(remote, target)
        finally:
            self._run(f"rm -f {quote_argument(remote)}", allow_failure=True)
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        self._step("backup", "ok", {"sha256": digest})
        self._state.last_operation = "backup"
        self._save_state()
        return {"path": str(target), "sha256": digest, "size": target.stat().st_size}

    def restore(self, local_path: Path | str) -> AgentState:
        """Restore an explicit local archive; never called by registry removal."""
        source = Path(local_path)
        if not source.is_file():
            raise AgentLifecycleError("agent backup file does not exist")
        remote = f"/tmp/cfp-agent-restore-{self.server_id[:8]}.tgz"
        self._step("restore", "running")
        try:
            self.connection.upload_file(source, remote)
            self._run(f"systemctl stop {quote_argument(self.profile.service_name)}", allow_failure=True)
            self._run(f"mkdir -p {quote_argument(self.profile.install_dir)}")
            self._run(
                f"tar -C {quote_argument(self.profile.install_dir)} -xzf "
                f"{quote_argument(remote)}"
            )
            self._run(f"systemctl start {quote_argument(self.profile.service_name)}")
        finally:
            self._run(f"rm -f {quote_argument(remote)}", allow_failure=True)
        health = self._health()
        if not health["ok"]:
            raise AgentLifecycleError("agent health check failed after restore")
        self._state.status = "running"
        self._state.last_operation = "restore"
        self._state.updated_at = now_iso()
        self._save_state()
        self._step("restore", "ok", health)
        return self._state

    def _save_state(self) -> None:
        if self.state_path is None:
            return
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.state_path.with_name(f".{self.state_path.name}.tmp")
        temporary.write_text(
            json.dumps(self._state.to_dict(), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        temporary.replace(self.state_path)


def step_name(command: str) -> str:
    for token in ("mkdir", "install", "sha256sum", "systemctl", "curl", "cp", "mv", "rm", "test"):
        if token in command.split():
            return token
    return "remote command"


__all__ = [
    "AgentLifecycle",
    "AgentPackage",
    "AgentState",
    "InstallProfile",
    "STEP_NAMES",
]
