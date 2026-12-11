"""Real agent installer/upgrader over the existing SSH engine.

The implementation intentionally performs only fixed package operations and
systemd unit changes.  It never edits 3x-ui, Xray, Auto-Picker or user data.
The tests use MockSSHTransport; a real Linux host is required to exercise the
systemd/venv stages end to end.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

from .agent_package import validate_agent_archive, validate_member_names
from .errors import AgentLifecycleError, SSHTimeout
from .models import now_iso
from .ownership import OWNER_PATH, AgentOwnership, assert_owner, parse_ownership
from .os_capabilities import (
    AGENT_BINARIES,
    AGENT_PACKAGES,
    OsCapabilities,
    classify_os,
    parse_os_release,
)
from .ssh import SSHConnection, quote_argument

AGENT_VERSION = "1.1.0"
AGENT_USER = "cfp-agent"
AGENT_GROUP = "cfp-agent"
INSTALL_DIR = "/opt/cloudflare-picker-agent"
DATA_DIR = "/var/lib/cloudflare-picker-agent"
CONFIG_DIR = "/etc/cloudflare-picker-agent"
CONFIG_PATH = f"{CONFIG_DIR}/config.json"
SERVICE_NAME = "cloudflare-picker-agent"
PORT = 8765


def hash_token(token: str, salt: bytes | None = None) -> dict[str, Any]:
    """Same format as :mod:`agent.security`; kept local for packaging safety."""
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", token.encode(), salt, 180_000)
    return {
        "scheme": "pbkdf2_sha256",
        "iterations": 180_000,
        "salt": base64.b64encode(salt).decode("ascii"),
        "hash": base64.b64encode(digest).decode("ascii"),
    }


class AgentInstaller:
    def __init__(
        self,
        connection: SSHConnection,
        *,
        server_id: str,
        token: str,
        archive: bytes,
        version: str = AGENT_VERSION,
        install_dir: str = INSTALL_DIR,
        data_dir: str = DATA_DIR,
        config_path: str = CONFIG_PATH,
        config_dir: str = CONFIG_DIR,
        unit_dir: str = "/etc/systemd/system",
        service_name: str = SERVICE_NAME,
        port: int = PORT,
        server_name: str = "",
        endpoint: str = "",
        takeover: bool = False,
        on_step: Callable[[str, str, dict[str, Any]], None] | None = None,
    ) -> None:
        if not server_id or not token or not archive:
            raise AgentLifecycleError("agent installer requires server id, token and package")
        self.connection = connection
        self.server_id = server_id
        self.token = token
        self.archive = archive
        self.version = version
        self.install_dir = install_dir.rstrip("/")
        self.data_dir = data_dir.rstrip("/")
        self.config_path = config_path
        # Overridable so a real (unprivileged) Linux integration test can
        # install into a sandbox without touching the host's /etc.
        self.config_dir = config_dir.rstrip("/")
        self.unit_dir = unit_dir.rstrip("/")
        self.service_name = service_name
        self.port = int(port)
        self.server_name = server_name
        self.endpoint = endpoint
        # Explicit, never implied: moving a running agent to another card.
        self.takeover = bool(takeover)
        self.ownership: AgentOwnership | None = None
        self.on_step = on_step
        self.steps: list[dict[str, Any]] = []

    def _step(self, name: str, status: str, detail: dict[str, Any] | None = None) -> None:
        item = {"step": name, "status": status, "detail": detail or {}}
        self.steps.append(item)
        if self.on_step:
            self.on_step(name, status, detail or {})

    def _run(self, command: str, *, timeout: float = 45.0, allow_failure: bool = False):
        if not self.connection.is_connected():
            raise AgentLifecycleError("SSH connection is not open")
        try:
            result = self.connection.execute_command(command, timeout=timeout)
        except SSHTimeout as exc:
            # Name the failing command: an opaque "SSH command timed out" left
            # an interrupted install impossible to diagnose from the report.
            raise AgentLifecycleError(
                f"remote agent step timed out after {timeout:g}s "
                f"({command.split()[0]}): {exc}"
            ) from None
        if result.exit_status != 0 and not allow_failure:
            raise AgentLifecycleError(
                f"remote agent step failed ({command.split()[0]}): "
                f"{result.stderr.strip()[:240]}"
            )
        return result

    def _exists(self, path: str) -> bool:
        return self._run(f"test -e {quote_argument(path)}", allow_failure=True).exit_status == 0

    # ----------------------------------------------------------------- ownership
    def discover_ownership(self) -> AgentOwnership | None:
        """Read the host-side owner marker (``None`` means unclaimed)."""
        self.ownership = parse_ownership(self._optional_text(f"cat {OWNER_PATH}"))
        return self.ownership

    def _assert_ownership(self) -> AgentOwnership | None:
        owner = self.discover_ownership()
        assert_owner(owner, self.server_id, takeover=self.takeover)
        return owner

    def _write_ownership(self) -> AgentOwnership:
        owner = AgentOwnership(
            server_id=self.server_id,
            server_name=self.server_name,
            endpoint=self.endpoint,
            service_name=self.service_name,
            config_path=self.config_path,
            install_dir=self.install_dir,
            port=self.port,
            claimed_at=now_iso(),
        )
        self._write_remote_text(
            json.dumps(owner.to_dict(), indent=2) + "\n", OWNER_PATH, "0640"
        )
        self._run(f"chown root:{AGENT_GROUP} {quote_argument(OWNER_PATH)}", allow_failure=True)
        self.ownership = owner
        return owner

    def _optional_text(self, command: str, timeout: float = 20.0) -> str:
        result = self._run(command, timeout=timeout, allow_failure=True)
        return result.stdout.strip() if result.exit_status == 0 else ""

    def _package_state(self, package: str) -> bool | None:
        """True/False from dpkg, or None when the package database is absent."""
        result = self._run(
            f"dpkg-query -W -f='${{Status}}' {quote_argument(package)}",
            timeout=15.0,
            allow_failure=True,
        )
        text = result.stdout.strip()
        if not text:
            # dpkg says "no packages found" (non-zero) => genuinely absent;
            # an exit 0 without output means this host has no usable dpkg.
            return False if result.exit_status != 0 else None
        return "install ok installed" in text

    def detect_capabilities(self) -> OsCapabilities:
        """Read-only classification of the target (never changes anything)."""
        cached = getattr(self, "capabilities", None)
        if cached is not None:
            return cached
        release_text = self._optional_text("cat /etc/os-release")
        release = parse_os_release(release_text)
        arch = self._optional_text("uname -m")
        systemd = self._run("command -v systemctl", allow_failure=True).exit_status == 0
        systemd_version = self._optional_text("systemctl --version") if systemd else ""
        systemd_running = systemd and self._run(
            "systemctl list-units --type=target --no-pager --quiet",
            timeout=10.0,
            allow_failure=True,
        ).exit_status == 0
        python = self._optional_text("python3 --version")
        if not python and self._run("command -v python3", allow_failure=True).exit_status == 0:
            python = "available"
        apt = self._run("command -v apt-get", allow_failure=True).exit_status == 0
        uid = self._optional_text("id -u")
        privileged = uid.isdigit() and int(uid) == 0
        if not privileged:
            privileged = self._run("sudo -n true", timeout=10.0, allow_failure=True).exit_status == 0
        installed: list[str] | None = None
        if apt:
            installed = [name for name in AGENT_PACKAGES if self._package_state(name) is True]
        self.capabilities = classify_os(
            release,
            architecture=arch,
            systemd_available=systemd,
            systemd_running=systemd_running,
            python=python,
            apt_available=apt,
            privileged=privileged,
            installed_packages=installed,
        )
        self.systemd_version = systemd_version
        self.package_database = bool(apt and self._package_state("python3") is not None)
        return self.capabilities

    def _check_target(self) -> dict[str, Any]:
        caps = self.detect_capabilities()
        if not caps.supported:
            raise AgentLifecycleError(f"prerequisites: {caps.reason}")
        free_kb = self._optional_text("df -Pk / | tail -1 | awk '{print $4}'")
        if not free_kb.isdigit() or int(free_kb) < 64 * 1024:
            raise AgentLifecycleError("less than 64 MiB free disk space")
        self.free_kb = int(free_kb)
        return caps.to_dict() | {"free_kb": int(free_kb)}

    def _require_binaries(self) -> list[str]:
        missing = [
            item
            for item in AGENT_BINARIES
            if self._run(f"command -v {item}", allow_failure=True).exit_status != 0
        ]
        if missing:
            raise AgentLifecycleError("prerequisites missing: " + ", ".join(missing))
        return list(AGENT_BINARIES)

    @staticmethod
    def _apt_output(text: str) -> str:
        cleaned = " ".join((text or "").split())
        return cleaned[:240]

    def _install_packages(self, packages: list[str]) -> dict[str, Any]:
        """Install only the missing packages; never upgrade the system.

        ``apt-get update`` runs only when the install fails (for example an
        empty package list on a fresh image), never unconditionally.
        """
        quoted = " ".join(quote_argument(name) for name in packages)
        command = f"apt-get install -y --no-install-recommends {quoted}"
        result = self._run(command, timeout=300.0, allow_failure=True)
        updated = False
        if result.exit_status != 0:
            update = self._run("apt-get update", timeout=300.0, allow_failure=True)
            updated = True
            if update.exit_status != 0:
                raise AgentLifecycleError(
                    "apt-get update failed: " + self._apt_output(update.stderr)
                )
            result = self._run(command, timeout=300.0, allow_failure=True)
        if result.exit_status != 0:
            raise AgentLifecycleError(
                "apt-get install failed for " + ", ".join(packages) + ": "
                + self._apt_output(result.stderr)
            )
        return {"packages": packages, "apt_update": updated}

    def _ensure_dependencies(self) -> dict[str, Any]:
        caps = self.detect_capabilities()
        packages: list[str] = []
        if caps.apt_available and getattr(self, "package_database", False):
            packages = [name for name in AGENT_PACKAGES if self._package_state(name) is False]
        detail: dict[str, Any] = {
            "apt": caps.apt_available,
            "package_database": bool(getattr(self, "package_database", False)),
            "packages": [],
            "apt_update": False,
            "warnings": list(caps.warnings),
        }
        if packages:
            detail.update(self._install_packages(packages))
            missing = [name for name in packages if self._package_state(name) is not True]
            if missing:
                raise AgentLifecycleError(
                    "packages are still missing after apt: " + ", ".join(missing)
                )
        elif not caps.apt_available:
            detail["warnings"].append("apt-get отсутствует; зависимости не устанавливались")
        detail["binaries"] = self._require_binaries()
        return detail

    def _remote_archive(self) -> str:
        return f"/tmp/cfp-agent-{self.version}-{self.server_id[:8]}.tar.gz"

    def _write_remote_text(self, content: str, remote: str, mode: str = "0640") -> None:
        with tempfile.TemporaryDirectory(prefix="cfp-agent-install-") as temporary:
            local = Path(temporary) / "payload"
            local.write_text(content, encoding="utf-8")
            self.connection.upload_file(local, remote)
        self._run(f"chmod {mode} {quote_argument(remote)}")

    def _config(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "server_id": self.server_id,
            "agent_version": self.version,
            "host": "127.0.0.1",
            "port": self.port,
            "data_dir": self.data_dir,
            "backup_dir": f"{self.data_dir}/backups",
            "token": hash_token(self.token),
            "rate_limit": 120,
            "rate_window": 60,
            "max_body_bytes": 65536,
            "request_timeout": 8,
            "xui_base_url": "http://127.0.0.1:30626",
            "xui_token_file": f"{self.config_dir}/xui.token",
            "xui_timeout": 6,
            "autopicker_base_url": "http://127.0.0.1:8000",
            "autopicker_token_file": f"{self.config_dir}/autopicker.token",
            "autopicker_timeout": 6,
            "allow_public": False,
        }

    def _unit(self) -> str:
        return (
            "[Unit]\n"
            "Description=Cloudflare Auto-Picker Agent\n"
            "After=network-online.target\n"
            "Wants=network-online.target\n\n"
            "[Service]\n"
            "Type=simple\n"
            f"User={AGENT_USER}\n"
            f"Group={AGENT_GROUP}\n"
            f"WorkingDirectory={self.install_dir}/app\n"
            f"Environment=PYTHONPATH={self.install_dir}/app\n"
            f"ExecStart={self.install_dir}/venv/bin/python -m agent.main --config {self.config_path}\n"
            "Restart=on-failure\n"
            # Exit 2 = unreadable/invalid config.  That does not heal by itself,
            # so restarting would only loop every 3 s (observed: 9 restarts in
            # 4 minutes after a corrupted config).  Stay failed and let repair
            # rewrite the config and restart explicitly.
            "RestartPreventExitStatus=2\n"
            "RestartSec=3\n"
            "NoNewPrivileges=true\n"
            "PrivateTmp=true\n"
            "ProtectSystem=strict\n"
            "ProtectHome=true\n"
            f"ReadWritePaths={self.data_dir} {self.install_dir}\n"
            "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n\n"
            "[Install]\n"
            "WantedBy=multi-user.target\n"
        )

    def _health(self) -> dict[str, Any]:
        # The agent answers serially: a token check queued ahead of this probe
        # costs one PBKDF2 verification (measured 4 s on an emulated aarch64
        # host), so 5 s was too tight even for /health.
        result = self._run(
            f"curl -fsS --max-time 15 http://127.0.0.1:{self.port}/health",
            allow_failure=True,
        )
        try:
            body = json.loads(result.stdout)
        except ValueError:
            body = {}
        return {"ok": result.exit_status == 0 and body.get("status") == "ok", "body": body}

    def _wait_health(self, timeout: float = 90.0) -> dict[str, Any]:
        """Poll ``/health`` until the agent binds its port.

        ``systemctl enable --now`` returns as soon as the process is spawned
        (Type=simple), so an immediate single probe races the agent's startup.
        The agent rate-limits 120 requests/minute per client, so polling uses
        a bounded backoff instead of one request per second.
        """
        deadline = time.monotonic() + max(0.0, timeout)
        delay = 0.5
        health = self._health()
        while not health["ok"] and time.monotonic() < deadline:
            time.sleep(min(delay, max(0.0, deadline - time.monotonic())))
            delay = min(delay * 2, 5.0)
            health = self._health()
        return health

    def _wait_auth(self, timeout: float = 90.0) -> bool:
        """Retry the token check while the agent finishes starting up."""
        return self._wait_auth_probe(timeout).get("ok", False)

    def _wait_auth_probe(self, timeout: float = 90.0) -> dict[str, Any]:
        deadline = time.monotonic() + max(0.0, timeout)
        delay = 0.5
        probe = self._auth_probe()
        while not probe.get("ok") and time.monotonic() < deadline:
            time.sleep(min(delay, max(0.0, deadline - time.monotonic())))
            delay = min(delay * 2, 5.0)
            probe = self._auth_probe()
        return probe

    @staticmethod
    def _sanitize_body(text: str) -> str:
        # Never echo the token or anything that looks like credential material.
        cleaned = re.sub(r"(?i)bearer\s+\S+", "Bearer ***", text or "")
        cleaned = re.sub(r"cfa_[A-Za-z0-9_-]+", "cfa_***", cleaned)
        return " ".join(cleaned.split())[:200]

    #: Worst measured token verification: 3.98 s of PBKDF2 (180k iterations)
    #: on an emulated aarch64 host.  The agent handles requests serially, so a
    #: probe can queue behind that; 5 s produced a real false negative.
    AUTH_TIMEOUT = 30.0

    def _auth_probe(self) -> dict[str, Any]:
        """Authorized request that reports the HTTP status and a safe body.

        ``-f`` is deliberately not used: a 401/403 must be visible as a status
        code in the failure diagnostics instead of a bare exit status.
        """
        remote = f"/tmp/cfp-agent-header-{self.server_id[:8]}"
        self._write_remote_text(f"Authorization: Bearer {self.token}\n", remote, "0600")
        try:
            result = self._run(
                f"curl -sS --max-time {self.AUTH_TIMEOUT:g} "
                f"-w '\\n%{{http_code}}' -H @{quote_argument(remote)} "
                f"http://127.0.0.1:{self.port}/api/v1/system",
                timeout=self.AUTH_TIMEOUT + 5.0,
                allow_failure=True,
            )
            lines = result.stdout.rstrip().splitlines()
            raw = lines[-1].strip() if lines else ""
            status = int(raw) if raw.isdigit() and int(raw) > 0 else None
            body = "\n".join(lines[:-1])
            return {
                "ok": status == 200,
                "status": status,
                "body": self._sanitize_body(body),
            }
        finally:
            self._run(f"rm -f {quote_argument(remote)}", allow_failure=True)

    def _auth_check(self) -> bool:
        return bool(self._auth_probe().get("ok"))

    def _installed_version(self) -> str:
        result = self._run(
            f"cat {quote_argument(self.config_path)}", allow_failure=True
        )
        try:
            data = json.loads(result.stdout)
        except ValueError:
            return ""
        return str(data.get("agent_version") or "") if isinstance(data, dict) else ""

    def _verify_remote_archive(self, remote: str) -> None:
        listing = self._run(
            f"tar -tzf {quote_argument(remote)}", timeout=60.0, allow_failure=True
        )
        if listing.exit_status != 0:
            self._run(f"rm -f {quote_argument(remote)}", allow_failure=True)
            raise AgentLifecycleError("agent package is not a readable tar.gz on the server")
        raw = [line.strip() for line in listing.stdout.splitlines() if line.strip()]
        names = [line[2:] if line.startswith("./") else line for line in raw]
        if not names:
            # Local validation already proved the exact uploaded bytes; an empty
            # listing only means this transport cannot list archives.
            return
        try:
            validate_member_names(names)
        except ValueError as exc:
            self._run(f"rm -f {quote_argument(remote)}", allow_failure=True)
            raise AgentLifecycleError(str(exc)) from None

    def _diagnose_service(self) -> dict[str, Any]:
        probe = self._run(
            f"systemctl is-active {quote_argument(self.service_name)}",
            timeout=15.0,
            allow_failure=True,
        )
        # ``systemctl is-active`` exits 3 for a legitimately inactive unit but
        # still prints the state; accept only known state names.
        known_states = {"active", "inactive", "failed", "activating", "deactivating", "unknown"}
        raw = probe.stdout.strip()
        state = raw if raw in known_states else (raw if probe.exit_status == 0 else "")
        details = {"is_active": state[:40]}
        if state != "active":
            status = self._run(
                f"systemctl status --no-pager -l {quote_argument(self.service_name)}",
                timeout=15.0,
                allow_failure=True,
            )
            journal = self._run(
                f"journalctl -u {quote_argument(self.service_name)} -n 20 --no-pager",
                timeout=15.0,
                allow_failure=True,
            )
            details["status"] = self._apt_output(status.stdout or status.stderr)[:240]
            details["journal"] = self._apt_output(journal.stdout or journal.stderr)[:240]
        return details

    def install(self, *, force: bool = False) -> dict[str, Any]:
        try:
            validate_agent_archive(self.archive)
        except ValueError as exc:
            raise AgentLifecycleError(f"agent package rejected: {exc}") from None
        digest = hashlib.sha256(self.archive).hexdigest()
        self._step("prerequisites", "running")
        prerequisites = self._check_target()
        self._step("prerequisites", "ok", prerequisites)
        # Checked before the first write of any kind: a foreign owner must keep
        # its config, token, unit and filesystem exactly as they are.
        self._step("ownership", "running")
        previous_owner = self._assert_ownership()
        self._step(
            "ownership",
            "ok",
            {
                "owner_server_id": previous_owner.server_id if previous_owner else "",
                "claimed": previous_owner is None,
                "takeover": self.takeover,
            },
        )
        self._step("dependencies", "running")
        dependencies = self._ensure_dependencies()
        self._step("dependencies", "ok", dependencies)
        self._step("prepare_user", "running")
        self._run(f"getent group {AGENT_GROUP} >/dev/null || groupadd --system {AGENT_GROUP}", allow_failure=True)
        self._run(
            f"id -u {AGENT_USER} >/dev/null || useradd --system --gid {AGENT_GROUP} "
            f"--home {quote_argument(self.data_dir)} --shell /usr/sbin/nologin {AGENT_USER}",
            allow_failure=True,
        )
        self._step("prepare_user", "ok")
        self._step("prepare_directory", "running")
        for path in (self.install_dir, f"{self.install_dir}/app", f"{self.install_dir}/venv", self.data_dir, f"{self.data_dir}/backups", self.config_dir, self.unit_dir):
            self._run(f"mkdir -p {quote_argument(path)}")
        self._run(f"chown -R {AGENT_USER}:{AGENT_GROUP} {quote_argument(self.install_dir)} {quote_argument(self.data_dir)}")
        self._run(f"chown root:{AGENT_GROUP} {quote_argument(self.config_dir)}")
        self._run(f"chmod 0750 {quote_argument(self.config_dir)}")
        self._step("prepare_directory", "ok")
        remote = self._remote_archive()
        with tempfile.TemporaryDirectory(prefix="cfp-agent-package-") as temporary:
            local = Path(temporary) / "agent.tar.gz"
            local.write_bytes(self.archive)
            self._step("transfer", "running", {"size": len(self.archive)})
            self.connection.upload_file(local, remote)
        self._step("transfer", "ok")
        self._step("verify_package", "running")
        remote_sum = self._run(f"sha256sum {quote_argument(remote)}", allow_failure=True)
        if remote_sum.exit_status != 0 or digest not in remote_sum.stdout:
            self._run(f"rm -f {quote_argument(remote)}", allow_failure=True)
            raise AgentLifecycleError("agent package checksum mismatch on server")
        self._step("verify_package", "ok", {"sha256": digest})
        self._verify_remote_archive(remote)
        self._step("extract", "running")
        self._run(
            f"tar -xzf {quote_argument(remote)} -C {quote_argument(self.install_dir + '/app')} "
            "--no-same-owner --no-same-permissions"
        )
        self._run(f"rm -f {quote_argument(remote)}", allow_failure=True)
        self._run(f"chown -R {AGENT_USER}:{AGENT_GROUP} {quote_argument(self.install_dir + '/app')}")
        self._step("extract", "ok")
        self._step("runtime", "running")
        # Creating a virtualenv is local but slow on ARM/small hosts (measured
        # 192-266 s, and once over 300 s under load on an emulated aarch64
        # Debian 12), which outlived the default 45 s command budget and
        # aborted an otherwise healthy install.
        self._run(
            f"python3 -m venv --clear {quote_argument(self.install_dir + '/venv')}",
            timeout=480.0,
        )
        self._step("runtime", "ok")
        self._step("config", "running")
        installed_version = self._installed_version()
        config_exists = self._exists(self.config_path)
        # Reuse a user config on a plain re-run; rewrite it for an explicit
        # force, a missing file or a version change (the unit/config must match
        # the code that is now on disk).
        rewrite = force or not config_exists or (installed_version and installed_version != self.version)
        if not rewrite:
            # A kept config may hold the hash of a token from an earlier
            # (possibly interrupted) install.  Keep the file only when the
            # running agent accepts the token this install will use; otherwise
            # the install would report a bogus auth failure while the registry
            # token still worked.
            rewrite = not self._wait_auth(timeout=15.0)
        if rewrite:
            self._write_remote_text(json.dumps(self._config(), indent=2) + "\n", self.config_path, "0640")
            self._run(f"chown root:{AGENT_GROUP} {quote_argument(self.config_path)}")
        owner = self._write_ownership()
        self._step(
            "config",
            "ok",
            {
                "rewritten": rewrite,
                "previous_version": installed_version,
                "version": self.version,
                "owner_server_id": owner.server_id,
            },
        )
        self._step("service", "running")
        self._write_remote_text(self._unit(), f"{self.unit_dir}/{self.service_name}.service", "0644")
        self._run("systemctl daemon-reload")
        self._run(f"systemctl enable --now {quote_argument(self.service_name)}")
        self._run(f"systemctl restart {quote_argument(self.service_name)}")
        service_state = self._diagnose_service()
        self._step("service", "ok", service_state)
        self._step("health", "running")
        health = self._wait_health()
        if not health["ok"]:
            # A unit file is not proof of a running agent: the API must answer.
            diagnostics = self._diagnose_service()
            diagnostics.update(health)
            self._step("health", "failed", diagnostics)
            raise AgentLifecycleError(
                "agent health check failed after install"
                + (f" (systemd: {diagnostics.get('is_active') or 'unknown'})" if diagnostics.get("is_active") else "")
            )
        auth = self._wait_auth_probe()
        if not auth.get("ok"):
            diagnostics = {
                "http_status": auth.get("status"),
                "body": auth.get("body"),
            }
            self._step("auth", "failed", diagnostics)
            raise AgentLifecycleError(
                "agent authentication check failed after install"
                f" (HTTP {auth.get('status') if auth.get('status') else 'no response'})"
            )
        self._step("auth", "ok")
        self._step("health", "ok", health)
        return {
            "status": "running",
            "version": self.version,
            "server_id": self.server_id,
            "install_dir": self.install_dir,
            "service_name": self.service_name,
            "service_state": service_state.get("is_active") or "unknown",
            "health": health["body"],
            "ownership": owner.to_public(),
            "last_operation": "install",
            "updated_at": now_iso(),
        }

    def upgrade(self) -> dict[str, Any]:
        if not self._exists(f"{self.install_dir}/app/agent/main.py"):
            raise AgentLifecycleError("agent is not installed")
        backup = f"{self.install_dir}.previous"
        self._step("upgrade_backup", "running")
        self._run(f"rm -rf {quote_argument(backup)}")
        self._run(f"cp -a {quote_argument(self.install_dir)} {quote_argument(backup)}")
        self._step("upgrade_backup", "ok")
        try:
            state = self.install(force=True)
        except Exception:
            self.rollback()
            raise
        state["last_operation"] = "upgrade"
        return state

    def rollback(self) -> dict[str, Any]:
        backup = f"{self.install_dir}.previous"
        if not self._exists(backup):
            raise AgentLifecycleError("no agent backup is available")
        self._step("rollback", "running")
        self._run(f"systemctl stop {quote_argument(self.service_name)}", allow_failure=True)
        self._run(f"rm -rf {quote_argument(self.install_dir)}")
        self._run(f"mv {quote_argument(backup)} {quote_argument(self.install_dir)}")
        self._run(f"systemctl restart {quote_argument(self.service_name)}")
        health = self._health()
        if not health["ok"]:
            raise AgentLifecycleError("rollback health check failed")
        self._step("rollback", "ok", health)
        return {"status": "running", "last_operation": "rollback", "version": self.version}

    def uninstall(self, *, remove_data: bool = False) -> dict[str, Any]:
        self._step("uninstall", "running")
        self._run(f"systemctl disable --now {quote_argument(self.service_name)}", allow_failure=True)
        self._run(f"rm -f {quote_argument(self.unit_dir + '/' + self.service_name + '.service')}", allow_failure=True)
        self._run("systemctl daemon-reload", allow_failure=True)
        self._run(f"rm -rf {quote_argument(self.install_dir)}", allow_failure=True)
        # The installation is gone, so the host must be claimable again.
        self._run(f"rm -f {quote_argument(OWNER_PATH)}", allow_failure=True)
        if remove_data:
            self._run(f"rm -rf {quote_argument(self.data_dir)}", allow_failure=True)
        self._step("uninstall", "ok", {"data_removed": bool(remove_data)})
        return {"status": "not_installed", "data_removed": bool(remove_data)}


__all__ = ["AgentInstaller", "AGENT_VERSION", "hash_token"]
