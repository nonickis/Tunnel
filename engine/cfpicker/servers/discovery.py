"""Read-only server inspection over an already authenticated SSH connection.

Only fixed commands are issued; no user text reaches a shell.  Discovery never
installs, starts, stops or reconfigures anything and never reads secret values
from panel databases.  A component is reported as installed only when a real
unit, executable, installation directory or config file confirms it.
"""

from __future__ import annotations

import re
import ipaddress
from typing import Any

from .os_capabilities import AGENT_PACKAGES, parse_os_release
from .models import (
    InstalledComponent,
    NetworkInfo,
    ServiceInfo,
    ServerInspectionReport,
    SystemInfo,
    now_iso,
)
from .ssh import SSHConnection, SSHResult


class Inspector:
    def __init__(self, connection: SSHConnection) -> None:
        self.connection = connection

    def _run(self, command: str, timeout: float = 15.0) -> SSHResult:
        return self.connection.execute_command(command, timeout=timeout)

    def _text(self, command: str, timeout: float = 15.0) -> str:
        result = self._run(command, timeout)
        return result.stdout.strip() if result.exit_status == 0 else ""

    def _exists(self, path: str) -> bool:
        return self._run(f"test -e {path}").exit_status == 0

    def _service(self, name: str) -> ServiceInfo:
        active = self._text(f"systemctl is-active {name}")
        enabled = self._text(f"systemctl is-enabled {name}") in {"enabled", "static"}
        return ServiceInfo(
            name=name,
            active=active == "active",
            state=active or "unknown",
            enabled=enabled,
        )

    def inspect(self, server_id: str) -> ServerInspectionReport:
        warnings: list[str] = []
        errors: list[str] = []
        # A single failed command only removes that field; the report remains
        # useful and says what could not be read.
        os_release = self._text("cat /etc/os-release")
        parsed = parse_os_release(os_release)
        release = {
            "PRETTY_NAME": parsed["pretty_name"],
            "NAME": parsed["name"],
            "VERSION_ID": parsed["version_id"],
        }
        kernel = self._text("uname -r")
        arch = self._text("uname -m")
        hostname = self._text("hostname")
        uptime = self._text("uptime -p") or self._text("cat /proc/uptime")
        cpu = self._text("nproc")
        load = self._text("cat /proc/loadavg")
        mem = self._parse_mem(self._text("free -b"))
        disk = self._parse_disk(self._text("df -PB1 /"))
        ip = self._parse_ip(self._text("hostname -I"))
        interfaces = self._parse_interfaces(self._text("cat /proc/net/dev"))
        systemd = self._run("command -v systemctl").exit_status == 0
        systemd_version = self._text("systemctl --version") if systemd else ""
        # A unit file is not proof that systemd runs: list-units talks to PID 1.
        systemd_running = systemd and self._run(
            "systemctl list-units --type=target --no-pager --quiet", timeout=8.0
        ).exit_status == 0
        python = self._text("python3 --version")
        docker = self._text("docker --version")
        # Preflight facts; all read-only.  ``sudo -n`` never prompts and never
        # changes anything, it only tells whether passwordless sudo exists.
        uid = self._text("id -u")
        is_root = uid.isdigit() and int(uid) == 0
        sudo_available = self._run("sudo -n true", timeout=10.0).exit_status == 0
        package_manager = next(
            (
                name
                for name in ("apt-get", "dnf", "yum", "zypper", "apk", "pacman")
                if self._run(f"command -v {name}", timeout=8.0).exit_status == 0
            ),
            "",
        )
        packages: list[dict[str, Any]] = []
        if package_manager == "apt-get":
            for name in AGENT_PACKAGES:
                status = self._text(
                    f"dpkg-query -W -f='${{Status}}' {name}", timeout=8.0
                )
                packages.append(
                    {
                        "package": name,
                        "installed": "install ok installed" in status,
                        "status": status[:40],
                    }
                )
        dns = self._run("getent hosts example.com").exit_status == 0
        outbound = self._run(
            "curl -fsS --max-time 4 -o /dev/null https://example.com"
        ).exit_status == 0
        ports = self._parse_ports(self._text("ss -ltn"))
        if not systemd:
            warnings.append("systemd is not available")
        if not python:
            warnings.append("python3 is not available")
        if not dns:
            warnings.append("DNS resolution failed")
        if not outbound:
            warnings.append("outbound HTTPS probe failed")
        components = self._components()
        services: list[ServiceInfo] = []
        for name in ("3x-ui", "x-ui", "xray", "cloudflare-picker-agent", "cf-auto-picker"):
            info = self._service(name)
            if info.state not in {"inactive", "unknown", "failed"} or info.enabled:
                services.append(info)
        agent = next((c for c in components if c.component_id == "cloudflare-picker-agent"), None)
        if agent and agent.installed:
            warnings.append("Auto-Picker agent is installed")
        return ServerInspectionReport(
            server_id=server_id,
            inspected_at=now_iso(),
            system=SystemInfo(
                os_name=release.get("PRETTY_NAME") or release.get("NAME") or "",
                os_version=release.get("VERSION_ID") or "",
                os_id=str(parsed["id"]),
                os_id_like=tuple(parsed["id_like"]),
                os_codename=str(parsed["codename"]),
                architecture=arch,
                kernel=kernel,
                hostname=hostname,
                uptime=uptime,
                cpu_count=int(cpu) if cpu.isdigit() else None,
                cpu_load=load,
                memory_total=mem.get("total"),
                memory_free=mem.get("free"),
                disk_total=disk.get("total"),
                disk_free=disk.get("free"),
                public_ip=ip,
            ),
            network=NetworkInfo(
                dns_ok=dns,
                outbound_https_ok=outbound,
                interfaces=tuple(interfaces),
                open_local_ports=tuple(ports),
                systemd=systemd,
                systemd_version=systemd_version,
                systemd_running=systemd_running,
                python=python,
                docker=docker,
                is_root=is_root,
                sudo_available=sudo_available,
                package_manager=package_manager,
            ),
            installed_components=tuple(components),
            services=tuple(services),
            packages=tuple(packages),
            warnings=tuple(warnings),
            errors=tuple(errors),
        )

    def _components(self) -> list[InstalledComponent]:
        result: list[InstalledComponent] = []
        # Real evidence only: unit, install dir, executable or config.
        xui_unit = self._exists("/etc/systemd/system/3x-ui.service") or self._exists(
            "/etc/systemd/system/x-ui.service"
        )
        xui_dir = self._exists("/usr/local/x-ui")
        xui_db = self._exists("/etc/x-ui/x-ui.db")
        xui_bin = self._exists("/usr/local/x-ui/x-ui")
        result.append(
            InstalledComponent(
                "3x-ui",
                installed=bool(xui_unit or xui_dir or xui_db or xui_bin),
                evidence=", ".join(
                    item
                    for item, present in (
                        ("systemd unit", xui_unit),
                        ("/usr/local/x-ui", xui_dir),
                        ("x-ui.db", xui_db),
                        ("x-ui executable", xui_bin),
                    )
                    if present
                ),
                path="/usr/local/x-ui" if xui_dir else "",
                api_available=self._exists("/etc/x-ui/x-ui.db"),
            )
        )
        xray = self._text("command -v xray")
        xray_dir = self._exists("/usr/local/x-ui/bin")
        result.append(
            InstalledComponent(
                "xray",
                installed=bool(xray or xray_dir),
                evidence="executable" if xray else ("/usr/local/x-ui/bin" if xray_dir else ""),
                path=xray or ("/usr/local/x-ui/bin" if xray_dir else ""),
            )
        )
        picker_unit = self._exists(
            "/etc/systemd/system/cloudflare-picker-agent.service"
        )
        picker_dir = self._exists("/opt/cloudflare-picker-agent")
        picker_cfg = self._exists("/etc/cloudflare-picker-agent/config.json")
        picker_bin = self._exists("/opt/cloudflare-picker-agent/agent.py") or self._exists(
            "/opt/cloudflare-picker-agent/app/agent/main.py"
        )
        result.append(
            InstalledComponent(
                "cloudflare-picker-agent",
                installed=bool(picker_unit or picker_dir or picker_cfg or picker_bin),
                evidence=", ".join(
                    item
                    for item, present in (
                        ("systemd unit", picker_unit),
                        ("/opt/cloudflare-picker-agent", picker_dir),
                        ("config", picker_cfg),
                        ("agent executable", picker_bin),
                    )
                    if present
                ),
                path="/opt/cloudflare-picker-agent" if picker_dir else "",
                api_available=picker_cfg,
            )
        )
        autopicker_unit = self._exists("/etc/systemd/system/cf-auto-picker.service")
        autopicker_dir = self._exists("/opt/cf-auto-picker")
        autopicker_version = (
            self._text("cat /opt/cf-auto-picker/VERSION") if autopicker_dir else ""
        )
        result.append(
            InstalledComponent(
                "cf-auto-picker",
                installed=bool(autopicker_unit or autopicker_dir),
                evidence=", ".join(
                    item
                    for item, present in (
                        ("systemd unit", autopicker_unit),
                        ("/opt/cf-auto-picker", autopicker_dir),
                    )
                    if present
                ),
                version=autopicker_version.strip()[:32],
                path="/opt/cf-auto-picker" if autopicker_dir else "",
                api_available=autopicker_unit,
            )
        )
        tunnel = self._text("command -v cloudflared")
        result.append(
            InstalledComponent(
                "cloudflare-tunnel",
                installed=bool(tunnel),
                evidence="executable" if tunnel else "",
                path=tunnel,
            )
        )
        amnezia = self._exists("/opt/amnezia")
        result.append(
            InstalledComponent(
                "amnezia",
                installed=amnezia,
                evidence="/opt/amnezia" if amnezia else "",
                path="/opt/amnezia" if amnezia else "",
            )
        )
        return result

    @staticmethod
    def _parse_mem(text: str) -> dict[str, int | None]:
        for line in text.splitlines():
            if line.strip().lower().startswith("mem:"):
                parts = line.split()
                if len(parts) >= 4:
                    try:
                        return {"total": int(parts[1]), "free": int(parts[3])}
                    except ValueError:
                        break
        return {"total": None, "free": None}

    @staticmethod
    def _parse_disk(text: str) -> dict[str, int | None]:
        lines = text.splitlines()
        if len(lines) >= 2:
            parts = lines[1].split()
            if len(parts) >= 4:
                try:
                    return {"total": int(parts[1]), "free": int(parts[3])}
                except ValueError:
                    pass
        return {"total": None, "free": None}

    @staticmethod
    def _parse_ip(text: str) -> str:
        for token in text.split():
            if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", token):
                try:
                    address = ipaddress.ip_address(token)
                except ValueError:
                    continue
                if address.is_global:
                    return token
        return ""

    @staticmethod
    def _parse_interfaces(text: str) -> list[str]:
        result = []
        for line in text.splitlines():
            if ":" in line:
                name = line.split(":", 1)[0].strip()
                if name and name != "Inter-|":
                    result.append(name)
        return result

    @staticmethod
    def _parse_ports(text: str) -> list[int]:
        ports = []
        for line in text.splitlines():
            fields = line.split()
            if len(fields) >= 4 and fields[0] in {"LISTEN", "LISTENING"}:
                match = re.search(r":(\d+)$", fields[3])
                if match:
                    ports.append(int(match.group(1)))
        return sorted(set(ports))


__all__ = ["Inspector"]
