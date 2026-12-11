"""Single OS capability layer for Ubuntu/Debian onboarding.

Support is never inferred from a distro name string alone: ``/etc/os-release``
is parsed structurally and combined with architecture, systemd operability,
Python, apt and privileges.  The result is one explicit classification:

``supported`` | ``supported_with_warnings`` | ``unsupported`` | ``unknown``

Only Ubuntu 22.04/24.04 and Debian 12/13 are claimed as supported.  Everything
else is reported as unsupported or unknown *before* the installer changes
anything, with a reason the UI can show.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable

SUPPORTED_OS: dict[tuple[str, str], dict[str, Any]] = {
    ("ubuntu", "22.04"): {"codename": "jammy", "family": "debian", "name": "Ubuntu 22.04 LTS"},
    ("ubuntu", "24.04"): {"codename": "noble", "family": "debian", "name": "Ubuntu 24.04 LTS"},
    ("debian", "12"): {"codename": "bookworm", "family": "debian", "name": "Debian 12 Bookworm"},
    ("debian", "13"): {"codename": "trixie", "family": "debian", "name": "Debian 13 Trixie"},
}

SUPPORTED_ARCH = ("x86_64", "amd64", "aarch64", "arm64")
#: Packages the agent runtime/unit needs on a minimal Ubuntu/Debian image.
AGENT_PACKAGES = ("python3", "python3-venv", "tar", "curl", "ca-certificates")
#: Binaries the installer uses directly (not all are package names).
AGENT_BINARIES = ("systemctl", "python3", "sha256sum", "curl", "useradd", "tar", "gzip")

SUPPORT_STATUSES = ("supported", "supported_with_warnings", "unsupported", "unknown")

_VERSION_RE = re.compile(r"^[0-9]{1,3}(?:\.[0-9]{1,2}){0,2}$")


def normalize_version(value: str) -> str:
    """``22.04.3 LTS`` -> ``22.04``; ``12`` -> ``12``; unparsable -> ``""``."""
    text = (value or "").strip().split()[0] if (value or "").strip() else ""
    if not text or not _VERSION_RE.match(text):
        return ""
    parts = text.split(".")
    if parts[0] in {"22", "24"} and len(parts) >= 2:
        return f"{parts[0]}.{parts[1]}"
    if len(parts) >= 2:
        return f"{parts[0]}.{parts[1]}"
    return parts[0]


def parse_os_release(text: str) -> dict[str, Any]:
    """Parse ``/etc/os-release`` without string matching the whole file."""
    values: dict[str, str] = {}
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
            value = value[1:-1]
        values[key] = value
    return {
        "id": values.get("ID", "").strip().lower(),
        "id_like": tuple(
            item.strip().lower()
            for item in values.get("ID_LIKE", "").split()
            if item.strip()
        ),
        "version_id": values.get("VERSION_ID", "").strip(),
        "codename": (values.get("VERSION_CODENAME") or values.get("UBUNTU_CODENAME") or "").strip().lower(),
        "name": values.get("NAME", "").strip(),
        "pretty_name": values.get("PRETTY_NAME", "").strip(),
    }


def _family(release: dict[str, Any]) -> str:
    identifier = str(release.get("id") or "")
    if identifier in {"ubuntu", "debian"}:
        return identifier
    for candidate in release.get("id_like") or ():
        if candidate == "ubuntu":
            return "ubuntu"
        if candidate == "debian":
            return "debian"
    return ""


@dataclass(frozen=True)
class OsCapabilities:
    status: str
    reason: str
    distro_id: str
    version: str
    codename: str
    pretty_name: str
    family: str
    architecture: str
    systemd_available: bool
    systemd_running: bool
    python: str
    apt_available: bool
    privileged: bool
    missing_packages: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    required_packages: tuple[str, ...] = AGENT_PACKAGES

    @property
    def supported(self) -> bool:
        return self.status in {"supported", "supported_with_warnings"}

    @property
    def blocking_reason(self) -> str:
        return "" if self.supported else self.reason

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "reason": self.reason,
            "distro_id": self.distro_id,
            "version": self.version,
            "codename": self.codename,
            "pretty_name": self.pretty_name,
            "family": self.family,
            "architecture": self.architecture,
            "systemd_available": self.systemd_available,
            "systemd_running": self.systemd_running,
            "python": self.python,
            "apt_available": self.apt_available,
            "privileged": self.privileged,
            "missing_packages": list(self.missing_packages),
            "warnings": list(self.warnings),
            "required_packages": list(self.required_packages),
        }


def classify_os(
    release: dict[str, Any],
    *,
    architecture: str = "",
    systemd_available: bool = False,
    systemd_running: bool = False,
    python: str = "",
    apt_available: bool = False,
    privileged: bool = False,
    installed_packages: Iterable[str] | None = None,
) -> OsCapabilities:
    """Classify one target.  Never guesses support from the OS name alone."""
    distro_id = str(release.get("id") or "")
    version = normalize_version(str(release.get("version_id") or ""))
    codename = str(release.get("codename") or "")
    pretty = str(release.get("pretty_name") or release.get("name") or "")
    family = _family(release)
    arch = (architecture or "").strip()
    missing = (
        tuple(name for name in AGENT_PACKAGES if name not in set(installed_packages or ()))
        if installed_packages is not None
        else ()
    )
    warnings: list[str] = []

    def result(status: str, reason: str, extra_warnings: tuple[str, ...] = ()) -> OsCapabilities:
        return OsCapabilities(
            status=status,
            reason=reason,
            distro_id=distro_id,
            version=version,
            codename=codename,
            pretty_name=pretty,
            family=family,
            architecture=arch,
            systemd_available=systemd_available,
            systemd_running=systemd_running,
            python=python,
            apt_available=apt_available,
            privileged=privileged,
            missing_packages=missing,
            warnings=tuple(list(warnings) + list(extra_warnings)),
            required_packages=AGENT_PACKAGES,
        )

    if not distro_id and not family:
        return result("unknown", "не удалось прочитать /etc/os-release (ID и ID_LIKE отсутствуют)")
    if arch and arch not in SUPPORTED_ARCH:
        return result("unsupported", f"неподдерживаемая архитектура: {arch}")
    if family not in {"ubuntu", "debian"}:
        return result(
            "unsupported",
            f"неподдерживаемый дистрибутив: {pretty or distro_id or 'unknown'}",
        )

    if distro_id not in {"ubuntu", "debian"}:
        # ID_LIKE is only a family hint: a derivative (Mint, Pop!_OS, Kali...)
        # is not claimed as supported without its own matrix entry.
        return result(
            "unsupported",
            f"ID={distro_id or 'missing'} не входит в поддерживаемую матрицу "
            "(Ubuntu 22.04/24.04, Debian 12/13)",
        )
    key = (distro_id, version)
    entry = SUPPORTED_OS.get(key)
    if entry is None:
        return result(
            "unsupported",
            (
                f"неподдерживаемая версия: {pretty or f'{distro_id} {version}'}; "
                "поддерживаются Ubuntu 22.04/24.04 и Debian 12/13"
            ),
        )

    expected_codename = str(entry["codename"])
    if codename and codename != expected_codename:
        # A mismatching codename means the release data disagrees with itself.
        return result(
            "unsupported",
            f"codename {codename} не соответствует {expected_codename} для {entry['name']}",
        )

    missing_binaries = []
    if not systemd_available:
        missing_binaries.append("systemd")
    if not apt_available:
        missing_binaries.append("apt")
    if missing_binaries:
        reason = "не хватает: " + ", ".join(missing_binaries)
        return result("unsupported", reason, (f"{entry['name']}: {reason}",))
    # A unit file is not proof that systemd runs; faking a service install is
    # never acceptable, so a dead PID 1 blocks the target.
    if not systemd_running:
        return result(
            "unsupported",
            "systemd установлен, но PID 1 не отвечает — установка сервиса невозможна",
        )
    python_version = _python_version(python)
    if python and python_version and python_version < (3, 9):
        return result(
            "unsupported",
            f"Python {python_version[0]}.{python_version[1]} слишком старый (нужен 3.9+)",
        )
    if missing:
        warnings.append("через apt будут установлены: " + ", ".join(missing))
    if not python:
        warnings.append("python3 не найден и будет установлен через apt")
    if not privileged:
        # The distro itself is supported; the profile gate refuses to change
        # anything without root/passwordless sudo.
        warnings.append("нет root/passwordless sudo: установка будет отклонена")
    status = "supported_with_warnings" if warnings else "supported"
    return result(status, "", tuple(warnings))


def capabilities_from_report(report: dict[str, Any]) -> OsCapabilities:
    """Build capabilities from a discovery report dict (no extra SSH)."""
    system = report.get("system") or {}
    network = report.get("network") or {}
    components = report.get("installed_components") or []
    packages = {
        str(item.get("package") or "")
        for item in report.get("packages") or []
        if item.get("installed")
    }
    release = {
        "id": system.get("os_id") or _id_from_pretty(system.get("os_name") or ""),
        "id_like": tuple(system.get("os_id_like") or ()),
        "version_id": system.get("os_version") or "",
        "codename": system.get("os_codename") or "",
        "pretty_name": system.get("os_name") or "",
    }
    return classify_os(
        release,
        architecture=system.get("architecture") or "",
        systemd_available=bool(network.get("systemd")),
        systemd_running=bool(network.get("systemd_running")),
        python=str(network.get("python") or ""),
        apt_available=str(network.get("package_manager") or "") == "apt-get",
        privileged=bool(network.get("is_root") or network.get("sudo_available")),
        installed_packages=packages if report.get("packages") is not None else None,
    )


def _python_version(text: str) -> tuple[int, int] | None:
    match = re.search(r"Python\s+([0-9]+)\.([0-9]+)", text or "")
    if not match:
        return None
    return int(match.group(1)), int(match.group(2))


def _id_from_pretty(name: str) -> str:
    text = name.lower()
    if text.startswith("ubuntu"):
        return "ubuntu"
    if text.startswith("debian"):
        return "debian"
    return ""


__all__ = [
    "AGENT_BINARIES",
    "AGENT_PACKAGES",
    "OsCapabilities",
    "SUPPORTED_ARCH",
    "SUPPORTED_OS",
    "SUPPORT_STATUSES",
    "capabilities_from_report",
    "classify_os",
    "normalize_version",
    "parse_os_release",
]
