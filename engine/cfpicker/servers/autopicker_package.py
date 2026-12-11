"""Safe foundation for installing CF Auto-Picker Server from the Admin App.

This module deliberately does **not** install anything on its own.  It builds
the release archive, probes a VPS read-only and produces a reviewed plan:

    plan = AutoPickerInstaller(connection).plan()
    if plan.blocked_reason: ...
    AutoPickerInstaller(connection).install(confirm=True)

Guards that matter for production:

* a probe only runs read-only commands (``cat``, ``uname``, ``command -v``,
  ``test -d``, ``systemctl is-active``);
* an existing installation at the target directory blocks the plan - the Admin
  App must never overwrite a running Auto-Picker by accident;
* ``install`` refuses to run without ``confirm=True`` and re-checks the probe
  immediately before uploading;
* no PATH modification, no ``eval``, every argument is quoted.
"""

from __future__ import annotations

import hashlib
import io
import shlex
import tarfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

AUTOPICKER_DIRNAME = "cf-auto-picker-server"
DEFAULT_APP_DIR = "/opt/cf-auto-picker"
DEFAULT_SERVICE = "cf-auto-picker"
REMOTE_WORK_DIR = "/tmp/cf-auto-picker-install"

RUNTIME_SUFFIXES = {
    ".py", ".sql", ".sh", ".md", ".txt", ".in", ".conf", ".yml", ".example",
}
# Tests are shipped with the repository, not with the installer archive: they
# contain the owner's hostname and address as compatibility fixtures.
EXCLUDED_PARTS = {"__pycache__", "source-snapshot", ".pytest_cache", "dist", "tests"}
EXCLUDED_NAMES = {".env", "data.sqlite3"}


def autopicker_source_root() -> Path:
    return Path(__file__).resolve().parents[3] / AUTOPICKER_DIRNAME


def autopicker_version(root: Path | None = None) -> str:
    source = Path(root) if root else autopicker_source_root()
    version_file = source / "VERSION"
    if version_file.is_file():
        return version_file.read_text(encoding="utf-8").strip()
    return "0.0.0"


def build_autopicker_archive(
    source: Path | None = None, *, version: str | None = None
) -> bytes:
    """Return the release tarball as bytes (no database, no secrets)."""
    root = Path(source) if source else autopicker_source_root()
    if not root.is_dir():
        raise FileNotFoundError(f"cf-auto-picker-server directory not found: {root}")
    version = version or autopicker_version(root)
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            relative = path.relative_to(root)
            if any(part in EXCLUDED_PARTS for part in relative.parts):
                continue
            if path.name in EXCLUDED_NAMES:
                continue
            if path.suffix not in RUNTIME_SUFFIXES and path.name != "VERSION":
                continue
            data = path.read_bytes()
            info = tarfile.TarInfo(f"{AUTOPICKER_DIRNAME}/{relative.as_posix()}")
            info.size = len(data)
            info.mode = 0o755 if path.suffix == ".sh" else 0o644
            info.mtime = 0
            archive.addfile(info, io.BytesIO(data))
        marker = (version + "\n").encode("ascii")
        info = tarfile.TarInfo(f"{AUTOPICKER_DIRNAME}/VERSION")
        info.size = len(marker)
        info.mode = 0o644
        info.mtime = 0
        archive.addfile(info, io.BytesIO(marker))
    return buffer.getvalue()


def autopicker_archive_info(data: bytes, *, version: str | None = None) -> dict[str, Any]:
    version = version or autopicker_version()
    return {
        "product": AUTOPICKER_DIRNAME,
        "version": version,
        "filename": f"{AUTOPICKER_DIRNAME}-{version}.tar.gz",
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
    }


# --------------------------------------------------------------------- probing
@dataclass(frozen=True)
class TargetFacts:
    os_id: str
    version_id: str
    arch: str
    has_systemd: bool
    has_python: bool
    existing_install: bool
    service_active: bool
    is_root: bool

    @property
    def supported(self) -> bool:
        return self.has_systemd and self.has_python and self.arch in {
            "x86_64", "amd64", "aarch64", "arm64", "armv7l",
        }


@dataclass(frozen=True)
class InstallStep:
    title: str
    command: str


@dataclass(frozen=True)
class InstallPlan:
    facts: TargetFacts
    steps: tuple[InstallStep, ...]
    blocked_reason: str | None = None

    @property
    def executable(self) -> bool:
        return self.blocked_reason is None


@dataclass(frozen=True)
class InstallOutcome:
    status: str
    version: str
    sha256: str
    steps: tuple[dict[str, Any], ...]
    detail: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "version": self.version,
            "sha256": self.sha256,
            "steps": list(self.steps),
            "detail": self.detail,
        }


PROBE_SCRIPT = r"""
set -u
printf 'OS_ID=%s\n' "$( . /etc/os-release 2>/dev/null; printf '%s' "${ID:-unknown}" )"
printf 'OS_VERSION=%s\n' "$( . /etc/os-release 2>/dev/null; printf '%s' "${VERSION_ID:-unknown}" )"
printf 'ARCH=%s\n' "$(uname -m)"
printf 'SYSTEMD=%s\n' "$(command -v systemctl >/dev/null 2>&1 && printf yes || printf no)"
printf 'PYTHON=%s\n' "$(command -v python3 >/dev/null 2>&1 && printf yes || printf no)"
printf 'ROOT=%s\n' "$(id -u)"
printf 'EXISTING=%s\n' "$( [ -d __APP_DIR__ ] && printf yes || printf no )"
printf 'SERVICE=%s\n' "$(command -v systemctl >/dev/null 2>&1 && systemctl is-active __SERVICE__ 2>/dev/null || printf unknown)"
"""


def parse_probe(stdout: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in stdout.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    return values


class AutoPickerInstaller:
    """Plans and (with explicit confirmation) installs the server over SSH."""

    def __init__(
        self,
        connection: Any,
        archive: bytes | None = None,
        *,
        version: str | None = None,
        app_dir: str = DEFAULT_APP_DIR,
        service: str = DEFAULT_SERVICE,
        remote_dir: str = REMOTE_WORK_DIR,
        source: Path | None = None,
    ) -> None:
        self.connection = connection
        self.app_dir = app_dir
        self.service = service
        self.remote_dir = remote_dir
        self.source = source
        self.version = version or autopicker_version(source)
        self.archive = archive if archive is not None else build_autopicker_archive(source, version=self.version)
        self.info = autopicker_archive_info(self.archive, version=self.version)

    # ---------------------------------------------------------------- probing
    def probe(self) -> TargetFacts:
        script = (
            PROBE_SCRIPT.replace("__APP_DIR__", self.app_dir)
            .replace("__SERVICE__", self.service)
        )
        result = self.connection.execute_command(script)
        values = parse_probe(result.stdout)
        return TargetFacts(
            os_id=values.get("OS_ID", "unknown"),
            version_id=values.get("OS_VERSION", "unknown"),
            arch=values.get("ARCH", "unknown"),
            has_systemd=values.get("SYSTEMD") == "yes",
            has_python=values.get("PYTHON") == "yes",
            existing_install=values.get("EXISTING") == "yes",
            service_active=values.get("SERVICE") == "active",
            is_root=values.get("ROOT", "1") == "0",
        )

    # ------------------------------------------------------------------- plan
    def plan(self) -> InstallPlan:
        facts = self.probe()
        prefix = "" if facts.is_root else "sudo -n "
        remote = shlex.quote(self.remote_dir)
        filename = shlex.quote(str(self.info["filename"]))
        steps = (
            InstallStep(
                "create staging directory",
                f"mkdir -p {remote} && rm -f {remote}/{filename}",
            ),
            InstallStep(
                "upload archive",
                f"# sftp put -> {self.remote_dir}/{self.info['filename']} "
                f"(sha256 {self.info['sha256']})",
            ),
            InstallStep(
                "verify checksum",
                f"cd {remote} && sha256sum -c - <<'EOF'\n"
                f"{self.info['sha256']}  {self.info['filename']}\nEOF",
            ),
            InstallStep(
                "extract",
                f"cd {remote} && tar -xzf {filename}",
            ),
            InstallStep(
                "run installer",
                f"cd {remote}/{AUTOPICKER_DIRNAME} && {prefix}./install.sh",
            ),
            InstallStep(
                "verify service",
                f"{prefix}systemctl is-active {shlex.quote(self.service)}",
            ),
        )

        reason = None
        if facts.existing_install:
            reason = (
                f"{self.app_dir} already exists on the target: refusing to install "
                "over an existing Auto-Picker instance"
            )
        elif not facts.has_systemd:
            reason = "systemd is not available on the target"
        elif not facts.has_python:
            reason = "python3 is not installed on the target"
        elif not facts.supported:
            reason = f"unsupported architecture: {facts.arch}"
        return InstallPlan(facts=facts, steps=steps, blocked_reason=reason)

    # ---------------------------------------------------------------- execute
    def install(self, *, confirm: bool = False) -> InstallOutcome:
        if not confirm:
            raise PermissionError("installation requires confirm=True")
        plan = self.plan()
        if not plan.executable:
            raise RuntimeError(plan.blocked_reason or "installation is blocked")

        executed: list[dict[str, Any]] = []
        remote_archive = f"{self.remote_dir}/{self.info['filename']}"
        cleanup = f"rm -rf {shlex.quote(self.remote_dir)}"
        local_copy = None
        try:
            self._run(plan.steps[0], executed)
            local_copy = self._stage_archive()
            self.connection.upload_file(local_copy, remote_archive)
            executed.append({"title": "upload archive", "exit_status": 0})
            for step in plan.steps[2:]:
                self._run(step, executed)
        finally:
            if local_copy is not None:
                try:
                    Path(local_copy).unlink()
                except OSError:
                    pass
            self.connection.execute_command(cleanup)

        healthy = all(entry["exit_status"] == 0 for entry in executed)
        return InstallOutcome(
            status="installed" if healthy else "failed",
            version=self.version,
            sha256=str(self.info["sha256"]),
            steps=tuple(executed),
            detail="" if healthy else "one or more steps failed",
        )

    def _stage_archive(self) -> str:
        import tempfile

        handle = tempfile.NamedTemporaryFile(
            prefix="cfp-release-", suffix=".tar.gz", delete=False
        )
        with handle:
            handle.write(self.archive)
        return handle.name

    def _run(self, step: InstallStep, executed: list[dict[str, Any]]) -> None:
        result = self.connection.execute_command(step.command)
        executed.append(
            {"title": step.title, "exit_status": result.exit_status,
             "stderr": (result.stderr or "")[:200]}
        )


def render_plan(plan: InstallPlan) -> Iterable[str]:
    yield f"target: {plan.facts.os_id} {plan.facts.version_id} ({plan.facts.arch})"
    yield f"systemd: {plan.facts.has_systemd}, python3: {plan.facts.has_python}"
    if plan.blocked_reason:
        yield f"BLOCKED: {plan.blocked_reason}"
        return
    for index, step in enumerate(plan.steps, start=1):
        yield f"{index}. {step.title}: {step.command}"


__all__ = [
    "AUTOPICKER_DIRNAME",
    "AutoPickerInstaller",
    "InstallOutcome",
    "InstallPlan",
    "InstallStep",
    "TargetFacts",
    "autopicker_archive_info",
    "autopicker_version",
    "build_autopicker_archive",
    "parse_probe",
    "render_plan",
]
