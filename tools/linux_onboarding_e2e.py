#!/usr/bin/env python3
"""Reproducible Ubuntu/Debian onboarding runner (never used by the application).

Two modes, one code path for capabilities:

* ``--local``  — run on the target itself; checks OS classification, systemd,
  Python, apt, packages, privileges and disk.  With ``--sandbox-test`` it also
  runs the real unprivileged installer integration tests (Linux only).
* remote (default) — connect to a disposable test VPS over the production SSH
  transport, preflight it, classify the OS and then run onboarding.

Safety: remote mode requires ``--i-own-this-test-vps``, never defaults to a
production host, keeps host-key verification on, reads secrets only from files
or environment variables and prints no secrets.  It refuses unsupported targets
before any change.

Exit codes: 0 ok, 1 onboarding failed, 2 usage/refused, 3 host-key issue,
4 unsupported OS, 5 missing dependencies, 6 systemd missing/not running,
7 sandbox tests failed.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "engine"))

from cfpicker.servers.os_capabilities import (  # noqa: E402
    AGENT_BINARIES,
    AGENT_PACKAGES,
    OsCapabilities,
    classify_os,
    parse_os_release,
)

EXIT_OK = 0
EXIT_ONBOARDING = 1
EXIT_USAGE = 2
EXIT_HOST_KEY = 3
EXIT_UNSUPPORTED = 4
EXIT_DEPENDENCIES = 5
EXIT_SYSTEMD = 6
EXIT_SANDBOX = 7

PACKAGE_BINARIES = {
    "python3": "python3",
    "python3-venv": "python3",
    "tar": "tar",
    "curl": "curl",
    "ca-certificates": None,
}


def _run(command: list[str], timeout: float = 20.0) -> tuple[str, int]:
    try:
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=timeout, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return "", 127
    return (result.stdout or "").strip(), result.returncode


def _sh(command: str) -> tuple[str, int]:
    return _run(["sh", "-c", command])


def local_facts() -> dict[str, object]:
    release_text = ""
    try:
        release_text = Path("/etc/os-release").read_text(encoding="utf-8")
    except OSError:
        release_text = ""
    release = parse_os_release(release_text)
    arch, _ = _run(["uname", "-m"])
    systemd = shutil.which("systemctl") is not None
    systemd_version = ""
    systemd_running = False
    if systemd:
        systemd_version, _ = _run(["systemctl", "--version"])
        systemd_version = systemd_version.splitlines()[0] if systemd_version else ""
        _, status = _run(
            ["systemctl", "list-units", "--type=target", "--no-pager", "--quiet"]
        )
        systemd_running = status == 0
    python, _ = _run(["python3", "--version"])
    if not python and shutil.which("python3"):
        python = "available"
    apt = shutil.which("apt-get") is not None
    privileged = os.geteuid() == 0 if hasattr(os, "geteuid") else False
    if not privileged:
        _, status = _run(["sudo", "-n", "true"], timeout=10.0)
        privileged = status == 0
    packages: dict[str, bool | None] = {}
    if apt:
        for name in AGENT_PACKAGES:
            if shutil.which("dpkg-query") is None:
                packages[name] = None
                continue
            out, status = _run(
                ["dpkg-query", "-W", "-f=${Status}", name], timeout=15.0
            )
            packages[name] = (
                "install ok installed" in out if out else (False if status != 0 else None)
            )
    installed = [name for name, state in packages.items() if state is True]
    installed_known = bool(packages) and all(
        state is not None for state in packages.values()
    )
    missing_binaries = [
        binary for binary in AGENT_BINARIES if shutil.which(binary) is None
    ]
    return {
        "release": {**release, "id_like": list(release["id_like"])},
        "release_text": release_text,
        "arch": arch,
        "systemd": systemd,
        "systemd_version": systemd_version,
        "systemd_running": systemd_running,
        "python": python,
        "apt": apt,
        "privileged": privileged,
        "packages": packages,
        "installed_known": installed_known,
        "installed": installed,
        "missing_binaries": missing_binaries,
        "disk_free": shutil.disk_usage("/").free,
        "hostname": platform.node(),
    }


def capabilities_for_local(
    facts: dict[str, object], *, assume_systemd: bool = False
) -> OsCapabilities:
    systemd_available = bool(facts["systemd"]) or assume_systemd
    systemd_running = bool(facts["systemd_running"]) or assume_systemd
    return classify_os(
        {
            "id": facts["release"]["id"],
            "id_like": tuple(facts["release"]["id_like"]),
            "version_id": facts["release"]["version_id"],
            "codename": facts["release"]["codename"],
            "pretty_name": facts["release"]["pretty_name"],
        },
        architecture=str(facts["arch"]),
        systemd_available=systemd_available,
        systemd_running=systemd_running,
        python=str(facts["python"]),
        apt_available=bool(facts["apt"]),
        privileged=bool(facts["privileged"]),
        installed_packages=list(facts["installed"]) if facts["installed_known"] else None,
    )


def local_mode(args: argparse.Namespace) -> int:
    if os.name == "nt":
        print("local mode requires Linux (use remote mode from Windows)", file=sys.stderr)
        return EXIT_UNSUPPORTED
    facts = local_facts()
    # A container has no PID 1 systemd.  --allow-no-systemd lets CI verify OS,
    # apt and installer-sandbox compatibility while clearly skipping (never
    # faking) the systemd lifecycle.
    assume_systemd = bool(args.allow_no_systemd) and not facts["systemd_running"]
    capabilities = capabilities_for_local(facts, assume_systemd=assume_systemd)
    skipped: list[str] = []
    skipped.append("real SSH: not used in local mode")
    skipped.append("Agent API: covered by tests/integration on Linux")
    if not facts["systemd_running"]:
        skipped.append(
            "systemd lifecycle: PID 1 is not systemd here (container/chroot); "
            "run on a VM for a real unit test"
        )
    payload = {
        "mode": "local",
        "hostname": facts["hostname"],
        "capabilities": capabilities.to_dict(),
        "facts": {
            "systemd_version": facts["systemd_version"],
            "systemd_running": facts["systemd_running"],
            "python": facts["python"],
            "apt": facts["apt"],
            "privileged": facts["privileged"],
            "packages": facts["packages"],
            "missing_binaries": facts["missing_binaries"],
            "disk_free": facts["disk_free"],
        },
        "skipped": skipped,
    }
    print(json.dumps(payload, ensure_ascii=False, indent=2))

    expected = args.expect_version
    if expected and capabilities.version != expected:
        print(
            f"expected {args.expect_os or ''} {expected}, found "
            f"{capabilities.distro_id} {capabilities.version}",
            file=sys.stderr,
        )
        return EXIT_UNSUPPORTED
    if expected and args.expect_os and capabilities.distro_id != args.expect_os:
        print(
            f"expected distro {args.expect_os}, found {capabilities.distro_id}",
            file=sys.stderr,
        )
        return EXIT_UNSUPPORTED
    if capabilities.status in {"unsupported", "unknown"}:
        print(f"UNSUPPORTED: {capabilities.reason}", file=sys.stderr)
        return EXIT_UNSUPPORTED
    if facts["missing_binaries"]:
        print(
            "MISSING BINARIES: " + ", ".join(facts["missing_binaries"]),
            file=sys.stderr,
        )
        return EXIT_DEPENDENCIES
    if not facts["systemd_running"]:
        if args.require_systemd:
            print("systemd is not running (PID 1)", file=sys.stderr)
            return EXIT_SYSTEMD
        print(
            "SKIPPED: systemd unit lifecycle (PID 1 is not systemd in this environment)",
            file=sys.stderr,
        )
    if args.sandbox_test:
        command = [
            sys.executable,
            "-m",
            "pytest",
            "tests/integration/test_installer_linux.py",
            "-o",
            'addopts=',
            "-q",
            "-rs",
        ]
        result = subprocess.run(command, cwd=Path(__file__).resolve().parents[1])
        if result.returncode != 0:
            print("sandbox installer tests failed", file=sys.stderr)
            return EXIT_SANDBOX
    return EXIT_OK


# --------------------------------------------------------------------------- remote


def _read_secret(path: str) -> str:
    return Path(path).expanduser().read_text(encoding="utf-8").strip()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--local", action="store_true", help="run on this Linux host")
    parser.add_argument("--host", default="")
    parser.add_argument("--port", type=int, default=22)
    parser.add_argument("--user", default="root")
    parser.add_argument("--password-file", default=os.environ.get("CFP_TEST_SSH_PASSWORD_FILE", ""))
    parser.add_argument("--key-file", default=os.environ.get("CFP_TEST_SSH_KEY_FILE", ""))
    parser.add_argument("--passphrase-file", default="")
    parser.add_argument("--profile", default="", help="full, agent-only, xui-existing, ...")
    parser.add_argument("--preflight-only", action="store_true")
    parser.add_argument("--known-hosts", default="", help="known_hosts.json (pin verified out of band)")
    parser.add_argument("--state-dir", default="", help="registry dir (default: temp)")
    parser.add_argument("--expect-version", default="", help="local mode: 22.04|24.04|12|13")
    parser.add_argument("--expect-os", default="", help="local mode: ubuntu|debian")
    parser.add_argument("--require-systemd", action="store_true")
    parser.add_argument(
        "--allow-no-systemd",
        action="store_true",
        help="container only: classify OS but print SKIPPED for systemd",
    )
    parser.add_argument("--sandbox-test", action="store_true")
    parser.add_argument(
        "--i-own-this-test-vps",
        action="store_true",
        help="required for remote mode: the target is disposable",
    )
    return parser


def remote_mode(args: argparse.Namespace) -> int:
    if not args.host:
        print("remote mode requires --host", file=sys.stderr)
        return EXIT_USAGE
    if not args.i_own_this_test_vps:
        print(
            "Refusing to run: this script installs components on a real host.\n"
            "Pass --i-own-this-test-vps only for a disposable test VPS.",
            file=sys.stderr,
        )
        return EXIT_USAGE
    if not args.password_file and not args.key_file:
        print("Provide --password-file or --key-file (never on the command line).", file=sys.stderr)
        return EXIT_USAGE

    from cfpicker.servers.connection import SSHCredentials
    from cfpicker.servers.errors import HostKeyChanged, HostKeyUnknown
    from cfpicker.servers.registry import ServerRegistry
    from cfpicker.servers.service import ServerService
    from cfpicker.servers.ssh import KnownHostsStore, ParamikoSSHTransport

    if args.password_file:
        credentials = SSHCredentials(password=_read_secret(args.password_file))
        auth_method = "password"
    else:
        credentials = SSHCredentials(
            private_key=_read_secret(args.key_file),
            passphrase=_read_secret(args.passphrase_file) if args.passphrase_file else "",
        )
        auth_method = "private_key"

    root = Path(args.state_dir).expanduser() if args.state_dir else Path(tempfile.mkdtemp(prefix="cfp-e2e-"))
    registry = ServerRegistry(root / "servers")
    known_hosts = None
    if args.known_hosts:
        known_hosts = KnownHostsStore(Path(args.known_hosts).expanduser())
    service = ServerService(registry, transport_factory=ParamikoSSHTransport)
    record = service.add(
        f"e2e {args.host}", args.host, args.port, args.user, auth_method, credentials
    )
    if known_hosts is not None:
        # The service keeps host keys in its own per-server store; a pinned
        # fingerprint must be copied there, otherwise every run reports
        # HOST KEY UNKNOWN and pinning never takes effect.
        pinned = known_hosts.get(args.host, args.port)
        if pinned is None:
            print(
                f"Refusing: {args.known_hosts} has no pinned key for "
                f"{args.host}:{args.port}.\n"
                "Get the SHA-256 fingerprint out of band, add it and rerun.",
                file=sys.stderr,
            )
            service.close()
            return EXIT_HOST_KEY
        KnownHostsStore(registry.server_dir(record.server_id) / "known_hosts.json").trust(
            pinned
        )
    try:
        try:
            result = service.preflight(record.server_id, trust_new=known_hosts is None)
        except HostKeyUnknown as exc:
            print(f"HOST KEY UNKNOWN: {exc.fingerprint}")
            print("Verify it out of band, pin it in --known-hosts and rerun.")
            return EXIT_HOST_KEY
        except HostKeyChanged as exc:
            print(f"HOST KEY CHANGED: expected {exc.expected}, got {exc.actual}")
            print("Do not continue until the change is explained.")
            return EXIT_HOST_KEY

        print("PREFLIGHT:", json.dumps(result, ensure_ascii=False, indent=2))
        support = next(
            (item for item in result.get("checks") or [] if item.get("check_id") == "os_support"),
            None,
        )
        if support is not None and support.get("status") == "failed":
            print(f"UNSUPPORTED TARGET: {support.get('message')}", file=sys.stderr)
            return EXIT_UNSUPPORTED
        if result.get("blocking") or args.preflight_only:
            return EXIT_ONBOARDING if result.get("blocking") else EXIT_OK

        operation = service.run_onboarding(record.server_id, args.profile or "", trust_new=False)
        state = service.onboarding_state(record.server_id)
        report = service.onboarding_report(record.server_id)
        print("OPERATION:", operation.status, operation.safe_error_message or "")
        print("STATE:", state.get("status"))
        print("REPORT:", json.dumps(report, ensure_ascii=False, indent=2))
        return EXIT_OK if state.get("status") in {"success", "warning"} else EXIT_ONBOARDING
    finally:
        service.close()


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.local:
        return local_mode(args)
    return remote_mode(args)


if __name__ == "__main__":
    raise SystemExit(main())
