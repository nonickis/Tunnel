#!/usr/bin/env python3
"""Produce a read-only audit copy of the live CF Auto-Picker source.

Run on the VPS as root, normally through ``tools/audit-export.sh``::

    sudo sh audit-export.sh

Properties enforced here (covered by ``tests/test_audit_export.py`` and by
``--self-test``, which needs no root):

* **read-only.**  The source directory is fingerprinted before and after the
  export and the export fails if anything in it changed.  Nothing is ever
  opened for writing inside the source directory.
* **allowlist.**  Only top-level ``*.py`` sources, four named data files
  (``requirements.txt``, ``cloudflare_ipv4.txt``, ``VERSION``,
  ``pyproject.toml``), top-level ``*.json``/``*.yml``/``*.yaml``/``*.toml``
  configuration, the systemd unit and the DDL of the live database.
* **no secrets.**  Every candidate is scanned *before* anything is copied.
  Credential material (private keys, password/token/pepper assignments, bearer
  tokens, JWTs, URLs with credentials, ``CFP_* =`` lines) stops the export and
  prints only ``file:line`` and the rule name — never the value.  UUID literals
  and long encoded blobs are printed as warnings for the administrator.
* **no database contents.**  Only ``CREATE`` statements are read, with
  ``mode=ro&immutable=1`` so SQLite cannot create a ``-wal``/``-shm`` file next
  to the live database.
* **repeatable.**  Every run gets its own timestamped directory; an existing
  destination is refused, never overwritten.  ``--stamp`` reproduces a name.

Exit codes: 0 ok, 1 usage/environment, 2 source missing, 3 secret or symlink,
4 destination exists, 5 source changed during the export, 6 cannot write the
copy (permissions, disk space).
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import sqlite3
import sys
import tarfile
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

MAX_HASH_BYTES = 8 * 1024 * 1024

DATA_FILES = ("requirements.txt", "cloudflare_ipv4.txt", "VERSION", "pyproject.toml")
DATA_SUFFIXES = (".json", ".yml", ".yaml", ".toml")

#: never copied, whatever the allowlist says
DENY_SUFFIXES = (
    ".env",
    ".pem",
    ".key",
    ".crt",
    ".cer",
    ".p12",
    ".pfx",
    ".sqlite3",
    ".sqlite",
    ".db",
    "-wal",
    "-shm",
    ".bak",
    ".backup",
    ".orig",
    ".rej",
    ".log",
    ".pyc",
    ".tar",
    ".gz",
    ".tgz",
    ".zip",
    ".xz",
    ".bz2",
    ".7z",
    ".sql",
)
DENY_NAME_PARTS = ("secret", "credential", "password", "token", "id_rsa", "id_ed25519")

SKIP_PY = {"__init__.py"}


# --------------------------------------------------------------------- scanning
@dataclass(frozen=True)
class Finding:
    line: int
    rule: str
    severity: str  # "block" | "warn"


_LITERAL = r"(?:\"[^\"]{8,}\"|'[^']{8,}'|[A-Za-z0-9_\-+/=]{12,})"

SECRET_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "private-key",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
        "block",
    ),
    (
        # a public certificate is not a secret, but an embedded one usually means
        # the neighbouring key is nearby: report it, never block the export
        "certificate",
        re.compile(r"-----BEGIN (?:[A-Z0-9 ]*)?CERTIFICATE-----"),
        "warn",
    ),
    (
        "credential-assignment",
        re.compile(
            # the key may itself be quoted (JSON/TOML/YAML): "password": "x"
            r"(?i)[\"']?\b(?:pass(?:word|wd)?|pwd|secret|api[_-]?key|apikey|pepper|"
            r"credentials?|access[_-]?token|refresh[_-]?token|auth[_-]?token|"
            r"admin[_-]?token|bearer[_-]?token)\b[\"']?\s*[:=]\s*" + _LITERAL
        ),
        "block",
    ),
    (
        "token-assignment",
        re.compile(r"(?i)\"?\btoken\b\"?\s*[:=]\s*" + _LITERAL),
        "block",
    ),
    (
        "bearer-token",
        re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-+/=]{20,}"),
        "block",
    ),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\."), "block"),
    (
        "url-credentials",
        re.compile(r"\b[a-z][a-z0-9+.-]*://[^/\s:@]{2,}:[^/\s@]{2,}@"),
        "block",
    ),
    (
        "env-line",
        re.compile(r"^\s*(?:export\s+)?CFP_[A-Z0-9_]+\s*=\s*\S+"),
        "block",
    ),
    (
        "uuid-literal",
        re.compile(
            r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
            r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
        ),
        "warn",
    ),
    (
        "encoded-blob",
        re.compile(r"[\"'][A-Za-z0-9+/]{60,}={0,2}[\"']"),
        "warn",
    ),
    ("hex-blob", re.compile(r"\b[0-9a-fA-F]{64}\b"), "warn"),
)


def scan_text(text: str) -> list[Finding]:
    """All potential secrets in ``text``; the matched value is never returned."""
    findings: list[Finding] = []
    for number, line in enumerate(text.splitlines(), start=1):
        for rule, pattern, severity in SECRET_RULES:
            if pattern.search(line):
                findings.append(Finding(number, rule, severity))
    return findings


def scan_file(path: Path) -> list[Finding]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return scan_text(text)


# ------------------------------------------------------------------ candidates
@dataclass(frozen=True)
class Candidate:
    source: Path
    relative: str  # destination path inside the export


def _denied(name: str) -> bool:
    lowered = name.lower()
    if lowered == ".env" or lowered.startswith(".env."):
        return True
    if lowered.endswith(DENY_SUFFIXES):
        return True
    return any(part in lowered for part in DENY_NAME_PARTS)


def collect_candidates(source: Path, unit: Path) -> tuple[list[Candidate], list[str]]:
    """Allowlisted files only, plus the names that were deliberately skipped."""
    candidates: list[Candidate] = []
    skipped: list[str] = []

    for path in sorted(source.iterdir(), key=lambda item: item.name):
        name = path.name
        if path.is_symlink():
            skipped.append(name)
            continue
        if path.is_dir():
            continue
        if not path.is_file():
            continue
        try:
            if path.stat().st_nlink > 1:
                # a hardlink can alias a file outside this tree under an
                # allowlisted name (``ln .env app.py``): never copy one
                skipped.append(f"{name} (hardlink, nlink>1)")
                continue
        except OSError:
            skipped.append(f"{name} (unstatable)")
            continue
        if _denied(name):
            skipped.append(name)
            continue
        if name.endswith(".py"):
            if name in SKIP_PY:
                skipped.append(name)
                continue
            candidates.append(Candidate(path, f"app-dir/{name}"))
            continue
        if name in DATA_FILES:
            candidates.append(Candidate(path, f"app-dir/{name}"))
            continue
        if name.endswith(DATA_SUFFIXES):
            candidates.append(Candidate(path, f"app-dir/{name}"))
            continue
        skipped.append(name)

    if unit.is_file() and not unit.is_symlink() and not _denied(unit.name):
        candidates.append(Candidate(unit, f"systemd/{unit.name}"))
    elif unit.exists():
        skipped.append(str(unit))

    return candidates, skipped


# ----------------------------------------------------------------- integrity
def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def fingerprint(root: Path) -> dict[str, tuple]:
    """Top-level entries of ``root`` with size/mtime and a hash when small."""
    entries: dict[str, tuple] = {}
    try:
        children = sorted(root.iterdir(), key=lambda item: item.name)
    except OSError as exc:
        raise SystemExit(f"error: cannot list {root}: {exc}") from None
    for child in children:
        name = child.name
        try:
            if child.is_symlink():
                entries[name] = ("link", os.readlink(child))
            elif child.is_dir():
                entries[name] = ("dir", child.stat().st_mtime_ns)
            elif child.is_file():
                stat = child.stat()
                if stat.st_size <= MAX_HASH_BYTES:
                    entries[name] = (
                        "file",
                        stat.st_size,
                        stat.st_mtime_ns,
                        sha256_file(child),
                    )
                else:
                    entries[name] = ("file", stat.st_size, stat.st_mtime_ns)
        except OSError:
            entries[name] = ("unreadable",)
    return entries


# --------------------------------------------------------------------- schema
def _journal_state(database: Path) -> str:
    """Describe a WAL/SHM pair next to the live database, if any."""
    parts: list[str] = []
    for suffix, label in (("-wal", "wal"), ("-shm", "shm")):
        side = database.with_name(database.name + suffix)
        try:
            if side.is_file():
                parts.append(f"{label}={side.stat().st_size}B")
        except OSError:
            parts.append(f"{label}=unstatable")
    return ", ".join(parts)


def read_schema(database: Path) -> tuple[str | None, str]:
    """DDL only, opened read-only and immutable; returns (text, note).

    ``immutable=1`` guarantees SQLite cannot create ``-wal``/``-shm`` next to the
    live database, but it also means an existing WAL is ignored.  When a WAL is
    present the note says so, because the DDL may then be older than the last
    committed state.
    """
    if not database.is_file():
        return None, "database not found"
    journal = _journal_state(database)
    try:
        uri = database.resolve().as_uri() + "?mode=ro&immutable=1"
        connection = sqlite3.connect(uri, uri=True, timeout=5)
    except sqlite3.Error as exc:
        return None, f"sqlite refused the read-only open ({exc})"
    try:
        rows = connection.execute(
            "SELECT sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY type, name"
        ).fetchall()
    except sqlite3.Error as exc:
        return None, f"sqlite error ({exc})"
    finally:
        connection.close()
    statements = [str(row[0]).strip() for row in rows if str(row[0]).strip()]
    if not statements:
        return None, f"no DDL visible (the database may need WAL recovery; {journal or 'no wal'})"
    body = ";\n".join(statements) + ";\n"
    note = f"{len(statements)} statement(s)"
    if journal:
        note += (
            f"; {journal} present, read with immutable=1 (the DDL may be older"
            " than the committed state; check the WAL yourself if it matters)"
        )
    else:
        note += "; no wal/shm alongside"
    return body, note


# ---------------------------------------------------------------------- export
def free_bytes(path: Path) -> int:
    """Free bytes on the filesystem that would hold ``path`` (-1 unknown)."""
    probe = path
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    try:
        return int(shutil.disk_usage(probe).free)
    except OSError:
        return -1


def _mkdir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o750)
    except OSError:
        pass


def _place(source: Path, destination: Path, *, root: bool) -> None:
    _mkdir(destination.parent)
    shutil.copyfile(source, destination)
    try:
        os.chmod(destination, 0o640)
    except OSError:
        pass
    if root and hasattr(os, "chown"):
        try:
            os.chown(destination, 0, 0)
        except OSError:
            pass


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _write_manifest(
    destination: Path,
    source: Path,
    stamp: str,
    audit_user: str,
    sums: list[tuple[str, str]],
    before: dict[str, tuple],
    notes: list[str],
) -> None:
    digest = hashlib.sha256()
    for name in sorted(before):
        digest.update(repr((name, before[name])).encode())
    lines = [
        "product: cf-auto-picker-server audit export",
        f"created: {stamp}",
        f"source: {source}",
        f"source_fingerprint_sha256: {digest.hexdigest()}",
        f"audit_user: {audit_user}",
        f"files: {len(sums)}",
        "",
        "files (path, sha256):",
    ]
    lines += [f"  {name}  {sha}" for sha, name in sums]
    lines.append("")
    lines.append("notes:")
    lines += [f"  {note}" for note in notes] or ["  none"]
    lines.append("")
    lines.append("No .env, database file, backup, key or certificate is part of this export.")
    (destination / "MANIFEST.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def export(args: argparse.Namespace) -> int:
    source = Path(args.source)
    unit = Path(args.unit)
    audit_root = Path(args.audit_root)
    stamp = args.stamp or _stamp()
    destination = audit_root / stamp
    root = os.geteuid() == 0 if hasattr(os, "geteuid") else False

    if not source.is_dir():
        print(f"error: source directory {source} does not exist", file=sys.stderr)
        return 2
    if destination.exists():
        print(
            f"error: {destination} already exists; the export never overwrites a "
            "previous result (pass --stamp to choose another name)",
            file=sys.stderr,
        )
        return 4

    before = fingerprint(source)
    candidates, skipped = collect_candidates(source, unit)

    findings: list[tuple[Candidate, Finding]] = []
    for candidate in candidates:
        for finding in scan_file(candidate.source):
            findings.append((candidate, finding))

    blocked = [(c, f) for c, f in findings if f.severity == "block"]
    warned = [(c, f) for c, f in findings if f.severity == "warn"]

    print(f"source: {source}")
    print(f"candidates: {len(candidates)}, skipped: {len(skipped)}")
    for name in skipped:
        print(f"  skipped: {name}")
    if not args.quiet:
        for candidate, finding in findings:
            print(f"  {candidate.relative}:{finding.line}: {finding.rule} [{finding.severity}]")

    if blocked:
        print(
            "error: potential credentials found; nothing was copied. "
            "Only file and line numbers are shown, values are never printed.",
            file=sys.stderr,
        )
        for candidate, finding in blocked:
            print(f"  {candidate.source.name}:{finding.line}: {finding.rule}", file=sys.stderr)
        print(
            "error: review those lines yourself; the export does not edit or remove them.",
            file=sys.stderr,
        )
        return 3

    if args.scan_only:
        print("scan only: no copy requested")
        return 0

    try:
        needed = sum(candidate.source.stat().st_size for candidate in candidates)
    except OSError as exc:
        print(f"error: cannot size a source file: {exc}", file=sys.stderr)
        return 2
    available = free_bytes(audit_root)
    if 0 <= available < needed * 2 + 16 * 1024 * 1024:
        print(
            f"error: {audit_root} has {available} free bytes, the copy needs about "
            f"{needed * 2 + 16 * 1024 * 1024}; nothing was written",
            file=sys.stderr,
        )
        return 6

    _mkdir(audit_root)
    _mkdir(destination)

    files: list[str] = []
    sums: list[tuple[str, str]] = []
    try:
        for candidate in candidates:
            _place(candidate.source, destination / candidate.relative, root=root)
            files.append(candidate.relative)
            sums.append(
                (sha256_file(destination / candidate.relative), candidate.relative)
            )
    except OSError as exc:
        print(
            f"error: cannot write the export under {destination}: {exc} "
            "(permissions or disk space); the source was not modified",
            file=sys.stderr,
        )
        return 6
    files.sort()

    notes: list[str] = []
    if not unit.is_file():
        notes.append(f"unit: {unit} not found; no systemd unit was exported")
    schema, note = read_schema(source / "data.sqlite3")
    if schema:
        _mkdir(destination / "schema")
        schema_path = destination / "schema" / "schema.sql"
        schema_path.write_text(schema, encoding="utf-8")
        try:
            os.chmod(schema_path, 0o640)
        except OSError:
            pass
        sums.append((sha256_file(schema_path), "schema/schema.sql"))
        notes.append(f"schema: {note}, DDL only, no rows")
    else:
        notes.append(f"schema: not exported ({note}); run '.schema' manually if needed")
    notes.append(f"skipped top-level entries: {', '.join(skipped) if skipped else 'none'}")
    notes.append(f"secret scan: {len(blocked)} blocking, {len(warned)} warning(s)")

    sums.sort(key=lambda item: item[1])
    (destination / "SHA256SUMS").write_text(
        "".join(f"{digest}  {name}\n" for digest, name in sums), encoding="utf-8"
    )
    (destination / "SHA256SUMS").chmod(0o640)

    # findings without values: name, line, rule only
    scan_lines = [
        "rule,severity,file,line (values intentionally not recorded):",
    ]
    for candidate, finding in findings:
        scan_lines.append(
            f"{finding.rule},{finding.severity},{candidate.relative},{finding.line}"
        )
    (destination / "SECRET_SCAN.txt").write_text("\n".join(scan_lines) + "\n", encoding="utf-8")
    (destination / "SECRET_SCAN.txt").chmod(0o640)

    _write_manifest(destination, source, stamp, args.audit_user, sums, before, notes)
    (destination / "MANIFEST.txt").chmod(0o640)

    # one file to pull over the existing SFTP access
    archive = audit_root / f"{stamp}.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        for path in sorted(destination.rglob("*")):
            relative = path.relative_to(destination).as_posix()
            info = tar.gettarinfo(str(path), arcname=f"{stamp}/{relative}")
            info.uid = info.gid = 0
            info.uname = info.gname = "root"
            if path.is_file():
                with path.open("rb") as handle:
                    tar.addfile(info, handle)
            else:
                tar.addfile(info)
    os.chmod(archive, 0o640)

    group_ok = False
    if root and hasattr(os, "chown"):
        try:
            import grp

            grp.getgrnam(args.audit_user)
            group_ok = True
            os.chown(audit_root, 0, grp.getgrnam(args.audit_user).gr_gid)
            os.chmod(audit_root, 0o750)
            for base, dirs, _ in os.walk(destination):
                os.chown(base, 0, grp.getgrnam(args.audit_user).gr_gid)
                os.chmod(base, 0o2750)
                for directory in dirs:
                    os.chown(
                        os.path.join(base, directory), 0, grp.getgrnam(args.audit_user).gr_gid
                    )
            os.chown(archive, 0, grp.getgrnam(args.audit_user).gr_gid)
        except (KeyError, OSError, ImportError) as exc:
            print(f"warning: could not hand the copy to {args.audit_user}: {exc}", file=sys.stderr)
            group_ok = False
    if not group_ok:
        print(
            f"warning: not running as root or group {args.audit_user} missing; "
            "the copy stays root-only",
            file=sys.stderr,
        )

    after = fingerprint(source)
    changed = sorted(name for name in set(before) | set(after) if before.get(name) != after.get(name))
    if changed:
        print(
            "error: the source directory changed during the export: " + ", ".join(changed),
            file=sys.stderr,
        )
        return 5

    print()
    print(f"audit export: {destination}")
    print(f"archive:      {archive}  sha256 {sha256_file(archive)}")
    print(f"files:        {len(sums)}")
    print(f"source unchanged: {len(before)} top-level entries")
    print("pull it with the existing account, for example:")
    print(f"  sftp {args.audit_user}@<host>")
    print(f"  get {archive} ./production-audit-{stamp}.tar.gz")
    print("nothing under the source directory was modified.")
    return 0


# ------------------------------------------------------------------- self-test
def _run(argv: list[str]) -> int:
    return main(argv)


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _make_database(path: Path) -> None:
    connection = sqlite3.connect(path)
    connection.execute("CREATE TABLE devices (device_id TEXT PRIMARY KEY, uuid TEXT)")
    connection.execute("CREATE TABLE scan_history (id INTEGER PRIMARY KEY, ip TEXT)")
    connection.execute(
        "INSERT INTO devices VALUES ('dev-1', '11111111-1111-1111-1111-111111111111')"
    )
    connection.execute("INSERT INTO scan_history (ip) VALUES ('104.16.1.1')")
    connection.commit()
    connection.close()


def _selftest_case(tmp: Path, name: str, app_py: str) -> tuple[Path, Path, Path]:
    prod = tmp / name / "opt" / "cf-auto-picker"
    _write(prod / "app.py", app_py)
    _write(prod / "helper.py", "def ping():\n    return True\n")
    _write(prod / "requirements.txt", "fastapi>=0.110\nuvicorn>=0.27\n")
    _write(prod / "cloudflare_ipv4.txt", "104.16.0.0/13\n")
    _write(prod / "VERSION", "1.0.1\n")
    _write(prod / "settings.json", '{"pool_size": 5, "transports": ["xhttp", "ws"]}\n')
    _write(prod / ".env", "CFP_TOKEN_PEPPER=must-never-be-exported\n")
    _write(prod / "backup.tar.gz", "not really an archive\n")
    _write(prod / "certs" / "server.pem", "-----BEGIN PRIVATE KEY-----\nAAAA\n")
    _write(prod / "__pycache__" / "app.cpython-312.pyc", "bytecode")
    _write(prod / "notes.txt", "not on the allowlist\n")
    _make_database(prod / "data.sqlite3")
    unit = tmp / name / "etc" / "systemd" / "system" / "cf-auto-picker.service"
    _write(unit, "[Service]\nExecStart=/bin/true\n")
    return prod, unit, tmp / name / "srv" / "audit"


def _check(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def selftest() -> int:
    """Exercise the export against synthetic trees; needs no root."""
    import subprocess

    script = str(Path(__file__).resolve())
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)

        # 1. a clean tree exports exactly the allowlist
        prod, unit, audit = _selftest_case(tmp, "clean", "def health():\n    return 'ok'\n")
        base = [
            sys.executable,
            script,
            "--source",
            str(prod),
            "--unit",
            str(unit),
            "--audit-root",
            str(audit),
            "--stamp",
            "20260101T000000Z",
            "--allow-nonroot",
        ]
        result = subprocess.run(base, capture_output=True, text=True)
        _check(result.returncode == 0, f"clean export failed: {result.stdout}{result.stderr}")
        dest = audit / "20260101T000000Z"
        exported = sorted(
            path.relative_to(dest).as_posix()
            for path in dest.rglob("*")
            if path.is_file()
        )
        expected = sorted(
            [
                "app-dir/app.py",
                "app-dir/helper.py",
                "app-dir/requirements.txt",
                "app-dir/cloudflare_ipv4.txt",
                "app-dir/VERSION",
                "app-dir/settings.json",
                "schema/schema.sql",
                "systemd/cf-auto-picker.service",
                "SHA256SUMS",
                "MANIFEST.txt",
                "SECRET_SCAN.txt",
            ]
        )
        _check(exported == expected, f"unexpected export contents: {exported}")
        for forbidden in (".env", "data.sqlite3", "backup.tar.gz", "server.pem", "app.pyc", "notes.txt"):
            _check(
                not any(forbidden in item for item in exported),
                f"{forbidden} leaked into the export",
            )
        schema_text = (dest / "schema" / "schema.sql").read_text(encoding="utf-8")
        _check("CREATE TABLE devices" in schema_text, "schema DDL missing")
        _check("INSERT" not in schema_text.upper(), "schema export contains rows")
        _check("11111111-1111" not in schema_text, "database row leaked into the DDL")
        _check("104.16.1.1" not in schema_text, "database row leaked into the DDL")
        sums = (dest / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
        _check(len(sums) == 8, f"expected 8 checksum lines, got {len(sums)}")
        for line in sums:
            digest, name = line.split("  ", 1)
            _check(
                hashlib.sha256((dest / name).read_bytes()).hexdigest() == digest,
                f"checksum mismatch for {name}",
            )
        _check((prod / ".env").read_text(encoding="utf-8").startswith("CFP_TOKEN_PEPPER"), "source changed")
        _check((audit / "20260101T000000Z.tar.gz").is_file(), "archive missing")

        # 2. a repeated stamp is refused, a new stamp is a separate directory
        again = subprocess.run(base, capture_output=True, text=True)
        _check(again.returncode == 4, "an existing destination was overwritten")
        second = subprocess.run(
            base[:-3] + ["--stamp", "20260102T000000Z", "--allow-nonroot"],
            capture_output=True,
            text=True,
        )
        _check(second.returncode == 0, f"second export failed: {second.stderr}")
        _check((audit / "20260101T000000Z").is_dir(), "the first export was touched")
        _check((audit / "20260102T000000Z").is_dir(), "the second export is missing")

        # 3. a credential stops the export, printing only file:line
        secret_prod, secret_unit, secret_audit = _selftest_case(
            tmp, "secret", 'ADMIN_TOKEN = "s3cr3t-value-1234"\n'
        )
        blocked = subprocess.run(
            [
                sys.executable,
                script,
                "--source",
                str(secret_prod),
                "--unit",
                str(secret_unit),
                "--audit-root",
                str(secret_audit),
                "--allow-nonroot",
            ],
            capture_output=True,
            text=True,
        )
        _check(blocked.returncode == 3, f"a credential did not stop the export: {blocked.stdout}")
        _check("app.py:1" in blocked.stderr, "the finding was not reported as file:line")
        _check("s3cr3t-value" not in blocked.stdout + blocked.stderr, "the secret value was printed")
        _check(not secret_audit.exists(), "a directory was created before the scan passed")

        # 4. a UUID is a warning, not a stop
        uuid_prod, uuid_unit, uuid_audit = _selftest_case(
            tmp, "uuid", 'DEVICE = "b3d7c1a2-4e5f-4a6b-8c9d-0e1f2a3b4c5d"\n'
        )
        warned = subprocess.run(
            [
                sys.executable,
                script,
                "--source",
                str(uuid_prod),
                "--unit",
                str(uuid_unit),
                "--audit-root",
                str(uuid_audit),
                "--allow-nonroot",
            ],
            capture_output=True,
            text=True,
        )
        _check(warned.returncode == 0, f"a UUID warning stopped the export: {warned.stderr}")
        _check("uuid-literal" in warned.stdout, "the UUID warning was not printed")

        # 5. a symlink inside the source is never followed
        link_prod, link_unit, link_audit = _selftest_case(
            tmp, "links", "def health():\n    return 'ok'\n"
        )
        outside = tmp / "outside" / "secret.py"
        _write(outside, 'password = "outside-the-tree"\n')
        symlink_case = "skipped (no symlink privilege on this host)"
        try:
            (link_prod / "linked.py").symlink_to(outside)
        except (OSError, NotImplementedError):
            pass  # Windows without symlink privileges: the case is covered on Linux
        else:
            symlink_case = "checked"
            linked = subprocess.run(
                [
                    sys.executable,
                    script,
                    "--source",
                    str(link_prod),
                    "--unit",
                    str(link_unit),
                    "--audit-root",
                    str(link_audit),
                    "--stamp",
                    "20260103T000000Z",
                    "--allow-nonroot",
                ],
                capture_output=True,
                text=True,
            )
            _check(linked.returncode == 0, f"symlink case failed: {linked.stderr}")
            links_listing = sorted(
                path.name for path in (link_audit / "20260103T000000Z").rglob("*")
            )
            _check("linked.py" not in links_listing, "a symlink was followed into the export")
            _check("outside-the-tree" not in str(links_listing), "the symlink target was copied")

    print(f"SELFTEST OK: allowlist, secret stop, UUID warning, checksums, repeatability; symlink: {symlink_case}")
    return 0


# ------------------------------------------------------------------------- cli
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", default="/opt/cf-auto-picker")
    parser.add_argument("--unit", default="/etc/systemd/system/cf-auto-picker.service")
    parser.add_argument("--audit-root", default="/srv/cf-auto-picker-audit")
    parser.add_argument("--audit-user", default="cfagent")
    parser.add_argument("--stamp", default="")
    parser.add_argument("--scan-only", action="store_true")
    parser.add_argument("--quiet", action="store_true")
    parser.add_argument("--allow-nonroot", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)

    if args.self_test:
        try:
            return selftest()
        except AssertionError as exc:
            print(f"SELFTEST FAILED: {exc}", file=sys.stderr)
            return 1

    root = os.geteuid() == 0 if hasattr(os, "geteuid") else False
    if not root and not args.allow_nonroot:
        print("error: run as root (sudo sh audit-export.sh)", file=sys.stderr)
        return 1
    return export(args)


if __name__ == "__main__":
    raise SystemExit(main())
