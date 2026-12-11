#!/usr/bin/env python3
"""Compare a production source with the standalone package.

Three modes:

* ``--production <export.tar.gz>`` — compare against an archive produced by
  ``tools/audit-export.sh`` on the VPS.  The archive's structure, ``SHA256SUMS``
  and ``MANIFEST.txt`` are verified first, and it is unpacked **only** into a
  temporary directory; the archive and the project are never modified.
* ``--production <app.py>`` — compare against a single source file (the old
  behaviour, useful for the bundled snapshot).
* ``--self-check`` — check that the package serves every route of the bundled
  snapshot.  It exits non-zero when a route is missing and does not pretend to
  be a comparison against the current production file.

The report never contains source text, only names, counts, hashes and verdicts;
a secret that happened to be in a production file can therefore not leak through
it.  A difference is classified as *served*, *missing* (a route production has
and the package does not) or *unknown* (needs a human read, e.g. unmapped
functions or environment keys).
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import shutil
import sys
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

PACKAGE = Path(__file__).resolve().parents[1]
SNAPSHOT = PACKAGE / "source-snapshot" / "app.py"
APP_DIR = PACKAGE / "app"

MAX_MEMBER_BYTES = 8 * 1024 * 1024
MAX_MEMBERS = 500

#: production function -> (package module, package function/expression)
MAPPING: dict[str, tuple[str, str]] = {
    "load_env": ("app/config.py", "Settings.from_env"),
    "db": ("app/db.py", "Database.connect"),
    "init_db": ("app/db.py + migrations/*.sql", "Database.migrate"),
    "now": ("app/security.py", "utcnow"),
    "health": ("app/api_public.py", "health"),
    "receive_scan": ("app/api_public.py", "scan"),
    "make_uri": ("app/subscription.py", "make_uri"),
    "subscription": ("app/api_public.py", "subscription"),
}

#: behaviours that cannot be derived from an AST and were checked by reading
REVIEWED: list[tuple[str, str, str]] = [
    (
        "auth of /api/scan",
        "single static API_TOKEN, full header compare",
        "per-device scan token, HMAC digest in DB, 401/403 split",
    ),
    (
        "auth of /sub/{token}",
        "single static SUB_TOKEN, 404 on mismatch",
        "per-device subscription token, 404 unknown / 403 blocked",
    ),
    (
        "request payload",
        "results[] only, non-dict items silently skipped",
        "results[] or nodes envelope, rejected counter added",
    ),
    (
        "e2e gate",
        "item['e2e_ok'] is True",
        "legacy: same; envelope: absent e2e_ok counts as verified",
    ),
    (
        "latency source",
        "latency_ms only",
        "latency_ms, then e2e_latency_ms, then tls_latency_ms",
    ),
    ("port field", "ignored", "ignored (1.0.1; 1.0.0 rejected a mismatching port)"),
    (
        "pool rule",
        "len(ranked) >= 5 or (ranked and active_count == 0)",
        "len(ranked) >= pool_size or (ranked and active_count == 0)",
    ),
    (
        "pool write",
        "DELETE then INSERT slots 1..5",
        "DELETE then INSERT slots 1..pool_size, same transaction",
    ),
    ("history", "insert every valid item, including e2e failures", "same, plus device_id"),
    (
        "response body",
        "status, updated, preserved_previous, received",
        "same four plus accepted, rejected, duplicates, node_count",
    ),
    (
        "subscription headers",
        "Cache-Control, Pragma, Expires: 0",
        "same (Expires: 0 restored in 1.0.1)",
    ),
    (
        "node names",
        "CF-XHTTP-%02d from the stored slot",
        "same, stored slot with 1..n fallback",
    ),
    (
        "Cloudflare range file",
        "loaded and format-checked at import, never used per request",
        "not required (it never affected a response)",
    ),
    (
        "database",
        "single-device tables created by init_db",
        "migrations 0001 = live multi-device schema, 0002 additive",
    ),
]


# ------------------------------------------------------------------ static reads
def routes(path: Path) -> list[tuple[str, str]]:
    """All ``@app.<method>("/path")`` decorators in a module."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: list[tuple[str, str]] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for decorator in node.decorator_list:
            if not isinstance(decorator, ast.Call):
                continue
            func = decorator.func
            if not isinstance(func, ast.Attribute):
                continue
            if not isinstance(func.value, ast.Name) or func.value.id not in {"app", "router"}:
                continue
            if not decorator.args:
                continue
            first = decorator.args[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                found.append((func.attr.lower(), first.value))
    return found


def functions(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return [
        node.name
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]


def env_keys(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    keys: set[str] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "get"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "ENV"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            keys.add(node.args[0].value)
    return sorted(keys)


def package_routes() -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for path in sorted(APP_DIR.glob("*.py")):
        try:
            for method, route in routes(path):
                found.setdefault(route, []).append(f"{method.upper()} ({path.name})")
        except (OSError, SyntaxError):
            continue
    return found


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


# ------------------------------------------------------------------- the archive
class ArchiveError(RuntimeError):
    """The archive is not a valid audit export; nothing was compared."""


_META_FILES = {"SHA256SUMS", "MANIFEST.txt", "SECRET_SCAN.txt"}


def _safe_name(name: str) -> bool:
    if not name or name.startswith("/") or "\\" in name or ":" in name:
        return False
    parts = PurePosixPath(name).parts
    return bool(parts) and not any(part in {"..", "."} for part in parts)


def _relative_to_top(name: str) -> str:
    return name.split("/", 1)[1] if "/" in name else ""


_APP_SUFFIXES = (".py", ".json", ".yml", ".yaml", ".toml")
_APP_DATA = {"requirements.txt", "cloudflare_ipv4.txt", "VERSION", "pyproject.toml"}


def _allowed_relpath(rel: str) -> bool:
    if rel in _META_FILES:
        return True
    if rel == "schema/schema.sql":
        return True
    parts = rel.split("/")
    if len(parts) != 2 or not parts[1]:
        return False
    directory, name = parts
    if directory == "app-dir":
        return name in _APP_DATA or name.endswith(_APP_SUFFIXES)
    if directory == "systemd":
        return name.endswith((".service", ".txt"))
    return False


def open_archive(archive: Path, workdir: Path) -> dict:
    """Validate and unpack an audit archive; returns the report inputs.

    Every refusal is raised as :class:`ArchiveError` before anything is compared,
    so a tampered or foreign archive can never produce a "compatible" verdict.
    """
    if not archive.is_file():
        raise ArchiveError(f"{archive} does not exist")

    problems: list[str] = []
    try:
        tar = tarfile.open(archive, "r:gz")
    except (tarfile.TarError, OSError) as exc:
        raise ArchiveError(f"not a readable gzipped tar archive: {exc}") from None

    with tar:
        members = tar.getmembers()

        if len(members) > MAX_MEMBERS:
            raise ArchiveError(
                f"archive has {len(members)} members, the limit is {MAX_MEMBERS}"
            )
        if not members:
            raise ArchiveError("archive is empty")

        tops: set[str] = set()
        files: list[tarfile.TarInfo] = []
        for member in members:
            if not _safe_name(member.name):
                problems.append(f"{member.name}: unsafe path")
                continue
            top = PurePosixPath(member.name).parts[0]
            tops.add(top)
            if member.isdir():
                continue
            if member.issym() or member.islnk():
                problems.append(f"{member.name}: symlink/hardlink member refused")
                continue
            if not member.isfile():
                problems.append(f"{member.name}: not a regular file")
                continue
            if member.size > MAX_MEMBER_BYTES:
                problems.append(
                    f"{member.name}: {member.size} bytes, the limit is {MAX_MEMBER_BYTES}"
                )
                continue
            if not _allowed_relpath(_relative_to_top(member.name)):
                problems.append(f"{member.name}: unexpected path")
                continue
            files.append(member)

        if problems:
            raise ArchiveError("; ".join(problems[:8]))
        if len(tops) != 1:
            raise ArchiveError(
                f"expected exactly one top-level directory, found {sorted(tops)}"
            )
        top = next(iter(tops))

        # unpack regular files only, into the temporary directory
        root = workdir / top
        for member in files:
            relative = PurePosixPath(_relative_to_top(member.name))
            if not relative.parts:
                raise ArchiveError(f"{member.name}: no path below the top directory")
            target = root.joinpath(*relative.parts)
            if root not in target.parents:
                raise ArchiveError(f"{member.name}: escapes the temporary directory")
            target.parent.mkdir(parents=True, exist_ok=True)
            source = tar.extractfile(member)
            if source is None:
                raise ArchiveError(f"{member.name}: cannot be read from the archive")
            with source, target.open("wb") as handle:
                shutil.copyfileobj(source, handle)

    return _verify_export(root, archive, top)


def _parse_sums(path: Path) -> dict[str, str]:
    sums: dict[str, str] = {}
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        match = re.fullmatch(r"([0-9a-f]{64}) [ *](.+)", line)
        if not match:
            raise ArchiveError(f"SHA256SUMS:{number}: malformed line")
        digest, name = match.groups()
        if name in sums:
            raise ArchiveError(f"SHA256SUMS:{number}: duplicate entry {name}")
        if not _safe_name(name):
            raise ArchiveError(f"SHA256SUMS:{number}: unsafe path {name}")
        sums[name] = digest
    if not sums:
        raise ArchiveError("SHA256SUMS is empty")
    return sums


def _verify_export(root: Path, archive: Path, top: str) -> dict:
    sums_path = root / "SHA256SUMS"
    manifest_path = root / "MANIFEST.txt"
    if not sums_path.is_file():
        raise ArchiveError("SHA256SUMS is missing")
    if not manifest_path.is_file():
        raise ArchiveError("MANIFEST.txt is missing")

    sums = _parse_sums(sums_path)
    present = {
        path.relative_to(root).as_posix()
        for path in root.rglob("*")
        if path.is_file() and path.relative_to(root).as_posix() not in _META_FILES
    }
    listed = set(sums)
    if present != listed:
        extra = sorted(present - listed)
        missing = sorted(listed - present)
        raise ArchiveError(
            "SHA256SUMS does not match the archive contents"
            + (f"; unlisted: {extra[:5]}" if extra else "")
            + (f"; absent: {missing[:5]}" if missing else "")
        )
    for name, digest in sorted(sums.items()):
        if sha256_file(root / name) != digest:
            raise ArchiveError(f"checksum mismatch for {name}")

    manifest = manifest_path.read_text(encoding="utf-8")
    fingerprint = re.search(r"^source_fingerprint_sha256: ([0-9a-f]{64})$", manifest, re.M)
    created = re.search(r"^created: (.+)$", manifest, re.M)
    source = re.search(r"^source: (.+)$", manifest, re.M)
    count = re.search(r"^files: (\d+)$", manifest, re.M)
    if not fingerprint:
        raise ArchiveError("MANIFEST.txt has no source_fingerprint_sha256")
    if not created or not source:
        raise ArchiveError("MANIFEST.txt has no created/source line")
    if not count:
        raise ArchiveError("MANIFEST.txt has no files count")
    if int(count.group(1)) != len(sums):
        raise ArchiveError(
            f"MANIFEST.txt lists {count.group(1)} files but SHA256SUMS has {len(sums)}"
        )

    app_py = root / "app-dir" / "app.py"
    if not app_py.is_file():
        raise ArchiveError("the archive has no app-dir/app.py")

    return {
        "root": root,
        "stamp": top,
        "archive_sha256": sha256_file(archive),
        "created": created.group(1).strip(),
        "source": source.group(1).strip(),
        "source_fingerprint_sha256": fingerprint.group(1),
        "files": sorted(sums),
        "app_py": app_py,
        "schema": root / "schema" / "schema.sql"
        if (root / "schema" / "schema.sql").is_file()
        else None,
    }


# ------------------------------------------------------------------- comparison
def compare(export: dict, label: str) -> dict:
    """Static comparison of an unpacked export with the package."""
    served = package_routes()
    production: list[dict] = []
    all_routes: list[tuple[str, str]] = []
    mapping_rows: list[dict] = []
    unmapped: list[str] = []
    unserved: list[str] = []
    env: list[str] = []

    for name in export["files"]:
        if not name.startswith("app-dir/") or not name.endswith(".py"):
            continue
        path = export["root"] / name
        file_routes = routes(path)
        all_routes.extend(file_routes)
        production.append(
            {
                "path": name,
                "sha256": sha256_file(path),
                "bytes": path.stat().st_size,
                "functions": functions(path),
                "routes": [f"{method.upper()} {route}" for method, route in file_routes],
            }
        )
        if path.name == "app.py":
            env = env_keys(path)
            for function in functions(path):
                where = MAPPING.get(function)
                if where is None:
                    unmapped.append(function)
                    mapping_rows.append({"function": function, "package": None})
                else:
                    mapping_rows.append(
                        {"function": function, "package": f"{where[0]} -> {where[1]}"}
                    )

    for method, route in all_routes:
        if route in served:
            continue
        entry = f"{method.upper()} {route}"
        if entry not in unserved:
            unserved.append(entry)

    report = {
        "input": {
            "kind": "audit-archive",
            "label": label,
            "stamp": export["stamp"],
            "archive_sha256": export["archive_sha256"],
            "created": export["created"],
            "source": export["source"],
            "source_fingerprint_sha256": export["source_fingerprint_sha256"],
        },
        "integrity": {
            "structure": "ok",
            "sha256sums": "ok",
            "manifest": "ok",
            "files": len(export["files"]),
        },
        "production": production,
        "package": {"version": _package_version()},
        "functions": {"mapping": mapping_rows, "unmapped": unmapped},
        "routes": {
            "total": len(all_routes),
            "served": sorted({f"{m.upper()} {r}" for m, r in all_routes if r in served}),
            "missing": sorted(unserved),
        },
        "environment_keys": env,
        "reviewed": [{"aspect": a, "production": b, "package": c} for a, b, c in REVIEWED],
        "classification": {
            "required": sorted(unserved),
            "unknown": sorted(unmapped)
            + ([f"environment key {key}" for key in env]),
            "acceptable": [],
        },
        "verdict": "",
    }
    if unserved:
        report["verdict"] = (
            f"{len(unserved)} production route(s) are not served by the package: "
            "a client that uses them would get 404. Fix or document before claiming "
            "compatibility."
        )
    elif unmapped:
        report["verdict"] = (
            "Every production route is served. Some production functions are not "
            "mapped and need a human read; compatibility is static only."
        )
    else:
        report["verdict"] = (
            "Every production route is served and every production function is "
            "mapped. Static evidence only: behaviour still needs a live test."
        )
    return report


def _package_version() -> str:
    try:
        return (PACKAGE / "VERSION").read_text(encoding="utf-8").strip()
    except OSError:
        return "unknown"


def render_markdown(report: dict) -> str:
    lines: list[str] = []
    item = report["input"]
    lines.append("# Production source comparison")
    lines.append("")
    lines.append(f"* input: `{item['label']}` (audit export stamp `{item['stamp']}`)")
    lines.append(f"* export created: {item['created']}")
    lines.append(f"* production source directory: `{item['source']}`")
    lines.append(f"* archive SHA-256: `{item['archive_sha256']}`")
    lines.append(f"* source fingerprint (from MANIFEST): `{item['source_fingerprint_sha256']}`")
    lines.append(f"* package version: `{report['package']['version']}`")
    lines.append("")
    lines.append("## Integrity")
    lines.append("")
    lines.append(
        "| check | result |\n| --- | --- |\n"
        f"| archive structure | {report['integrity']['structure']} |\n"
        f"| SHA256SUMS | {report['integrity']['sha256sums']} |\n"
        f"| MANIFEST | {report['integrity']['manifest']} |\n"
        f"| files | {report['integrity']['files']} |"
    )
    lines.append("")
    lines.append("## Production files")
    lines.append("")
    lines.append("| file | bytes | sha256 |")
    lines.append("| --- | --- | --- |")
    for entry in report["production"]:
        lines.append(f"| `{entry['path']}` | {entry['bytes']} | `{entry['sha256']}` |")
    lines.append("")
    lines.append("## Routes")
    lines.append("")
    lines.append("| production route | served by the package |")
    lines.append("| --- | --- |")
    missing = set(report["routes"]["missing"])
    for route in report["routes"]["served"]:
        lines.append(f"| `{route}` | yes |")
    for route in sorted(missing):
        lines.append(f"| `{route}` | **MISSING** |")
    lines.append("")
    lines.append("## Function mapping")
    lines.append("")
    lines.append("| production function | package location |")
    lines.append("| --- | --- |")
    for row in report["functions"]["mapping"]:
        target = row["package"] or "**not mapped**"
        lines.append(f"| `{row['function']}` | `{target}` |" if row["package"] else f"| `{row['function']}` | **not mapped** |")
    lines.append("")
    if report["environment_keys"]:
        lines.append("## Production environment keys")
        lines.append("")
        for key in report["environment_keys"]:
            lines.append(f"* `{key}` -> `CFP_*` in `app/config.py` (see README)")
        lines.append("")
    lines.append("## Classification")
    lines.append("")
    for label, key in (
        ("required", "required"),
        ("unknown / unverified", "unknown"),
        ("acceptable", "acceptable"),
    ):
        entries = report["classification"][key]
        lines.append(f"* **{label}**: {', '.join(entries) if entries else 'none'}")
    lines.append("")
    lines.append("## Verdict")
    lines.append("")
    lines.append(report["verdict"])
    lines.append("")
    lines.append(
        "This is a static comparison of source exported from the server. It is not "
        "a live compatibility test and it contains no source text, only names, "
        "counts and hashes."
    )
    lines.append("")
    return "\n".join(lines)


# ------------------------------------------------------------ single file mode
def compare_single(target: Path, label: str) -> int:
    prod_routes = routes(target)
    prod_functions = functions(target)
    prod_env = env_keys(target)
    served = package_routes()

    print(f"# production source: {label}")
    print(f"# production functions: {len(prod_functions)}, routes: {len(prod_routes)}")
    print(f"# sha256: {sha256_file(target)}")
    print()

    print("## function mapping")
    print("| production function | package location |")
    print("| --- | --- |")
    missing_mapping = []
    for name in prod_functions:
        where = MAPPING.get(name)
        if where is None:
            missing_mapping.append(name)
            print(f"| `{name}` | **not mapped** |")
        else:
            print(f"| `{name}` | `{where[0]}` -> `{where[1]}` |")
    print()

    print("## routes")
    print("| production route | package |")
    print("| --- | --- |")
    unserved = []
    for method, route in prod_routes:
        package_has = served.get(route)
        if package_has:
            print(f"| `{method.upper()} {route}` | {', '.join(package_has)} |")
        else:
            unserved.append((method, route))
            print(f"| `{method.upper()} {route}` | **MISSING** |")
    print()

    print("## production environment keys")
    for key in prod_env:
        print(f"* `{key}` -> `CFP_*` in `app/config.py` (see README)")
    print()

    print("## reviewed behavioural differences")
    print("| aspect | production | package |")
    print("| --- | --- | --- |")
    for aspect, prod, ours in REVIEWED:
        print(f"| {aspect} | {prod} | {ours} |")
    print()

    problems = 0
    if unserved:
        problems += len(unserved)
        print(f"FAIL: {len(unserved)} production route(s) not served", file=sys.stderr)
    if missing_mapping:
        problems += len(missing_mapping)
        print(
            "FAIL: unmapped production function(s): " + ", ".join(missing_mapping),
            file=sys.stderr,
        )
    print(
        f"checked {len(prod_functions)} functions and {len(prod_routes)} routes; "
        f"{problems} problem(s)"
    )
    return 1 if problems else 0


# ------------------------------------------------------------------------- main
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--production",
        type=Path,
        default=None,
        help="an audit archive (.tar.gz) or a single app.py",
    )
    parser.add_argument("--self-check", action="store_true")
    parser.add_argument("--json", type=Path, default=None, help="write the machine report here")
    parser.add_argument("--markdown", type=Path, default=None, help="write the Markdown report here")
    parser.add_argument("--quiet", action="store_true", help="do not print the report")
    args = parser.parse_args(argv)

    if args.production is not None and args.production.name.endswith((".tar.gz", ".tgz")):
        return run_archive(args)

    target = args.production
    if target is None:
        target = SNAPSHOT
        label = f"bundled snapshot {SNAPSHOT.relative_to(PACKAGE.parent)}"
        if not target.is_file():
            print(
                "error: the bundled snapshot is not part of this copy "
                "(the release archive excludes production source); pass "
                "--production <export.tar.gz> instead",
                file=sys.stderr,
            )
            return 2
    else:
        label = str(target)
    if not target.is_file():
        print(f"error: {target} not found", file=sys.stderr)
        return 2
    return compare_single(target, label)


def run_archive(args: argparse.Namespace) -> int:
    archive = args.production
    with tempfile.TemporaryDirectory(prefix="cfp-compare-") as raw:
        workdir = Path(raw)
        try:
            export = open_archive(archive, workdir)
        except ArchiveError as exc:
            print(f"error: the archive was refused: {exc}", file=sys.stderr)
            print(
                "error: nothing was compared; the archive was not modified",
                file=sys.stderr,
            )
            return 3
        report = compare(export, str(archive))
        markdown = render_markdown(report)

    if args.json is not None:
        args.json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.markdown is not None:
        args.markdown.write_text(markdown, encoding="utf-8")
    if not args.quiet:
        print(markdown)

    required = report["classification"]["required"]
    if required:
        print(
            f"FAIL: {len(required)} production route(s) are not served: "
            + ", ".join(required),
            file=sys.stderr,
        )
        return 1
    print(
        f"OK: {report['routes']['total']} production route(s) served, "
        f"{len(report['classification']['unknown'])} open question(s) for a human",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
