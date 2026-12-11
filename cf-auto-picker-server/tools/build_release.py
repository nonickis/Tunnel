#!/usr/bin/env python3
"""Build the installable archive and its SHA256.

    python cf-auto-picker-server/tools/build_release.py

Writes ``dist/cf-auto-picker-server-<version>.tar.gz`` and a ``.sha256``
sidecar.  Deliberately excluded from the archive: the extracted production
snapshot (``source-snapshot/``), caches, databases, ``.env`` files and any
``.git`` data — the archive must never carry production credentials.
"""

from __future__ import annotations

import hashlib
import tarfile
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1]
REPO = PACKAGE.parent
DIST = REPO / "dist"

EXCLUDE_DIRS = {
    "__pycache__",
    "source-snapshot",
    ".pytest_cache",
    "dist",
    "tests",
    # an audit export holds the production source itself and the reports hold its
    # paths and hashes: they belong in the repository, never in a release
    "cf-auto-picker-audit",
    "reports",
}
# ``tests/`` stays in the repository, not in the archive: it pins production
# identifiers (hostname, address) that must not travel to other servers.
EXCLUDE_FILES = {".env", "data.sqlite3"}
EXCLUDE_SUFFIXES = (".pyc", ".sqlite3", "-wal", "-shm", ".tar.gz", ".sha256")


def version() -> str:
    return (PACKAGE / "VERSION").read_text(encoding="utf-8").strip()


def collect() -> list[Path]:
    entries: list[Path] = []
    for path in sorted(PACKAGE.rglob("*")):
        relative = path.relative_to(PACKAGE)
        if any(part in EXCLUDE_DIRS for part in relative.parts):
            continue
        if path.is_dir():
            continue
        if path.name in EXCLUDE_FILES or path.name.endswith(EXCLUDE_SUFFIXES):
            continue
        entries.append(path)
    return entries


def build() -> tuple[Path, str]:
    DIST.mkdir(parents=True, exist_ok=True)
    name = f"cf-auto-picker-server-{version()}.tar.gz"
    archive_path = DIST / name
    with tarfile.open(archive_path, "w:gz") as archive:
        for path in collect():
            relative = path.relative_to(REPO)
            info = archive.gettarinfo(str(path), arcname=str(relative))
            info.uid = info.gid = 0
            info.uname = info.gname = "root"
            # explicit modes: the build host's umask must not leak into the
            # archive (Windows produced 0666 files, i.e. world-writable)
            info.mode = 0o755 if path.name.endswith(".sh") else 0o644
            with path.open("rb") as handle:
                archive.addfile(info, handle)
    digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    sidecar = archive_path.with_name(archive_path.name + ".sha256")
    sidecar.write_text(f"{digest}  {name}\n", encoding="utf-8")

    notes = DIST / "RELEASE.txt"
    notes.write_text(
        f"product: cf-auto-picker-server\n"
        f"version: {version()}\n"
        f"archive: {name}\n"
        f"size: {archive_path.stat().st_size}\n"
        f"sha256: {digest}\n"
        f"install: tar -xzf {name} && cd cf-auto-picker-server && ./install.sh\n",
        encoding="utf-8",
    )
    return archive_path, digest


if __name__ == "__main__":
    archive, checksum = build()
    print(archive)
    print(checksum)
