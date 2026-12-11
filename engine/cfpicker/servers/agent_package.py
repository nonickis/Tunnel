"""Build the installable, dependency-free agent archive from the repository."""

from __future__ import annotations

import gzip
import hashlib
import io
import importlib.util
import tarfile
from pathlib import Path, PurePosixPath

AGENT_VERSION = "1.1.0"


def agent_source_root() -> Path:
    repository = Path(__file__).resolve().parents[3] / "agent"
    if repository.is_dir():
        return repository
    spec = importlib.util.find_spec("agent")
    if spec is not None and spec.origin:
        return Path(spec.origin).resolve().parent
    return repository


def build_agent_archive(source: Path | None = None, *, version: str = AGENT_VERSION) -> bytes:
    root = Path(source) if source else agent_source_root()
    if not root.is_dir():
        raise FileNotFoundError(f"agent source directory not found: {root}")
    buffer = io.BytesIO()
    # mtime=0 makes the archive byte-for-byte reproducible: the checksum the
    # installer verifies must be the checksum of the bytes it uploads, and a
    # second build of unchanged sources must produce the same digest.
    with gzip.GzipFile(fileobj=buffer, mode="wb", mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode="w") as archive:
            _add_agent_files(archive, root, version)
    return buffer.getvalue()


def canonical_connection_module() -> Path:
    """The one implementation shipped to agents instead of the dev shim."""
    return Path(__file__).resolve().parents[1] / "clients" / "connection.py"


def _add_agent_files(archive: tarfile.TarFile, root: Path, version: str) -> None:
    for path in sorted(root.rglob("*")):
        if not path.is_file() or "__pycache__" in path.parts:
            continue
        if path.suffix not in {".py", ".json", ".txt", ".md"}:
            continue
        relative = path.relative_to(root)
        if relative.as_posix() == "connections.py":
            continue  # replaced below by the canonical engine module
        data = path.read_bytes()
        info = tarfile.TarInfo(f"agent/{relative.as_posix()}")
        info.size = len(data)
        info.mode = 0o644
        info.mtime = 0
        archive.addfile(info, io.BytesIO(data))
    canonical = canonical_connection_module()
    if not canonical.is_file():
        raise FileNotFoundError(f"canonical connection module not found: {canonical}")
    data = canonical.read_bytes()
    info = tarfile.TarInfo("agent/connections.py")
    info.size = len(data)
    info.mode = 0o644
    info.mtime = 0
    archive.addfile(info, io.BytesIO(data))
    version_bytes = (version + "\n").encode("ascii")
    info = tarfile.TarInfo("AGENT_VERSION")
    info.size = len(version_bytes)
    info.mode = 0o644
    info.mtime = 0
    archive.addfile(info, io.BytesIO(version_bytes))


MAX_ARCHIVE_MEMBERS = 2000
MAX_ARCHIVE_BYTES = 32 * 1024 * 1024


def validate_member_names(names: list[str] | tuple[str, ...]) -> None:
    """Reject absolute, traversing or foreign archive members."""
    if not names:
        raise ValueError("agent archive is empty")
    if len(names) > MAX_ARCHIVE_MEMBERS:
        raise ValueError("agent archive has too many members")
    for name in names:
        parts = PurePosixPath(name).parts
        if not name or name.startswith("/") or any(part in {"..", ""} for part in parts):
            raise ValueError(f"agent archive contains an unsafe path: {name[:80]}")
        if name != "AGENT_VERSION" and not name.startswith("agent/"):
            raise ValueError(f"agent archive contains a foreign path: {name[:80]}")
    if "agent/main.py" not in names:
        raise ValueError("agent archive does not contain agent/main.py")


def validate_agent_archive(data: bytes) -> None:
    """Validate an archive before it is uploaded or extracted.

    Rejects path traversal, absolute paths, links, devices and oversized
    payloads.  Extraction must never be able to leave the install directory.
    """
    total = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            names: list[str] = []
            for member in archive.getmembers():
                if member.issym() or member.islnk():
                    raise ValueError(f"agent archive contains a link: {member.name[:80]}")
                if not (member.isfile() or member.isdir()):
                    raise ValueError(
                        f"agent archive contains a special file: {member.name[:80]}"
                    )
                total += int(member.size or 0)
                if total > MAX_ARCHIVE_BYTES:
                    raise ValueError("agent archive expands beyond the size limit")
                names.append(member.name)
        validate_member_names(names)
    except (tarfile.TarError, OSError) as exc:
        raise ValueError(f"agent archive is not a readable tar.gz: {type(exc).__name__}") from None


def agent_archive_info(data: bytes, *, version: str = AGENT_VERSION) -> dict[str, object]:
    return {
        "version": version,
        "filename": f"cloudflare-picker-agent-{version}.tar.gz",
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
    }


__all__ = [
    "AGENT_VERSION",
    "agent_archive_info",
    "agent_source_root",
    "build_agent_archive",
    "validate_agent_archive",
    "validate_member_names",
]
