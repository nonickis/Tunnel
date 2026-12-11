"""Agent-owned backup archives with manifests and safe restore.

Only the agent configuration and its data directory are in scope.  3x-ui and
Auto-Picker data are never touched by this module.  Archives are validated for
checksum, server identity, version, path traversal and symlinks before any file
is written.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import tarfile
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Iterable

AGENT_BACKUP_VERSION = 1
ALLOWED_SCOPES = {"agent_config", "agent_data"}
MAX_ARCHIVE_BYTES = 64 * 1024 * 1024


class BackupError(RuntimeError):
    def __init__(self, message: str, kind: str = "backup") -> None:
        super().__init__(message)
        self.kind = kind


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _safe_member(name: str) -> bool:
    candidate = Path(name)
    return (
        bool(name)
        and not candidate.is_absolute()
        and ".." not in candidate.parts
        and not name.startswith("/")
    )


def _add_path(archive: tarfile.TarFile, source: Path, arcname: str, files: list[dict[str, Any]]) -> None:
    if not source.exists():
        return
    if source.is_file():
        archive.add(source, arcname=arcname, recursive=False, filter=_tar_filter)
        files.append({"path": arcname, "size": source.stat().st_size, "sha256": _sha256(source)})
        return
    for path in sorted(source.rglob("*")):
        if path.is_symlink():
            continue
        if path.is_file():
            rel = path.relative_to(source)
            name = f"{arcname}/{rel.as_posix()}"
            archive.add(path, arcname=name, recursive=False, filter=_tar_filter)
            files.append({"path": name, "size": path.stat().st_size, "sha256": _sha256(path)})


def _tar_filter(info: tarfile.TarInfo) -> tarfile.TarInfo:
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    return info


class BackupManager:
    def __init__(self, config: Any) -> None:
        self.config = config
        self.root = Path(config.backup_root)
        self.root.mkdir(parents=True, exist_ok=True)

    def _id(self) -> str:
        return "bkp_" + uuid.uuid4().hex

    def _paths(self, backup_id: str) -> tuple[Path, Path]:
        if not backup_id.startswith("bkp_") or not all(
            ch in "0123456789abcdef" for ch in backup_id[4:]
        ):
            raise BackupError("invalid backup id", "validation")
        return self.root / f"{backup_id}.tar.gz", self.root / f"{backup_id}.json"

    def list(self) -> list[dict[str, Any]]:
        result = []
        for manifest_path in sorted(self.root.glob("bkp_*.json")):
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(manifest, dict):
                result.append(manifest)
        return sorted(result, key=lambda item: str(item.get("created_at") or ""), reverse=True)

    def create(self, scopes: Iterable[str] | None = None) -> dict[str, Any]:
        selected = set(scopes or ("agent_config", "agent_data"))
        unknown = selected - ALLOWED_SCOPES
        if unknown:
            raise BackupError("unsupported backup scope", "validation")
        backup_id = self._id()
        archive_path, manifest_path = self._paths(backup_id)
        files: list[dict[str, Any]] = []
        with tarfile.open(archive_path, "w:gz") as archive:
            if "agent_config" in selected and Path(self.config.config_path).is_file():
                _add_path(
                    archive,
                    Path(self.config.config_path),
                    "config/config.json",
                    files,
                )
            if "agent_data" in selected:
                data = Path(self.config.data_dir)
                # Exclude the backup directory itself; never recursively archive.
                for child in sorted(data.iterdir()) if data.exists() else []:
                    if child.name == "backups":
                        continue
                    if child.is_symlink():
                        continue
                    _add_path(archive, child, f"data/{child.name}", files)
        if not files:
            archive_path.unlink(missing_ok=True)
            raise BackupError("no agent data is available to back up", "empty")
        manifest = {
            "backup_id": backup_id,
            "server_id": str(self.config.server_id),
            "agent_version": str(self.config.agent_version),
            "backup_version": AGENT_BACKUP_VERSION,
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "scopes": sorted(selected),
            "files": files,
            "archive_size": archive_path.stat().st_size,
            "sha256": _sha256(archive_path),
        }
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        try:
            manifest_path.chmod(0o600)
            archive_path.chmod(0o600)
        except OSError:
            pass
        return manifest

    def verify(self, backup_id: str) -> dict[str, Any]:
        archive_path, manifest_path = self._paths(backup_id)
        if not archive_path.is_file() or not manifest_path.is_file():
            raise BackupError("backup not found", "not_found")
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise BackupError("backup manifest is malformed", "manifest") from exc
        if manifest.get("server_id") != self.config.server_id:
            raise BackupError("backup belongs to another server", "identity")
        if int(manifest.get("backup_version") or 0) != AGENT_BACKUP_VERSION:
            raise BackupError("backup version is not supported", "version")
        if manifest.get("sha256") != _sha256(archive_path):
            raise BackupError("backup checksum mismatch", "checksum")
        if archive_path.stat().st_size > MAX_ARCHIVE_BYTES:
            raise BackupError("backup archive is too large", "size")
        try:
            with tarfile.open(archive_path, "r:gz") as archive:
                members = archive.getmembers()
                for member in members:
                    if not _safe_member(member.name) or not (
                        member.isfile() or member.isdir()
                    ):
                        raise BackupError("unsafe archive member", "traversal")
        except tarfile.TarError as exc:
            raise BackupError("backup archive is unreadable", "archive") from exc
        return manifest

    def restore(self, backup_id: str, *, confirm: bool = False) -> dict[str, Any]:
        if not confirm:
            raise BackupError("restore requires explicit confirmation", "confirmation")
        manifest = self.verify(backup_id)
        # A pre-restore backup is mandatory and must be created before extraction.
        pre = self.create(manifest.get("scopes") or ("agent_config", "agent_data"))
        archive_path, _ = self._paths(backup_id)
        with tempfile.TemporaryDirectory(prefix="cfp-agent-restore-") as temporary:
            extract = Path(temporary)
            with tarfile.open(archive_path, "r:gz") as archive:
                for member in archive.getmembers():
                    if not _safe_member(member.name) or not (
                        member.isfile() or member.isdir()
                    ):
                        raise BackupError("unsafe archive member", "traversal")
                    target = (extract / member.name).resolve()
                    if extract.resolve() not in target.parents and target != extract.resolve():
                        raise BackupError("archive extraction escaped staging", "traversal")
                archive.extractall(extract)
            config_source = extract / "config" / "config.json"
            if config_source.is_file() and "agent_config" in manifest.get("scopes", []):
                target = Path(self.config.config_path)
                target.parent.mkdir(parents=True, exist_ok=True)
                temporary_target = target.with_name(f".{target.name}.restore")
                # Never roll the bearer token back to an old value behind the
                # client's back; the current token hash is an auth invariant.
                try:
                    restored = json.loads(config_source.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    restored = {}
                if isinstance(restored, dict):
                    restored["token"] = self.config.token
                    temporary_target.write_text(
                        json.dumps(restored, indent=2) + "\n", encoding="utf-8"
                    )
                else:
                    temporary_target.write_bytes(config_source.read_bytes())
                try:
                    temporary_target.chmod(0o600)
                except OSError:
                    pass
                os.replace(temporary_target, target)
            data_source = extract / "data"
            if data_source.is_dir() and "agent_data" in manifest.get("scopes", []):
                data_target = Path(self.config.data_dir)
                for child in data_source.iterdir():
                    if child.name == "backups":
                        continue
                    destination = data_target / child.name
                    if child.is_dir():
                        for item in sorted(child.rglob("*")):
                            if item.is_file():
                                rel = item.relative_to(child)
                                out = destination / rel
                                out.parent.mkdir(parents=True, exist_ok=True)
                                temporary_out = out.with_name(f".{out.name}.restore")
                                temporary_out.write_bytes(item.read_bytes())
                                os.replace(temporary_out, out)
                    elif child.is_file():
                        data_target.mkdir(parents=True, exist_ok=True)
                        temporary_out = destination.with_name(f".{destination.name}.restore")
                        temporary_out.write_bytes(child.read_bytes())
                        os.replace(temporary_out, destination)
        return {
            "status": "restored",
            "backup_id": backup_id,
            "pre_restore_backup_id": pre.get("backup_id"),
            "requires_restart": True,
        }


__all__ = ["AGENT_BACKUP_VERSION", "ALLOWED_SCOPES", "BackupError", "BackupManager"]
