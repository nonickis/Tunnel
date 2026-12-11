"""User-facing management of stored source generations.

The merge engine already owns publication, rollback material (``.prev``) and
strict verification; this module only exposes those facts and the two safe
restore operations to the UI.  It never re-implements comparison, hashing or
atomic replacement.
"""

from __future__ import annotations

import json
import shutil
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .paths import default_reference_source
from .source_db import inspect_source_file
from .source_history import (
    GENERATION_EXPORTED,
    GENERATION_RESTORED,
    GENERATION_VERIFICATION_FAILED,
    SourceHistory,
)
from .sources.merge import (
    MergedPrefix,
    MergedProviderInfo,
    MergedSourceResult,
    MergeError,
    acquire_merged_lock,
    merged_paths,
    restore_previous_generation,
    save_merged_result,
    verify_merged,
    verify_previous_generation,
)
from .stage1 import parse_networks_bytes

KINDS = ("active", "backup", "bundled")


class GenerationError(RuntimeError):
    """The requested generation is missing, invalid or cannot be restored."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _summary(verification: Any, active: Path | None = None) -> dict[str, Any]:
    manifest = verification.manifest or {}
    size = None
    if active is not None:
        try:
            size = active.stat().st_size
        except OSError:
            size = None
    return {
        "ok": bool(verification.ok),
        "reason": verification.reason,
        "sha256": verification.active_sha256,
        "generated_at": manifest.get("generated_at"),
        "source_count": len(manifest.get("sources") or []),
        "unique_prefixes": manifest.get("unique_prefixes"),
        "size": size,
        "complete": verification.complete,
        "result": verification.result,
        "pending": verification.pending,
        "manifest_state": verification.manifest_state,
        "problems": list(verification.problems),
    }


@dataclass(frozen=True)
class GenerationStatus:
    kind: str
    ok: bool
    reason: str
    sha256: str | None = None
    prefixes: int | None = None
    size: int | None = None
    generated_at: str | None = None
    source_count: int | None = None
    complete: bool | None = None
    result: str | None = None
    path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "ok": self.ok,
            "reason": self.reason,
            "sha256": self.sha256,
            "unique_prefixes": self.prefixes,
            "size": self.size,
            "generated_at": self.generated_at,
            "source_count": self.source_count,
            "complete": self.complete,
            "result": self.result,
            "path": self.path,
        }


class GenerationManager:
    def __init__(
        self,
        *,
        root: Path | None = None,
        bundled_dir: Path | None = None,
        history: SourceHistory | None = None,
        profile_name: str = "",
    ) -> None:
        self.root = Path(root) if root is not None else None
        self.bundled_dir = Path(bundled_dir) if bundled_dir is not None else None
        self.paths = merged_paths(self.root)
        self.history = history
        self.profile_name = profile_name or ""

    def _record(self, action: str, detail: str = "") -> None:
        if self.history is not None:
            self.history.record(action, profile=self.profile_name, detail=detail)

    def _bundled_path(self) -> Path:
        if self.bundled_dir is not None:
            candidate = Path(self.bundled_dir) / "drunkleen_ipv4.txt"
            if candidate.is_file():
                return candidate
        return default_reference_source()

    # ------------------------------------------------------------------ status
    def status(self) -> dict[str, GenerationStatus]:
        active = verify_merged(self.paths)
        backup = verify_previous_generation(self.paths)
        bundled_path = self._bundled_path()
        bundled = inspect_source_file(bundled_path, 0)
        return {
            "active": GenerationStatus(
                kind="active",
                ok=active.ok,
                reason=active.reason,
                sha256=active.active_sha256,
                prefixes=(active.manifest or {}).get("unique_prefixes"),
                size=_summary(active, self.paths.active)["size"],
                generated_at=(active.manifest or {}).get("generated_at"),
                source_count=len((active.manifest or {}).get("sources") or []),
                complete=active.complete,
                result=active.result,
                path=str(self.paths.active) if self.paths.active.is_file() else None,
            ),
            "backup": GenerationStatus(
                kind="backup",
                ok=backup.ok,
                reason=backup.reason,
                sha256=backup.active_sha256,
                prefixes=(backup.manifest or {}).get("unique_prefixes"),
                size=_summary(backup, self.paths.previous_active)["size"],
                generated_at=(backup.manifest or {}).get("generated_at"),
                source_count=len((backup.manifest or {}).get("sources") or []),
                complete=backup.complete,
                result=backup.result,
                path=str(self.paths.previous_active)
                if self.paths.previous_active.is_file()
                else None,
            ),
            "bundled": GenerationStatus(
                kind="bundled",
                ok=bundled.valid,
                reason=bundled.error or "bundled reference",
                sha256=bundled.sha256,
                prefixes=bundled.prefixes if bundled.valid else None,
                size=bundled.bytes,
                generated_at=None,
                source_count=1 if bundled.valid else 0,
                complete=True if bundled.valid else None,
                result="complete" if bundled.valid else None,
                path=str(bundled_path) if bundled_path.is_file() else None,
            ),
        }

    def verify(self, kind: str) -> dict[str, Any]:
        if kind not in KINDS:
            raise GenerationError(f"unknown generation kind {kind!r}")
        status = self.status()[kind]
        if not status.ok:
            self._record(
                GENERATION_VERIFICATION_FAILED,
                f"{kind}: {status.reason}",
            )
        return status.to_dict()

    def manifest(self) -> dict[str, Any] | None:
        verification = verify_merged(self.paths)
        return verification.manifest

    def provenance(self) -> dict[str, Any]:
        manifest = self.manifest() or {}
        return {
            "sources": list(manifest.get("sources") or []),
            "errors": list(manifest.get("errors") or []),
            "complete": manifest.get("complete"),
            "result": manifest.get("result"),
            "generated_at": manifest.get("generated_at"),
        }

    # ----------------------------------------------------------------- restore
    def restore(self, kind: str) -> dict[str, Any]:
        """Restore ``backup`` or ``bundled``; never restores an unverified copy."""
        if kind == "backup":
            try:
                _, verification = restore_previous_generation(self.paths)
            except MergeError as exc:
                self._record(GENERATION_VERIFICATION_FAILED, f"backup: {exc}")
                raise GenerationError(str(exc)) from None
            self._record(GENERATION_RESTORED, f"backup: {verification.active_sha256}")
            return {
                "ok": verification.ok,
                "kind": "backup",
                "sha256": verification.active_sha256,
                "unique_prefixes": (verification.manifest or {}).get("unique_prefixes"),
            }
        if kind != "bundled":
            raise GenerationError("restore supports 'backup' and 'bundled' only")

        path = self._bundled_path()
        inspection = inspect_source_file(path, 0)
        if not inspection.valid or not inspection.sha256:
            self._record(GENERATION_VERIFICATION_FAILED, "bundled: invalid file")
            raise GenerationError(
                f"bundled generation is not usable: {inspection.error or 'invalid'}"
            )
        data = path.read_bytes()
        prefixes = sorted({str(item) for item in parse_networks_bytes(data)})
        if not prefixes:
            raise GenerationError("bundled generation contains no usable prefixes")
        result = MergedSourceResult(
            prefixes=tuple(
                MergedPrefix(cidr=cidr, providers=("bundled",)) for cidr in prefixes
            ),
            providers=(
                MergedProviderInfo(
                    provider_id="bundled",
                    kind="bundled",
                    sha256=inspection.sha256,
                    prefixes=len(prefixes),
                    version=inspection.version,
                    status="ok",
                ),
            ),
            errors=(),
            generated_at=_now(),
        )
        lock = acquire_merged_lock(self.paths)
        try:
            save_merged_result(result, paths=self.paths)
            verification = verify_merged(self.paths)
            if not verification.ok or verification.active_sha256 != result.sha256:
                self._record(
                    GENERATION_VERIFICATION_FAILED,
                    f"bundled: {verification.reason}",
                )
                raise GenerationError(
                    "the restored bundled generation did not verify: "
                    f"{verification.reason}"
                )
        finally:
            lock.release()
        self._record(GENERATION_RESTORED, f"bundled: {result.sha256}")
        return {
            "ok": True,
            "kind": "bundled",
            "sha256": result.sha256,
            "unique_prefixes": result.unique_prefixes,
        }

    # ------------------------------------------------------------------ export
    def export(self, kind: str, target: Path | str) -> dict[str, Any]:
        """Copy a verified generation (prefix file + manifest) to a directory."""
        if kind not in KINDS:
            raise GenerationError(f"unknown generation kind {kind!r}")
        status = self.status()[kind]
        if not status.ok:
            self._record(
                GENERATION_VERIFICATION_FAILED, f"{kind}: {status.reason}"
            )
            raise GenerationError(f"{kind} generation is not usable: {status.reason}")
        directory = Path(target)
        directory.mkdir(parents=True, exist_ok=True)
        written: list[str] = []
        if kind == "bundled":
            source = self._bundled_path()
            destination = directory / "bundled.txt"
            shutil.copy2(source, destination)
            written.append(str(destination))
        else:
            verification = (
                verify_merged(self.paths)
                if kind == "active"
                else verify_previous_generation(self.paths)
            )
            source_active = (
                self.paths.active if kind == "active" else self.paths.previous_active
            )
            destination = directory / f"{kind}.txt"
            shutil.copy2(source_active, destination)
            manifest_path = directory / f"{kind}.manifest.json"
            manifest_path.write_text(
                json.dumps(verification.manifest or {}, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
            written.extend([str(destination), str(manifest_path)])
        self._record(GENERATION_EXPORTED, f"{kind}: {status.sha256 or 'bundled'}")
        return {"ok": True, "kind": kind, "files": written}


__all__ = [
    "GenerationError",
    "GenerationManager",
    "GenerationStatus",
    "KINDS",
]
