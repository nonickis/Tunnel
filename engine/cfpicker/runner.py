"""Scanner orchestration: Stage 1 -> 1.5 -> 2 -> upload.

The GUI and the CLI both call :class:`Scanner`, so there is exactly one
pipeline implementation.  All progress is reported through ``on_event`` with
plain dictionaries; nothing secret is ever put into an event.
"""

from __future__ import annotations

import asyncio
import json
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from collections import Counter

from .config import Profile
from .paths import app_data_dir, artifacts_dir, default_reference_source, logs_dir
from .stage1 import build_pool, inspect_source, parse_networks, run_stage1, write_json_atomic
from .stage2 import run_stage2, summarize_stage2
from .stage2_checkpoint import is_confirmed_pass, pair_fingerprint
from .source_db import inspect_source_file
from .sources.merge import MergeBusyError
from .source_history import MERGE_COMPLETED, SourceHistory
from .source_manager import source_root_for_profile
from .sources.registry import SOURCES_FILE_NAME, SourceConfigError, load_specs
from .stage1_sources import (
    PreparedStage1Source,
    Stage1SourcesPolicyError,
    Stage1SourcesPublishError,
    Stage1SourcesRecoveryError,
    Stage1SourcesUnavailableError,
    prepare_stage1_source,
)
from .stage2_pool import PoolSettings, build_pool as build_transport_pools
from .tls import run_stage1_5
from .uploader import UploadResult, prepare_payload_from_pool, upload_results

EventFn = Callable[[dict[str, Any]], None]

#: Durable Stage 2 checkpoint inside the scan ``workdir`` - survives a restart
#: and belongs to this artifact directory (never a throw-away temp dir).
STAGE2_CHECKPOINT_NAME = "stage2_checkpoint.jsonl"

#: Base name of this run's immutable copy of the prefix list (read by Stage 1
#: only).  A random suffix is added so two runs sharing a workdir never
#: overwrite each other's snapshot.
STAGE1_SNAPSHOT_NAME = "stage1_source_snapshot"

#: Age after which an abandoned ``.<snapshot>...tmp`` file in a workdir is
#: removed.  Only unpublished temporary files are ever touched; a running scan
#: has no reason to keep one for this long.
STAGE1_SNAPSHOT_TEMP_MAX_AGE = 3600.0

#: Final per-transport pools and their formation statistics.
POOL_ARTIFACT = "pool.json"
POOL_SUMMARY_ARTIFACT = "pool_summary.json"


@dataclass
class Scanner:
    profile: Profile
    workdir: Path | None = None
    on_event: EventFn | None = None
    log_path: Path | None = None
    #: Injectable HTTP client for the source updater (tests, future GUI).
    source_client: Callable[..., Any] | None = None
    #: Root of the per-machine source store (``<root>/sources``).  ``None``
    #: means the user's app-data directory; portable installs and tests point
    #: it elsewhere.  ``sources.json`` is read from ``<root>/sources``.
    sources_root: Path | None = None
    #: Bundled resources directory; ``None`` means the engine's own data.
    bundled_dir: Path | None = None
    #: Optional durable history sink (GUI/Android pass the profile's history).
    source_history: SourceHistory | None = None

    cancel_event: threading.Event = field(default_factory=threading.Event, repr=False)
    report: dict[str, Any] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        self.workdir = Path(self.workdir or artifacts_dir())
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.log_path = self.log_path or (logs_dir() / "scanner.log")

    # ------------------------------------------------------------------ utils
    def emit(self, event: str, **data: Any) -> None:
        if self.on_event:
            self.on_event({"event": event, **data})
        self.log(event, **data)

    def log(self, event: str, **data: Any) -> None:
        line = json.dumps(
            {
                "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "event": event,
                **{k: v for k, v in data.items() if k not in {"attempts"}},
            },
            ensure_ascii=False,
        )
        try:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        except OSError:
            pass

    def cancelled(self) -> bool:
        return self.cancel_event.is_set()

    def cancel(self) -> None:
        self.cancel_event.set()
        self.emit("cancelled")

    # --------------------------------------------------------------- pipeline
    def scan_stage1(
        self,
        source: Path | None = None,
        max_ips: int | None = None,
        *,
        offline: bool | None = None,
    ) -> list[dict[str, Any]]:
        """Discover candidates from the automatic or a user-provided source.

        Without an explicit source (CLI ``--source`` or ``profile.stage1.source``)
        the ``sources.json`` registry decides: one provider (``single``) or
        several (``merge``), online or ``offline``, all through
        :func:`prepare_stage1_source`.  A missing registry means the existing
        DrunkLeen database, exactly as before.  The prepared generation is copied
        to this run's own snapshot and Stage 1 reads only that copy, so a
        concurrent run publishing later cannot change the input mid-scan.

        A user file is always used as-is: no registry, no download, no copy into
        the managed store and no snapshot.  ``offline`` skips HTTP entirely; it
        is an internal switch, not a CLI/GUI option yet.
        """
        cfg = self.profile.stage1
        offline = self._effective_offline(offline)
        if max_ips:
            cfg.max_ips = int(max_ips)
        if self.cancelled():
            # A stopped scan must not download or merge anything: there is no
            # consumer for the result and the store should stay untouched.
            self.emit("stage1_cancelled", source=None)
            return []
        manual = Path(source) if source else (Path(cfg.source) if cfg.source else None)
        prepared: PreparedStage1Source | None = None
        if manual is not None:
            src, source_object = self._manual_source(manual)
        else:
            src, source_object, prepared = self._automatic_source(offline=offline)
        update_status = source_object["update_status"]
        self.emit(
            "stage1_start",
            source=str(src),
            source_kind=source_object["kind"],
            source_version=source_object.get("version"),
            update_status=update_status,
            max_ips=cfg.max_ips,
            strict=cfg.strict,
        )
        stage1_done = False
        try:
            if self.cancelled():
                # Cancelled while the source was prepared: Stage 1 never starts.
                self.emit("stage1_cancelled", source=str(src))
                return []
            outcome = asyncio.run(
                run_stage1(
                    cfg,
                    src,
                    on_progress=lambda e: self.emit(**e),
                    cancelled=self.cancelled,
                )
            )
            source_object.update(
                {
                    # Legacy SourceInfo field: when Stage 1 actually read the file
                    # in this run (never the update-check time).
                    "loaded_at": outcome.source.loaded_at,
                    "sha256": source_object.get("sha256") or outcome.source.sha256,
                    "prefixes": source_object.get("prefixes") or outcome.source.prefixes,
                    "bytes": source_object.get("bytes") or outcome.source.bytes,
                    "version": source_object.get("version")
                    or f"sha256:{outcome.source.sha256}",
                    "path": str(src),
                }
            )
            self.report["source"] = source_object
            self.report["stage1"] = outcome.candidates
            self.report["stage1_stats"] = outcome.stats()
            # stage1.json stays a plain list: the CLI, GUI and Android load it.
            write_json_atomic(self.workdir / "stage1.json", outcome.candidates)
            self.emit("stage1_done", **outcome.stats())
            stage1_done = True
        finally:
            # Only now, after Stage 1 read the file: the run no longer needs its
            # snapshot and the shared generation is never touched.  The report
            # says whether that copy is still on disk, so it stays readable
            # after the file itself is gone.
            removed = self._discard_snapshot(prepared)
            if prepared is not None and prepared.snapshot_path is not None:
                source_object["snapshot_removed"] = removed
                section = self.report.get("sources")
                if isinstance(section, dict):
                    section["snapshot_removed"] = removed
                stats_source = (self.report.get("stage1_stats") or {}).get("source")
                if isinstance(stats_source, dict):
                    # ``stage1_stats.source.path`` names the same removed file;
                    # the flag keeps that document honest as well.
                    stats_source["snapshot_removed"] = removed
        if stage1_done:
            # Written after the cleanup so the document never claims a snapshot
            # is still present when it has already been removed.
            write_json_atomic(self.workdir / "stage1_source.json", source_object)
        return outcome.candidates

    # ----------------------------------------------------------- source db
    def _manual_source(self, path: Path) -> tuple[Path, dict[str, Any]]:
        """Validate a user-provided CIDR list; never copy, replace or download."""
        inspection = inspect_source_file(path)
        if not inspection.valid:
            raise RuntimeError(
                f"manual source is not usable: {path} ({inspection.error})"
            )
        # A manual file bypasses the registry entirely: no merge, no snapshot.
        self.report["sources"] = {
            "mode": "manual",
            "offline": False,
            "config": None,
            "active_ids": [],
            "snapshot": None,
            "generation": None,
            "sha256": inspection.sha256,
            "unique_prefixes": inspection.prefixes,
            "complete": True,
            "partial": False,
            "providers": [],
        }
        self.report["merged"] = None
        self.report["merge_errors"] = []
        source = {
            "kind": "manual",
            "path": str(path),
            "source_url": None,
            "version": inspection.version,
            "sha256": inspection.sha256,
            "prefixes": inspection.prefixes,
            "bytes": inspection.bytes,
            "fetched_at": None,
            "checked_at": inspection.checked_at,
            "loaded_at": None,  # set from SourceInfo once Stage 1 read the file
            "update_status": "manual",
            "update_error": None,
            "fallback_reason": None,
            # Additive and always present: a manual file is never snapshotted.
            "mode": "manual",
            "snapshot": False,
            "generation_path": None,
            "config_path": None,
            "provider_count": 0,
        }
        return path, source

    def _sources_config_path(self) -> Path:
        root = Path(self.sources_root) if self.sources_root else app_data_dir()
        return root / "sources" / SOURCES_FILE_NAME

    def _snapshot_path(self) -> Path:
        """A fresh snapshot name inside this run's own workdir."""
        return self.workdir / f"{STAGE1_SNAPSHOT_NAME}.{uuid.uuid4().hex}.txt"

    def _cleanup_snapshot_temp(self) -> list[Path]:
        """Remove abandoned snapshot temporaries from this run's workdir.

        Only unpublished ``.<snapshot>.<hex>.tmp`` files are considered - never
        a snapshot another run may be reading - and only when they are older
        than :data:`STAGE1_SNAPSHOT_TEMP_MAX_AGE`, so a concurrent run keeps
        its own in-flight copy.  Nothing outside ``workdir`` is touched.
        """
        removed: list[Path] = []
        moment = time.time()
        try:
            candidates = list(self.workdir.iterdir())
        except OSError:
            return removed
        for candidate in candidates:
            name = candidate.name
            if not name.startswith(f".{STAGE1_SNAPSHOT_NAME}.") or not name.endswith(".tmp"):
                continue
            if candidate.is_symlink() or not candidate.is_file():
                continue
            try:
                if moment - candidate.stat().st_mtime < STAGE1_SNAPSHOT_TEMP_MAX_AGE:
                    continue
                candidate.unlink()
            except OSError:
                continue
            removed.append(candidate)
        if removed:
            self.emit(
                "source_snapshot_cleanup",
                count=len(removed),
                paths=[str(path) for path in removed],
            )
        return removed

    def _effective_offline(self, offline: bool | None) -> bool:
        """Explicit caller choice wins; otherwise the profile preference."""
        if offline is not None:
            return bool(offline)
        section = getattr(self.profile, "sources", None)
        return bool(getattr(section, "offline", False))

    def _automatic_source(
        self, *, offline: bool
    ) -> tuple[Path, dict[str, Any], PreparedStage1Source]:
        """Prepare the automatic source through the registry and orchestrator.

        One code path for ``single`` and ``merge``; a missing ``sources.json``
        yields the DrunkLeen default.  The verified generation is copied to this
        run's snapshot while the merge lock is held, and that snapshot is what
        Stage 1 receives.
        """
        config_path = self._sources_config_path()
        section = getattr(self.profile, "sources", None)
        profile_config = None
        if section is not None and section.is_configured():
            try:
                profile_config = section.sources_config()
            except SourceConfigError as exc:
                self.emit(
                    "sources_config_invalid", path="<profile>", reason=str(exc)
                )
                self._record_source_failure(
                    None, config_path, offline, "config_invalid", str(exc)
                )
                raise RuntimeError(
                    f"profile sources configuration is invalid: {exc}"
                ) from exc
            config = profile_config
            config_label = "<profile>"
            root = self.sources_root
            if root is None:
                root = source_root_for_profile(self.profile)
        else:
            try:
                config = load_specs(config_path)
            except SourceConfigError as exc:
                self.emit(
                    "sources_config_invalid", path=str(config_path), reason=str(exc)
                )
                self._record_source_failure(
                    None, config_path, offline, "config_invalid", str(exc)
                )
                raise RuntimeError(
                    f"sources configuration is invalid: {exc}"
                ) from exc
            config_label = str(config_path) if config_path.exists() else None
            root = self.sources_root

        self._cleanup_snapshot_temp()
        snapshot = self._snapshot_path()
        self.emit(
            "source_prepare",
            mode=config.mode,
            offline=offline,
            config=config_label,
            sources=[spec.id for spec in config.active_sources()],
        )
        try:
            prepared = prepare_stage1_source(
                config,
                root=root,
                bundled_dir=self.bundled_dir,
                snapshot=snapshot,
                offline=offline,
                client=self.source_client,
                fallback_policy=(
                    section.fallback_policy if section is not None else "auto"
                ),
                partial_policy=(
                    section.partial_policy if section is not None else "allow"
                ),
            )
        except Stage1SourcesPolicyError as exc:
            # Nothing was published: the candidate was rejected before the
            # active generation could be replaced.
            self._record_source_failure(
                config, config_path, offline, f"policy_{exc.policy}", str(exc)
            )
            if exc.policy == "fallback":
                self.emit(
                    "source_fallback_refused",
                    reason=str(exc),
                    providers=list(exc.providers),
                )
            else:
                self.emit(
                    "source_partial_refused",
                    reason=str(exc),
                    failed=list(exc.providers),
                )
            raise RuntimeError(f"source policy rejected the candidate: {exc}") from exc
        except MergeBusyError as exc:
            # Another scan is publishing right now; retrying is the caller's
            # decision, reporting its data as this run's would be wrong.
            self._record_source_failure(config, config_path, offline, "busy", str(exc))
            self.emit("source_busy", reason=str(exc))
            raise RuntimeError(
                f"another scan is preparing the prefix source: {exc}"
            ) from exc
        except Stage1SourcesUnavailableError as exc:
            self._record_source_failure(
                config, config_path, offline, "unavailable", str(exc)
            )
            self.emit("source_unavailable", reason=str(exc))
            raise RuntimeError(f"no usable source for stage 1: {exc}") from exc
        except Stage1SourcesPublishError as exc:
            self._record_source_failure(
                config, config_path, offline, "publish_failed", str(exc)
            )
            self.emit(
                "source_publish_failed",
                reason=str(exc),
                problems=list(exc.problems),
            )
            raise RuntimeError(
                f"the prefix source could not be published: {exc}"
            ) from exc
        except Stage1SourcesRecoveryError as exc:
            self._record_source_failure(
                config, config_path, offline, "recovery_failed", str(exc)
            )
            self.emit("source_recovery_failed", reason=str(exc), status=exc.status)
            raise RuntimeError(f"the prefix store cannot be used: {exc}") from exc

        source = self._prepared_source_object(
            prepared,
            offline=offline,
            config_path=config_path,
            config_label=config_label,
        )
        self.report["sources"] = {
            "mode": prepared.mode,
            "offline": offline,
            "config": source["config_path"],
            "active_ids": [provider.provider_id for provider in prepared.providers],
            "snapshot": str(prepared.snapshot_path) if prepared.snapshot_path else None,
            "generation": str(prepared.generation_path),
            "sha256": prepared.sha256,
            "unique_prefixes": prepared.unique_prefixes,
            "complete": prepared.complete,
            "partial": prepared.partial,
            "providers": [provider.to_dict() for provider in prepared.providers],
        }
        manifest = prepared.manifest or {}
        # Provenance stays in the merged manifest: report.json only summarises.
        self.report["merged"] = {
            "schema_version": prepared.schema_version,
            "generated_at": prepared.generated_at,
            "result": manifest.get("result"),
            "complete": prepared.complete,
            "partial": prepared.partial,
            "path": str(prepared.generation_path),
            "sha256": prepared.sha256,
            "bytes": prepared.bytes,
            "unique_prefixes": prepared.unique_prefixes,
            "source_count": manifest.get("source_count", len(prepared.providers)),
            "error_count": len(prepared.errors),
            "sources": manifest.get("sources", []),
            "errors": manifest.get("errors", []),
        }
        self.report["merge_errors"] = [error.to_dict() for error in prepared.errors]
        self.emit(
            "source_ready",
            mode=prepared.mode,
            offline=offline,
            complete=prepared.complete,
            partial=prepared.partial,
            unique_prefixes=prepared.unique_prefixes,
            providers=len(prepared.providers),
            failed=[error.provider_id for error in prepared.errors],
        )
        if self.source_history is not None:
            self.source_history.record(
                MERGE_COMPLETED,
                profile=getattr(self.profile, "profile_id", "") or "",
                detail=(
                    f"{prepared.mode} {'offline' if offline else 'online'}: "
                    f"{prepared.unique_prefixes} CIDR, "
                    f"{'partial' if prepared.partial else 'complete'}"
                ),
                sha256=prepared.sha256,
                providers=len(prepared.providers),
                failed=len(prepared.errors),
                complete=prepared.complete,
            )
        for provider in prepared.providers:
            if not provider.ok:
                self.emit(
                    "source_provider_failed",
                    provider=provider.provider_id,
                    reason=provider.error,
                )
            elif provider.fallback_reason:
                self.emit(
                    "source_fallback",
                    provider=provider.provider_id,
                    kind=provider.storage,
                    reason=provider.fallback_reason,
                )
        return prepared.path, source, prepared

    def _record_source_failure(
        self,
        config: Any,
        config_path: Path,
        offline: bool,
        failure: str,
        reason: str,
    ) -> None:
        """Leave an honest report when no source could be prepared.

        The run still fails, but the report says which configuration and which
        failure it was, and claims no prefixes it never verified.
        """
        active = [spec.id for spec in config.active_sources()] if config is not None else []
        self.report["sources"] = {
            "mode": getattr(config, "mode", None),
            "offline": offline,
            "config": str(config_path) if config_path.exists() else None,
            "active_ids": active,
            "snapshot": None,
            "generation": None,
            "sha256": None,
            "unique_prefixes": 0,
            "complete": False,
            "partial": False,
            "providers": [],
            "failure": failure,
            "error": reason,
        }
        self.report["merged"] = None
        self.report["merge_errors"] = []

    def _prepared_source_object(
        self,
        prepared: PreparedStage1Source,
        *,
        offline: bool,
        config_path: Path,
        config_label: str | None = None,
    ) -> dict[str, Any]:
        """The legacy ``source`` report object, backed by the prepared result.

        Every pre-existing key keeps its meaning, and the additive keys say where
        the shared generation is and whether ``path`` is this run's snapshot.
        """
        providers = prepared.providers
        single = providers[0] if len(providers) == 1 and providers[0].ok else None
        if single is not None:
            update_status = single.status or "ok"
        elif offline:
            update_status = "offline"
        else:
            update_status = "partial" if prepared.partial else "merged"
        update_error = single.error if single is not None else None
        if update_error is None and prepared.errors:
            update_error = prepared.errors[0].reason
        return {
            "kind": (single.storage or single.kind) if single is not None else "merged",
            "path": str(prepared.path),
            "source_url": single.url if single is not None else None,
            "version": f"sha256:{prepared.sha256}",
            "sha256": prepared.sha256,
            "prefixes": prepared.unique_prefixes,
            "bytes": prepared.bytes,
            "fetched_at": single.fetched_at if single is not None else None,
            "checked_at": (
                single.checked_at if single is not None else prepared.generated_at
            ),
            "loaded_at": None,  # set from SourceInfo once Stage 1 read the file
            "update_status": update_status,
            "update_error": update_error,
            "fallback_reason": single.fallback_reason if single is not None else None,
            # Additive: the registry run behind this file.
            "mode": prepared.mode,
            "offline": offline,
            "snapshot": prepared.snapshot_path is not None,
            # The snapshot exists only for the duration of Stage 1; the report
            # says so even before the file is removed.
            "snapshot_lifetime": "stage1" if prepared.snapshot_path else None,
            "generation_path": str(prepared.generation_path),
            "config_path": (
                config_label
                if config_label is not None
                else (str(config_path) if config_path.exists() else None)
            ),
            "provider_count": len(providers),
        }

    def _discard_snapshot(self, prepared: PreparedStage1Source | None) -> bool:
        """Delete only this run's own snapshot; ``True`` when it was removed."""
        if prepared is None or prepared.snapshot_path is None:
            return False
        path = Path(prepared.snapshot_path)
        if path.parent != self.workdir:
            return False
        if not (path.name.startswith(f"{STAGE1_SNAPSHOT_NAME}.") and path.suffix == ".txt"):
            return False  # never remove anything that is not this run's snapshot
        try:
            if not path.exists() and not path.is_symlink():
                return False
            path.unlink()
        except OSError as exc:
            # A leftover copy is harmless; failing the run over it is not.
            self.emit(
                "source_snapshot_cleanup_failed",
                path=str(path),
                reason=f"{type(exc).__name__}: {exc}",
            )
            return False
        self.emit("source_snapshot_removed", path=str(path))
        return True

    def screen_tls(
        self,
        candidates: list[dict[str, Any]],
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        if limit:
            candidates = candidates[: int(limit)]
        self.emit("tls_start", candidates=len(candidates))
        results = asyncio.run(
            run_stage1_5(
                candidates,
                self.profile.transports,
                self.profile.tls,
                on_progress=lambda e: self.emit(**e),
                cancelled=self.cancelled,
            )
        )
        self.report["tls"] = results
        write_json_atomic(self.workdir / "stage1_5.json", results)
        ok = sum(1 for item in results if item["tls_ok"])
        self.emit("tls_done", tested=len(results), tls_ok=ok)
        return results

    def verify_e2e(
        self,
        tls_results: list[dict[str, Any]],
        top_n: int | None = None,
        max_pairs: int | None = None,
        resume: bool = True,
        recheck_failed: bool = False,
    ) -> list[dict[str, Any]]:
        """Run full-coverage Stage 2 for this workdir.

        The checkpoint lives in ``workdir/stage2_checkpoint.jsonl`` and is
        reused on the next run of the same artifact directory.  ``max_pairs``
        caps the total number of ``(ip, transport)`` pairs (``0``/``None`` =
        every pair via ``cfg.max_pairs``).  ``top_n`` is accepted for
        backwards compatibility only and is **never** forwarded: it used to
        keep just the fastest N candidates per transport.
        """
        if not self.profile.vless_uuid:
            raise RuntimeError("VLESS UUID is not configured in the profile")
        del top_n  # deprecated, intentionally ignored
        checkpoint = self.workdir / STAGE2_CHECKPOINT_NAME
        self.emit(
            "e2e_start",
            candidates=sum(1 for item in tls_results if item.get("tls_ok")),
            max_pairs=max_pairs if max_pairs is not None else self.profile.e2e.max_pairs,
            checkpoint=str(checkpoint),
            resume=resume,
            recheck_failed=recheck_failed,
        )
        results = run_stage2(
            self.profile,
            tls_results,
            cfg=self.profile.e2e,
            max_pairs=max_pairs,
            on_progress=lambda e: self.emit(**e),
            cancelled=self.cancelled,
            checkpoint_path=checkpoint,
            resume=resume,
            recheck_failed=recheck_failed,
        )
        rows = list(results)
        summary = dict(getattr(results, "summary", {}) or {})
        if not summary:
            summary = summarize_stage2([], rows, self.profile.e2e)
        summary["checkpoint"] = str(checkpoint)

        self.report["e2e"] = rows
        self.report["e2e_summary"] = summary
        # Keep the historical artifact format (a plain list) for GUI/Android.
        write_json_atomic(self.workdir / "stage2.json", rows)
        try:
            write_json_atomic(self.workdir / "stage2_summary.json", summary)
        except OSError as exc:
            # Never let a failed summary write look like a successful run.
            self.emit(
                "artifact_write_failed",
                artifact="stage2_summary.json",
                reason=f"{type(exc).__name__}: {exc}",
            )
            raise

        transports = summary.get("transports", {}) or {}
        passed = sum(int(bucket.get("pass", 0)) for bucket in transports.values())
        self.emit(
            "e2e_done",
            tested=len(rows),
            passed=passed,
            failed=summary.get("failed", 0),
            reused=summary.get("reused", 0),
            checked=summary.get("checked", 0),
            cancelled=summary.get("cancelled", 0),
        )
        self.build_pools(rows, summary)
        return rows

    def build_pools(
        self,
        e2e_results: list[dict[str, Any]],
        stage2_summary: dict[str, Any] | None = None,
        settings: PoolSettings | None = None,
    ) -> dict[str, Any]:
        """Build the final XHTTP/WS pools and write their artifacts.

        Uses :func:`stage2_pool.build_pool` unchanged: only strict PASS results
        with the current fingerprint are admitted, duplicates collapse and
        limits are applied per transport (``max_per_transport=0`` = no limit).
        A pool problem is recorded in the report but never destroys the Stage 2
        artifacts or the checkpoint.
        """
        cfg = self.profile.e2e
        stage2_summary = stage2_summary or self.report.get("e2e_summary") or {}
        settings = settings or PoolSettings(
            max_per_transport=0,
            require_fingerprint=True,
            expected_exit_ip=cfg.expected_exit_ip,
            transports=tuple(transport.name for transport in self.profile.transports),
        )
        fingerprints = {
            transport.name: pair_fingerprint(self.profile, transport, cfg)
            for transport in self.profile.transports
        }
        cancelled_jobs = int(stage2_summary.get("cancelled", 0) or 0)
        completed = int(stage2_summary.get("completed", 0) or 0)
        if cancelled_jobs or self.cancelled():
            status = "partial" if completed else "cancelled"
        else:
            status = "complete"

        try:
            pool = build_transport_pools(e2e_results, fingerprints, settings)
        except Exception as exc:  # noqa: BLE001 - pools are auxiliary
            reason = f"{type(exc).__name__}: {exc}"
            self.report["pool_error"] = reason
            self.emit("pool_failed", reason=reason)
            return {}

        transports = pool.get("transports", {}) or {}
        stats = pool.get("stats", {}) or {}
        payload = {
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "status": status,
            "partial": status != "complete",
            "fingerprints": fingerprints,
            "counts": {name: len(entries) for name, entries in transports.items()},
            **transports,
        }

        reasons = Counter(
            str(item.get("reason")) for item in (pool.get("rejected") or [])
        )
        # Counted on the Stage 2 input: a result can be a strict PASS and still
        # be dropped later for a stale fingerprint or a limit.
        strict_pass = sum(
            1
            for item in e2e_results
            if isinstance(item, dict)
            and is_confirmed_pass(item, settings.expected_exit_ip)
        )
        unique_after_dedup = sum(
            int(bucket.get("pass", 0)) + int(bucket.get("truncated", 0))
            for bucket in stats.values()
            if isinstance(bucket, dict)
        )
        summary_payload = {
            "generated_at": payload["generated_at"],
            "status": status,
            "partial": payload["partial"],
            "stage2": {
                "completed": completed,
                "reused": int(stage2_summary.get("reused", 0) or 0),
                "checked": int(stage2_summary.get("checked", 0) or 0),
                "cancelled": cancelled_jobs,
                "failed": int(stage2_summary.get("failed", 0) or 0),
            },
            "received": len(e2e_results),
            "strict_pass": strict_pass,
            "rejected": sum(int(bucket.get("rejected", 0)) for bucket in stats.values() if isinstance(bucket, dict)),
            "rejected_by_reason": dict(sorted(reasons.items())),
            "duplicates": int(stats.get("duplicates", 0) or 0),
            "stale_fingerprint": int(stats.get("stale_fingerprint", 0) or 0),
            "unique_after_dedup": unique_after_dedup,
            "truncated": {
                name: int((stats.get(name) or {}).get("truncated", 0))
                for name in transports
            },
            "pool": {name: len(entries) for name, entries in transports.items()},
            "fingerprints": fingerprints,
        }

        self.report["pool"] = payload
        self.report["pool_summary"] = summary_payload
        for name, body in (
            (POOL_ARTIFACT, payload),
            (POOL_SUMMARY_ARTIFACT, summary_payload),
        ):
            try:
                write_json_atomic(self.workdir / name, body)
            except OSError as exc:
                reason = f"{type(exc).__name__}: {exc}"
                self.report["pool_error"] = reason
                self.emit("artifact_write_failed", artifact=name, reason=reason)
                return payload

        self.emit(
            "pool_done",
            status=status,
            xhttp=payload["counts"].get("xhttp", 0),
            ws=payload["counts"].get("ws", 0),
            rejected=summary_payload["rejected"],
            stale_fingerprint=summary_payload["stale_fingerprint"],
        )
        return payload

    def upload(
        self, e2e_results: list[dict[str, Any]], payload: dict[str, Any] | None = None
    ) -> UploadResult:
        self.emit("upload_start")
        result = upload_results(
            self.profile.api_base,
            self.profile.api_token,
            e2e_results,
            device_name=self.profile.device_name,
            payload=payload,
        )
        self.report["upload"] = {
            "status": result.status,
            "accepted": result.accepted,
            "rejected": result.rejected,
            "duplicates": result.duplicates,
            "attempts": result.attempts,
        }
        self.emit(
            "upload_done",
            status=result.status,
            accepted=result.accepted,
            duplicates=result.duplicates,
        )
        return result

    def upload_from_pool(self, e2e_results: list[dict[str, Any]]) -> UploadResult | None:
        """Upload only nodes that the formed pool allows.

        ``pool.json`` is the single source of permitted nodes.  A missing or
        broken pool, a partial/cancelled pool or a pool whose entries do not
        match a strict Stage 2 result means no upload at all - never a fallback
        to sending every Stage 2 result.
        """
        pool = self.report.get("pool")
        if not isinstance(pool, dict) or not pool:
            return self._skip_upload("pool_missing")
        status = pool.get("status")
        if status in {"partial", "cancelled"} or self.cancelled():
            return self._skip_upload(f"pool_{status or 'cancelled'}")
        try:
            payload, stats = prepare_payload_from_pool(
                pool,
                e2e_results,
                device_name=self.profile.device_name,
                expected_exit_ip=self.profile.e2e.expected_exit_ip,
            )
        except Exception as exc:  # noqa: BLE001 - never fall back to all results
            return self._skip_upload(f"payload_preparation_failed: {type(exc).__name__}: {exc}")
        self.report["upload_prep"] = stats
        if not stats["prepared"]:
            return self._skip_upload("no_pooled_nodes")
        return self.upload(e2e_results, payload=payload)

    def _skip_upload(self, reason: str) -> None:
        self.report["upload_skipped"] = reason
        self.emit("upload_skipped", reason=reason)
        return None

    def full_scan(
        self,
        source: Path | None = None,
        max_ips: int | None = None,
        do_upload: bool = True,
        *,
        offline: bool | None = None,
    ) -> dict[str, Any]:
        started = datetime.now(timezone.utc).isoformat(timespec="seconds")
        started_mono = time.perf_counter()
        self.emit("scan_start", started_at=started)
        try:
            stage1 = self.scan_stage1(source, max_ips, offline=offline)
        except Exception as exc:
            # A failed Stage 1 still leaves a diagnostics record: no counts are
            # invented, but the source failure and the moment are preserved.
            reason = f"{type(exc).__name__}: {exc}"
            self.report.update(
                {
                    "started_at": started,
                    "finished_at": datetime.now(timezone.utc).isoformat(
                        timespec="seconds"
                    ),
                    "cancelled": self.cancelled(),
                    "engine_version": self.profile.version,
                    "stage1_error": reason,
                }
            )
            try:
                write_json_atomic(self.workdir / "report.json", self.report)
            except OSError:
                pass  # the original failure is what the caller needs
            self.emit("scan_failed", reason=reason)
            raise
        tls_results: list[dict[str, Any]] = []
        e2e_results: list[dict[str, Any]] = []
        upload_result: UploadResult | None = None
        e2e_error: str | None = None

        if stage1 and not self.cancelled():
            tls_results = self.screen_tls(stage1)
        if tls_results and not self.cancelled():
            try:
                e2e_results = self.verify_e2e(tls_results)
            except RuntimeError as exc:
                self.emit("e2e_skipped", reason=str(exc))
            except Exception as exc:  # noqa: BLE001 - previous stages must survive
                e2e_error = f"{type(exc).__name__}: {exc}"
                self.emit("e2e_failed", reason=e2e_error)
        if e2e_results and do_upload:
            try:
                upload_result = self.upload_from_pool(e2e_results)
            except Exception as exc:  # noqa: BLE001 - surfaced to the user
                self.emit("upload_failed", reason=f"{type(exc).__name__}: {exc}")
        elif do_upload:
            if self.cancelled():
                self._skip_upload("scan_cancelled")
            elif e2e_error:
                self._skip_upload("stage2_failed")
            else:
                self._skip_upload("no_stage2_results")

        e2e_summary = self.report.get("e2e_summary") or {}
        prep = self.report.get("upload_prep") or {}
        strict_pass = sum(
            1
            for item in e2e_results
            if is_confirmed_pass(item, self.profile.e2e.expected_exit_ip)
        )
        self.report.update(
            {
                "started_at": started,
                "finished_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "elapsed_s": round(time.perf_counter() - started_mono, 1),
                "cancelled": self.cancelled(),
                "engine_version": self.profile.version,
                "e2e_error": e2e_error,
                "stats": {
                    "stage1": len(stage1),
                    "tls_tested": len(tls_results),
                    "tls_ok": sum(1 for i in tls_results if i.get("tls_ok")),
                    "e2e_tested": len(e2e_results),
                    # A PASS is the full strict verdict, never a bare e2e_ok.
                    "e2e_pass": strict_pass,
                    "e2e_reused": int(e2e_summary.get("reused", 0) or 0),
                    "e2e_failed": int(e2e_summary.get("failed", 0) or 0),
                    "e2e_cancelled": int(e2e_summary.get("cancelled", 0) or 0),
                    "e2e_error": e2e_error,
                    "pool_xhttp": len((self.report.get("pool") or {}).get("xhttp", [])),
                    "pool_ws": len((self.report.get("pool") or {}).get("ws", [])),
                    "pool_error": self.report.get("pool_error"),
                    "pool_matched": int((prep or {}).get("matched", 0)),
                    "pool_strict_pass": int((prep or {}).get("strict_pass", 0)),
                    "pool_rejected_missing": int((prep or {}).get("rejected_missing", 0)),
                    "pool_rejected_fingerprint": int((prep or {}).get("rejected_fingerprint", 0)),
                    "pool_prepared": int((prep or {}).get("prepared", 0)),
                    "upload_skipped": self.report.get("upload_skipped"),
                    "uploaded": upload_result.accepted if upload_result else 0,
                },
            }
        )
        write_json_atomic(self.workdir / "report.json", self.report)
        write_json_atomic(self.workdir / "diagnostics.json", self.diagnostics())
        self.emit("scan_done", **self.report["stats"])
        return self.report

    def diagnostics(self) -> dict[str, Any]:
        """Secret-free diagnostics suitable for support requests."""
        stage1_stats = self.report.get("stage1_stats", {})
        return {
            "engine_version": self.profile.version,
            "platform": __import__("sys").platform,
            "api_base": self.profile.api_base,
            "transport_ports": {t.name: t.port for t in self.profile.transports},
            "xray_configured": bool(self.profile.xray_path),
            "uuid_configured": bool(self.profile.vless_uuid),
            "expected_exit_ip_configured": bool(self.profile.e2e.expected_exit_ip),
            "source_kind": (self.report.get("source") or {}).get("kind"),
            "source_version": (self.report.get("source") or {}).get("version"),
            "source_update_status": (self.report.get("source") or {}).get("update_status"),
            "stage1": {
                "strict": self.profile.stage1.strict,
                "max_ips": self.profile.stage1.max_ips,
                "timeouts": list(self.profile.stage1.timeouts),
                **({"source_sha256": stage1_stats.get("source", {}).get("sha256")} if stage1_stats else {}),
            },
            "counts": {
                "stage1": len(self.report.get("stage1", [])),
                "tls": len(self.report.get("tls", [])),
                "e2e": len(self.report.get("e2e", [])),
            },
            "errors": sorted(
                {
                    item.get("error")
                    for item in self.report.get("e2e", [])
                    if item.get("error")
                }
            ),
        }


def preview_pool(profile: Profile) -> dict[str, Any]:
    """Cheap helper used by ``cfpicker doctor`` without any network access."""
    source = Path(profile.stage1.source or default_reference_source())
    info = inspect_source(source)
    networks = parse_networks(source)
    pool = build_pool(networks, profile.stage1.ips_per_24, __import__("random").Random(1))
    return {
        **info.to_dict(),
        "pool_size": len(pool),
        "prefix16_count": len({".".join(ip.split(".")[:2]) for ip in pool}),
    }
