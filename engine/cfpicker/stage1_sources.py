"""One entry point that prepares the Stage 1 prefix source.

Stage 1 needs exactly one CIDR file.  This module turns the configured
providers into that file, whether there is one of them (``single``) or several
(``merge``), and whether the network may be used (``offline``) or not.  Both
modes go through the *same* publication path - the merge engine's
``<app data>/sources/_merged/active.txt`` + ``manifest.json`` - so there is only
one generation format, one verification and one recovery to maintain.

The run is a transaction over the merge directory:

1. take the single-writer lock (:func:`cfpicker.sources.merge.acquire_merged_lock`);
2. run recovery and refuse to continue on a manifest written by a newer build;
3. remove leftover temporary files of an interrupted run;
4. resolve every active provider, keeping the successful ones;
5. merge them into one canonical list with per-CIDR provenance;
6. save it as one generation (:func:`save_merged_result`);
7. verify it (:func:`verify_merged`) and return the path only when the stored
   generation is the one that was just built.

A long scan must not depend on the shared generation staying unchanged after
this function returns: another process may publish a new one.  Passing
``snapshot=...`` therefore copies the verified bytes to the caller's own file
while the lock is still held, checks that copy's SHA-256 and reports the
snapshot as ``path``.  The shared ``_merged/active.txt`` is still published and
remains in ``generation_path`` for diagnostics.

A failure at any step never returns a path: the caller gets a
:class:`Stage1SourcesError` instead.
"""

from __future__ import annotations

import hashlib
import os
import time
import uuid
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from .source_update import MAX_ATTEMPTS, MAX_BYTES, TIMEOUT_S, HttpClient
from .stage1 import parse_networks_bytes
from .sources.merge import (
    RECOVER_UNSUPPORTED_SCHEMA,
    MergeBusyError,
    MergeSaveError,
    MergeSourceError,
    MergeUnavailableError,
    MergedPaths,
    MergedSourceResult,
    MergedVerification,
    RecoveryReport,
    acquire_merged_lock,
    cleanup_merged_temp,
    merge_sources,
    merged_paths,
    recover_merged_report,
    safe_error_text,
    save_merged_result,
    verify_merged,
)
from .sources.registry import SourcesConfig
from .sources.spec import SourceSpec
from .sources.store import (
    ProviderStoreError,
    ProviderUnavailableError,
    ResolvedProviderSource,
    resolve_provider_source,
)

#: Publication modes.  ``single`` and ``merge`` differ only in how many
#: providers the configuration activates; the pipeline is identical.
MODE_SINGLE = "single"
MODE_MERGE = "merge"


class Stage1SourcesError(RuntimeError):
    """Stage 1 cannot be given a source; nothing unverified is returned."""


class Stage1SourcesUnavailableError(Stage1SourcesError):
    """No provider produced a usable prefix list.

    ``failures`` maps provider id to the (already scrubbed) reason, so every
    provider that was tried is accounted for.
    """

    def __init__(
        self,
        failures: Mapping[str, str] | None = None,
        *,
        reason: str | None = None,
    ) -> None:
        self.failures = dict(failures or {})
        if reason is not None:
            self.reason = reason
        elif self.failures:
            parts = ", ".join(
                f"{provider_id}: {code}"
                for provider_id, code in sorted(self.failures.items())
            )
            self.reason = f"no usable provider source for stage 1 ({parts})"
        else:
            self.reason = "no usable provider source for stage 1"
        super().__init__(self.reason)


class Stage1SourcesRecoveryError(Stage1SourcesError):
    """The merge directory cannot be used safely yet.

    Raised with ``status="unsupported_schema_version"`` when ``manifest.json``
    was written by a newer build: that generation is never overwritten, so the
    only safe answer is to stop.
    """

    def __init__(self, report: RecoveryReport) -> None:
        self.report = report
        self.status = report.status
        super().__init__(
            f"merge directory is not usable: {report.status}"
            + (f" ({report.detail})" if report.detail else "")
        )


class Stage1SourcesPolicyError(Stage1SourcesError):
    """A configured policy rejected the candidate before publication.

    ``policy`` is ``fallback`` or ``partial``; ``providers`` names the
    providers responsible.  The active generation is not touched.
    """

    def __init__(
        self, policy: str, reason: str, providers: Iterable[str] = ()
    ) -> None:
        self.policy = policy
        self.providers = tuple(providers)
        super().__init__(reason)


class Stage1SourcesPublishError(Stage1SourcesError):
    """The merged generation could not be stored, or did not verify afterwards."""

    def __init__(
        self,
        message: str,
        *,
        problems: tuple[str, ...] = (),
        rollback: str | None = None,
    ) -> None:
        self.problems = tuple(problems)
        self.rollback = rollback
        super().__init__(message)


@dataclass(frozen=True)
class ProviderOutcome:
    """What happened to one active provider, successful or not."""

    provider_id: str
    kind: str
    ok: bool
    storage: str | None = None
    status: str | None = None
    stale: bool = False
    fallback: bool = False
    prefixes: int = 0
    sha256: str | None = None
    error: str | None = None
    url: str | None = None
    version: str | None = None
    fetched_at: str | None = None
    checked_at: str | None = None
    fallback_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider_id": self.provider_id,
            "kind": self.kind,
            "ok": self.ok,
            "storage": self.storage,
            "status": self.status,
            "stale": self.stale,
            "fallback": self.fallback,
            "prefixes": self.prefixes,
            "sha256": self.sha256,
            "error": self.error,
            "url": self.url,
            "version": self.version,
            "fetched_at": self.fetched_at,
            "checked_at": self.checked_at,
            "fallback_reason": self.fallback_reason,
        }


@dataclass(frozen=True)
class PreparedStage1Source:
    """The verified CIDR file Stage 1 should scan, plus full diagnostics."""

    mode: str
    offline: bool
    #: The file to scan: this run's snapshot when one was requested, otherwise
    #: the shared merged generation.
    path: Path
    #: The shared merged generation (``_merged/active.txt``); never scanned
    #: directly by a run that requested a snapshot.
    generation_path: Path
    sha256: str
    unique_prefixes: int
    bytes: int
    generated_at: str
    providers: tuple[ProviderOutcome, ...]
    errors: tuple[MergeSourceError, ...]
    complete: bool
    partial: bool
    manifest: dict[str, Any]
    verification: MergedVerification
    recovery: RecoveryReport
    schema_version: int
    snapshot_path: Path | None = None

    @property
    def failures(self) -> dict[str, str]:
        """Provider id -> reason for every provider that did not contribute."""
        return {error.provider_id: error.reason for error in self.errors}

    @property
    def available_providers(self) -> tuple[ProviderOutcome, ...]:
        return tuple(outcome for outcome in self.providers if outcome.ok)

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "offline": self.offline,
            "path": str(self.path),
            "generation_path": str(self.generation_path),
            "snapshot_path": str(self.snapshot_path) if self.snapshot_path else None,
            "sha256": self.sha256,
            "unique_prefixes": self.unique_prefixes,
            "bytes": self.bytes,
            "generated_at": self.generated_at,
            "complete": self.complete,
            "partial": self.partial,
            "schema_version": self.schema_version,
            "providers": [outcome.to_dict() for outcome in self.providers],
            "errors": [error.to_dict() for error in self.errors],
            "manifest": self.manifest,
            "verification": self.verification.to_dict(),
            "recovery": self.recovery.to_dict(),
        }


def _outcome_from_resolved(
    spec: SourceSpec, resolved: ResolvedProviderSource
) -> ProviderOutcome:
    return ProviderOutcome(
        provider_id=spec.id,
        kind=spec.type,
        ok=True,
        storage=resolved.storage,
        status=resolved.status,
        stale=resolved.stale,
        fallback=resolved.fallback,
        prefixes=resolved.prefixes,
        sha256=resolved.sha256 or None,
        error=resolved.error,
        url=spec.url,
        version=resolved.version,
        fetched_at=resolved.fetched_at,
        checked_at=resolved.checked_at,
        fallback_reason=resolved.fallback_reason,
    )


def _outcome_from_failure(spec: SourceSpec, reason: str) -> ProviderOutcome:
    return ProviderOutcome(
        provider_id=spec.id,
        kind=spec.type,
        ok=False,
        status="failed",
        error=reason,
        url=spec.url,
    )


def _resolve_active_providers(
    specs: tuple[SourceSpec, ...],
    *,
    root: Path | str | None,
    bundled_dir: Path | None,
    now: datetime | None,
    client: HttpClient | None,
    sleep: Callable[[float], None],
    force: bool,
    timeout: float,
    max_bytes: int,
    attempts: int,
    ca_bundle: str | Path | None,
    offline: bool,
) -> tuple[list[ResolvedProviderSource], list[ProviderOutcome], dict[str, str]]:
    """Resolve every active provider on its own; one failure never stops others."""
    resolved: list[ResolvedProviderSource] = []
    outcomes: list[ProviderOutcome] = []
    failures: dict[str, str] = {}
    for spec in specs:
        try:
            source = resolve_provider_source(
                spec,
                root=root,
                bundled_dir=bundled_dir,
                now=now,
                client=client,
                sleep=sleep,
                force=force,
                timeout=timeout,
                max_bytes=max_bytes,
                attempts=attempts,
                ca_bundle=ca_bundle,
                offline=offline,
            )
        except ProviderUnavailableError as exc:
            reason = safe_error_text(exc.reason)
            failures[spec.id] = reason
            outcomes.append(_outcome_from_failure(spec, reason))
            continue
        except ProviderStoreError as exc:
            reason = safe_error_text(getattr(exc, "reason", None) or str(exc))
            failures[spec.id] = reason
            outcomes.append(_outcome_from_failure(spec, reason))
            continue
        except Exception as exc:  # noqa: BLE001 - one provider must not stop the run
            # The HTTP client can raise anything; it is this provider's
            # failure, reported like every other one instead of aborting.
            reason = safe_error_text(f"{type(exc).__name__}: {exc}")
            failures[spec.id] = reason
            outcomes.append(_outcome_from_failure(spec, reason))
            continue
        resolved.append(source)
        outcomes.append(_outcome_from_resolved(spec, source))
    return resolved, outcomes, failures


def _replace_snapshot(source: Path, target: Path) -> None:
    """Single seam over ``os.replace`` so tests can inject failures."""
    os.replace(source, target)


def _read_snapshot_bytes(path: Path) -> bytes:
    """Single seam over the read-back check so tests can inject an I/O error."""
    return path.read_bytes()


def _publish_snapshot(
    source: Path, target: Path, expected_sha256: str
) -> Path:
    """Copy the just-verified generation to ``target`` and verify the copy.

    Runs while the merge lock is still held, so the bytes copied are the ones
    that were verified.  The copy is written to an exclusive temporary sibling,
    ``fsync``-ed and moved into place; then it is read back and hashed, so a
    truncated or replaced snapshot is an error instead of a silently different
    prefix list.

    Failure safety: an existing ``target`` is never overwritten (two runs must
    not silently share one snapshot), every exception removes the temporary
    file, and a published file that fails its read-back check is removed again.
    The caller therefore never sees a snapshot it could accidentally scan.
    """
    try:
        data = source.read_bytes()
    except OSError as exc:
        raise Stage1SourcesPublishError(
            f"cannot read the merged generation for the snapshot: {exc}"
        ) from None
    digest = hashlib.sha256(data).hexdigest()
    if digest != expected_sha256:
        raise Stage1SourcesPublishError(
            "the merged generation changed before the snapshot was taken "
            f"({digest} != {expected_sha256})"
        )

    target = Path(target)
    if target.exists() or target.is_symlink():
        raise Stage1SourcesPublishError(
            f"the stage 1 snapshot already exists: {target}"
        )

    temporary = target.parent / f".{target.name}.{uuid.uuid4().hex}.tmp"
    published = False
    verified = False
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with temporary.open("xb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        _replace_snapshot(temporary, target)
        published = True
        try:
            written = _read_snapshot_bytes(target)
        except OSError as exc:
            raise Stage1SourcesPublishError(
                f"cannot read back the stage 1 snapshot {target}: {exc}"
            ) from None
        written_digest = hashlib.sha256(written).hexdigest()
        if written_digest != expected_sha256:
            raise Stage1SourcesPublishError(
                f"the stage 1 snapshot does not match the generation "
                f"({written_digest} != {expected_sha256})"
            )
        verified = True
    except OSError as exc:
        raise Stage1SourcesPublishError(
            f"cannot create the stage 1 snapshot {target}: {exc}"
        ) from None
    finally:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
        if published and not verified:
            # Never leave a snapshot behind that did not pass its own check.
            try:
                target.unlink(missing_ok=True)
            except OSError:
                pass
    return target


def prepare_stage1_source(
    config: SourcesConfig,
    *,
    paths: MergedPaths | None = None,
    snapshot: Path | str | None = None,
    root: Path | str | None = None,
    bundled_dir: Path | None = None,
    offline: bool = False,
    now: datetime | None = None,
    client: HttpClient | None = None,
    sleep: Callable[[float], None] = time.sleep,
    force: bool = False,
    timeout: float = TIMEOUT_S,
    max_bytes: int = MAX_BYTES,
    attempts: int = MAX_ATTEMPTS,
    ca_bundle: str | Path | None = None,
    cleanup_min_age: float = 60.0,
    takeover_stale: bool = True,
    fallback_policy: str = "auto",
    partial_policy: str = "allow",
) -> PreparedStage1Source:
    """Prepare the Stage 1 prefix file from ``config``'s active providers.

    ``offline=True`` resolves every ``url`` provider from its own stored copies
    and never calls the updater.  The whole run holds the merge directory's
    single-writer lock, so two GUI/CLI/Android invocations cannot publish at the
    same time; the loser gets :class:`MergeBusyError` (``merge is busy``).

    ``snapshot`` names a file that belongs to this run (normally inside its
    artifact directory).  When given, it is written from the verified generation
    before the lock is released, verified again by SHA-256, and returned as
    ``path``; the run can then scan for hours without another process's
    publication changing its input.  Without it, ``path`` is the shared
    generation and the caller must not assume it stays unchanged.

    Returns a :class:`PreparedStage1Source` whose ``path`` has just been
    verified against its manifest.  Raises :class:`Stage1SourcesUnavailableError`
    when no provider is usable, :class:`Stage1SourcesRecoveryError` when the
    directory must not be touched, :class:`Stage1SourcesPolicyError` when
    ``fallback_policy``/``partial_policy`` reject the candidate **before**
    publication, and :class:`Stage1SourcesPublishError` when the result could
    not be stored or did not verify.

    Everything up to the policy checks and candidate integrity validation is
    prepared in memory; ``active.txt``/``manifest.json`` are only replaced by
    :func:`save_merged_result` after those checks pass.
    """
    if fallback_policy not in {"auto", "strict"}:
        raise ValueError(f"unknown fallback policy {fallback_policy!r}")
    if partial_policy not in {"allow", "require_complete"}:
        raise ValueError(f"unknown partial policy {partial_policy!r}")
    specs = config.active_sources()
    if not specs:
        raise Stage1SourcesUnavailableError(reason="no active source is configured")

    target = paths or merged_paths(root)
    lock = acquire_merged_lock(target, now=now, takeover_stale=takeover_stale)
    try:
        recovery = recover_merged_report(paths=target)
        if recovery.status == RECOVER_UNSUPPORTED_SCHEMA:
            raise Stage1SourcesRecoveryError(recovery)

        try:
            cleanup_merged_temp(target, min_age=cleanup_min_age)
        except Exception:  # noqa: BLE001 - cleanup must never break a publish
            pass

        sources, outcomes, failures = _resolve_active_providers(
            specs,
            root=root,
            bundled_dir=bundled_dir,
            now=now,
            client=client,
            sleep=sleep,
            force=force,
            timeout=timeout,
            max_bytes=max_bytes,
            attempts=attempts,
            ca_bundle=ca_bundle,
            offline=offline,
        )
        if not sources:
            raise Stage1SourcesUnavailableError(failures)

        if fallback_policy == "strict":
            fell_back = [
                source.provider_id
                for source in sources
                if source.fallback
            ]
            if fell_back:
                raise Stage1SourcesPolicyError(
                    "fallback",
                    "fallback copies are forbidden by the profile policy: "
                    + ", ".join(fell_back),
                    fell_back,
                )

        try:
            result: MergedSourceResult = merge_sources(
                sources, now=now, failures=failures
            )
        except MergeUnavailableError as exc:
            raise Stage1SourcesUnavailableError(exc.failures, reason=exc.reason) from None

        if not result.prefixes or not result.unique_prefixes:
            raise Stage1SourcesPublishError(
                "the merged prefix list is empty; nothing was published"
            )

        if partial_policy == "require_complete" and result.partial:
            failed = [error.provider_id for error in result.errors]
            raise Stage1SourcesPolicyError(
                "partial",
                "a complete merge is required; failed providers: "
                + (", ".join(failed) or "unknown"),
                failed,
            )

        # Candidate integrity is checked on exactly the bytes that would be
        # published, while nothing has been replaced yet.
        candidate_bytes = result.active_bytes
        candidate_sha = hashlib.sha256(candidate_bytes).hexdigest()
        if candidate_sha != result.sha256:
            raise Stage1SourcesPublishError(
                "candidate generation failed its own SHA-256 check "
                f"({candidate_sha} != {result.sha256})"
            )
        parsed_candidate = parse_networks_bytes(candidate_bytes)
        if len(parsed_candidate) != result.unique_prefixes:
            raise Stage1SourcesPublishError(
                "candidate generation does not parse back to its prefix count "
                f"({len(parsed_candidate)} != {result.unique_prefixes})"
            )

        try:
            save_merged_result(result, paths=target)
        except MergeSaveError as exc:
            raise Stage1SourcesPublishError(
                f"cannot publish the merged generation: {exc}",
                rollback=getattr(exc, "rollback", None),
            ) from None

        verification = verify_merged(target)
        if not verification.ok:
            # One repair attempt, then a strict re-check: a path is only ever
            # returned for a generation that verifies *and* is this run's.
            repaired = recover_merged_report(paths=target)
            verification = verify_merged(target)
            if repaired.status == RECOVER_UNSUPPORTED_SCHEMA:
                raise Stage1SourcesRecoveryError(repaired)
            if not verification.ok:
                raise Stage1SourcesPublishError(
                    f"the merged generation did not verify: {verification.reason}",
                    problems=verification.problems,
                )
            recovery = repaired

        if verification.active_sha256 != result.sha256:
            raise Stage1SourcesPublishError(
                "the stored generation is not the one that was just built "
                f"({verification.active_sha256} != {result.sha256})"
            )
        if verification.complete != result.complete:
            raise Stage1SourcesPublishError(
                "the stored manifest disagrees about completeness "
                f"({verification.complete!r} != {result.complete!r})"
            )
        manifest = verification.manifest or {}
        if manifest.get("result") != ("complete" if result.complete else "partial"):
            raise Stage1SourcesPublishError(
                f"the stored manifest result {manifest.get('result')!r} is not "
                "the result of this run"
            )

        snapshot_path = None
        if snapshot is not None:
            snapshot_path = _publish_snapshot(
                target.active, Path(snapshot), result.sha256
            )

        return PreparedStage1Source(
            mode=config.mode,
            offline=offline,
            path=snapshot_path or target.active,
            generation_path=target.active,
            sha256=result.sha256,
            unique_prefixes=result.unique_prefixes,
            bytes=len(result.active_bytes),
            generated_at=result.generated_at,
            providers=tuple(outcomes),
            errors=result.errors,
            complete=result.complete,
            partial=result.partial,
            manifest=manifest,
            verification=verification,
            recovery=recovery,
            schema_version=result.schema_version,
            snapshot_path=snapshot_path,
        )
    finally:
        lock.release()


__all__ = [
    "MODE_MERGE",
    "MODE_SINGLE",
    "PreparedStage1Source",
    "ProviderOutcome",
    "Stage1SourcesError",
    "Stage1SourcesPolicyError",
    "Stage1SourcesPublishError",
    "Stage1SourcesRecoveryError",
    "Stage1SourcesUnavailableError",
    "prepare_stage1_source",
]
