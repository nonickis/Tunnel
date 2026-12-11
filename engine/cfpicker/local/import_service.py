"""Offline import of Auto-Picker results into local pools.

Accepted inputs are the formats the project already writes (``stage2.json``,
``report.json``), a per-device export, or an explicit list of Stage 2 rows.
Import never contacts the server and never runs the scanner.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from ..clients.models import ClientProfile
from ..clients.store import ClientProfileStore
from .pools import LocalNodePool, LocalPickerStore, PoolError, PoolPolicy, node_id
from .results import LocalPickerResult, ResultError

EXPORT_KIND = "cfpicker.local-results"


@dataclass
class ImportItem:
    index: int
    status: str
    result_id: str = ""
    node_id: str = ""
    ip: str = ""
    transport: str = ""
    reason: str = ""
    kind: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "status": self.status,
            "result_id": self.result_id,
            "node_id": self.node_id,
            "ip": self.ip,
            "transport": self.transport,
            "reason": self.reason,
            "kind": self.kind,
        }


@dataclass
class ImportReport:
    profile_id: str = ""
    items: list[ImportItem] = field(default_factory=list)
    failures: list[dict[str, Any]] = field(default_factory=list)

    @property
    def counts(self) -> dict[str, int]:
        result: dict[str, int] = {}
        for item in self.items:
            result[item.status] = result.get(item.status, 0) + 1
        return result

    @property
    def imported(self) -> int:
        return sum(1 for item in self.items if item.status in {"added", "updated", "recovered"})

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile_id": self.profile_id,
            "counts": self.counts,
            "imported": self.imported,
            "items": [item.to_dict() for item in self.items],
            "failures": list(self.failures),
        }


class LocalPickerImportService:
    def __init__(
        self,
        store: LocalPickerStore,
        profiles: ClientProfileStore | None = None,
    ) -> None:
        self.store = store
        self.profiles = profiles

    # ------------------------------------------------------------- resolution
    def _profile(self, profile_id: str, profile: ClientProfile | None) -> ClientProfile:
        if profile is not None:
            if profile_id and profile.profile_id != profile_id:
                raise PoolError("explicit profile does not match profile_id", kind="profile_mismatch")
            return profile
        if not profile_id:
            raise PoolError("profile_id is required", kind="missing_profile")
        if self.profiles is None:
            raise PoolError("profile store is not configured", kind="missing_profile_store")
        try:
            return self.profiles.get(profile_id)
        except KeyError:
            raise PoolError("profile is not found locally", kind="unknown_profile") from None

    # ------------------------------------------------------------------ inputs
    def import_json(
        self,
        data: Any,
        *,
        profile_id: str = "",
        profile: ClientProfile | None = None,
        source: str = "json",
        policy: PoolPolicy | None = None,
        expected_exit_ip: str | None = None,
    ) -> ImportReport:
        """Import one document: report, stage2 list, or local export."""
        try:
            rows, document_profile = _rows_from_document(data)
        except PoolError as exc:
            return ImportReport(
                profile_id=profile_id,
                failures=[{"kind": exc.kind, "message": str(exc)}],
            )
        profile_id = profile_id or document_profile
        try:
            client_profile = self._profile(profile_id, profile)
        except PoolError as exc:
            return ImportReport(
                profile_id=profile_id,
                failures=[{"kind": exc.kind, "message": str(exc)}],
            )
        expected_exit_ip = expected_exit_ip or (
            str(client_profile.metadata.get("expected_exit_ip") or "") or None
        )
        pool = self.store.pool(client_profile, policy=policy)
        report = ImportReport(profile_id=client_profile.profile_id)
        for index, row in enumerate(rows):
            self._import_one(
                row,
                index=index,
                pool=pool,
                profile=client_profile,
                report=report,
                source=source,
                expected_exit_ip=expected_exit_ip,
            )
        return report

    def import_file(
        self,
        path: Path | str,
        *,
        profile_id: str = "",
        profile: ClientProfile | None = None,
        source: str = "",
        policy: PoolPolicy | None = None,
        expected_exit_ip: str | None = None,
    ) -> ImportReport:
        target = Path(path)
        try:
            data = json.loads(target.read_text(encoding="utf-8"))
        except OSError as exc:
            return ImportReport(
                profile_id=profile_id,
                failures=[{"kind": "io", "message": f"cannot read {target.name}: {type(exc).__name__}"}],
            )
        except ValueError:
            return ImportReport(
                profile_id=profile_id,
                failures=[{"kind": "format", "message": f"{target.name} is not valid JSON"}],
            )
        return self.import_json(
            data,
            profile_id=profile_id,
            profile=profile,
            source=source or target.name,
            policy=policy,
            expected_exit_ip=expected_exit_ip,
        )

    def import_scan_directory(
        self,
        directory: Path | str,
        *,
        profile_id: str = "",
        profile: ClientProfile | None = None,
        policy: PoolPolicy | None = None,
        expected_exit_ip: str | None = None,
    ) -> ImportReport:
        """Import the saved artifacts of one scanner workdir."""
        root = Path(directory)
        stage2 = root / "stage2.json"
        report_file = root / "report.json"
        if stage2.exists():
            report = self.import_file(
                stage2,
                profile_id=profile_id,
                profile=profile,
                source="stage2.json",
                policy=policy,
                expected_exit_ip=expected_exit_ip,
            )
            if report.items or report.failures:
                return report
        if report_file.exists():
            return self.import_file(
                report_file,
                profile_id=profile_id,
                profile=profile,
                source="report.json",
                policy=policy,
                expected_exit_ip=expected_exit_ip,
            )
        return ImportReport(
            profile_id=profile_id,
            failures=[{"kind": "missing", "message": "directory has no stage2.json or report.json"}],
        )

    def import_outbox(
        self,
        queue: Any,
        *,
        states: tuple[str, ...] = ("FAILED",),
        profile_id: str = "",
        profile: ClientProfile | None = None,
        policy: PoolPolicy | None = None,
    ) -> ImportReport:
        """Recover results that could not be published to a server."""
        rows = [
            entry.payload
            for entry in queue.entries()
            if entry.state in states and isinstance(entry.payload, dict)
        ]
        return self.import_json(
            {"results": rows},
            profile_id=profile_id,
            profile=profile,
            source="outbox",
            policy=policy,
        )

    def import_batch(
        self,
        documents: Iterable[Any],
        *,
        profile_id: str = "",
        profile: ClientProfile | None = None,
        policy: PoolPolicy | None = None,
        expected_exit_ip: str | None = None,
    ) -> ImportReport:
        merged = ImportReport(profile_id=profile_id)
        for index, document in enumerate(documents):
            report = self.import_json(
                document,
                profile_id=profile_id,
                profile=profile,
                source=f"batch[{index}]",
                policy=policy,
                expected_exit_ip=expected_exit_ip,
            )
            if report.profile_id and not merged.profile_id:
                merged.profile_id = report.profile_id
            merged.items.extend(report.items)
            merged.failures.extend(report.failures)
        return merged

    # -------------------------------------------------------------- internals
    def _import_one(
        self,
        row: Any,
        *,
        index: int,
        pool: LocalNodePool,
        profile: ClientProfile,
        report: ImportReport,
        source: str,
        expected_exit_ip: str | None,
    ) -> None:
        try:
            result = LocalPickerResult.from_dict(
                row,
                profile_id=profile.profile_id,
                protocol=profile.protocol,
                source=source,
                scanner_version=str(row.get("scanner_version") or "") if isinstance(row, dict) else "",
                expected_exit_ip=expected_exit_ip,
                index=index,
            )
        except ResultError as exc:
            report.items.append(
                ImportItem(index=index, status="invalid", reason=str(exc), kind=exc.kind)
            )
            report.failures.append({"index": index, "kind": exc.kind, "message": str(exc)})
            return

        if result.protocol and result.protocol != profile.protocol:
            self.store.record_result(result, status="profile_mismatch", detail="protocol")
            report.items.append(
                ImportItem(
                    index=index, status="rejected", result_id=result.result_id,
                    ip=result.ip, transport=result.transport,
                    reason="protocol does not match the selected profile", kind="profile_mismatch",
                )
            )
            return
        if result.transport != pool.transport:
            self.store.record_result(result, status="transport_mismatch", detail="transport")
            report.items.append(
                ImportItem(
                    index=index, status="rejected", result_id=result.result_id,
                    ip=result.ip, transport=result.transport,
                    reason="transport does not match the selected profile", kind="transport_mismatch",
                )
            )
            return
        if not result.is_strict_pass(expected_exit_ip):
            self.store.record_result(result, status="failed", detail="not_strict_pass")
            report.items.append(
                ImportItem(
                    index=index, status="diagnostic", result_id=result.result_id,
                    ip=result.ip, transport=result.transport,
                    reason="not a confirmed strict PASS; kept in diagnostic history",
                    kind="not_strict_pass",
                )
            )
            return

        existing = pool.get(
            node_id(result.profile_id, result.protocol, result.transport, result.ip, result.port)
        )
        same_result = existing is not None and existing.result_id == result.result_id
        try:
            outcome = pool.ingest(result)
        except PoolError as exc:
            self.store.record_result(result, status="rejected", detail=exc.kind)
            report.items.append(
                ImportItem(
                    index=index, status="rejected", result_id=result.result_id,
                    ip=result.ip, transport=result.transport, reason=str(exc), kind=exc.kind,
                )
            )
            return
        self.store.record_result(result, status="accepted")
        status = outcome["action"]
        if same_result and status == "updated":
            status = "duplicate"
            report.items.append(
                ImportItem(
                    index=index, status=status, result_id=result.result_id,
                    node_id=outcome["node_id"], ip=result.ip, transport=result.transport,
                    reason="same result re-imported; metrics refreshed", kind="duplicate",
                )
            )
            return
        report.items.append(
            ImportItem(
                index=index, status=status, result_id=result.result_id,
                node_id=outcome["node_id"], ip=result.ip, transport=result.transport,
            )
        )


def _rows_from_document(data: Any) -> tuple[list[Any], str]:
    """Return ``(rows, profile_id)`` for every supported input shape."""
    if isinstance(data, list):
        return data, ""
    if not isinstance(data, dict):
        raise PoolError("import document must be an object or a list", kind="format")
    profile_id = str(data.get("profile_id") or "")
    kind = data.get("kind")
    if kind == EXPORT_KIND:
        rows = data.get("results")
    elif isinstance(data.get("results"), list):
        rows = data["results"]
    elif isinstance(data.get("e2e"), list):
        rows = data["e2e"]
    elif isinstance(data.get("stage2"), list):
        rows = data["stage2"]
    elif isinstance(data.get("stage2_results"), list):
        rows = data["stage2_results"]
    elif "stage2" in data and isinstance(data["stage2"], dict) and isinstance(data["stage2"].get("results"), list):
        rows = data["stage2"]["results"]
    elif "transports" in data:
        raise PoolError(
            "pool.json alone has no strict evidence; import its stage2 results instead",
            kind="insufficient_evidence",
        )
    elif str(data.get("protocol") or "") and data.get("ip"):
        rows = [data]
    else:
        raise PoolError("unrecognised result document", kind="format")
    if not isinstance(rows, list):
        raise PoolError("results must be a list", kind="format")
    return rows, profile_id


def export_results(results: Iterable[LocalPickerResult], profile_id: str = "") -> dict[str, Any]:
    rows = [result.to_dict() for result in results]
    return {
        "kind": EXPORT_KIND,
        "schema_version": 1,
        "profile_id": profile_id or (rows[0].get("profile_id") if rows else "") or "",
        "exported_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "results": rows,
    }


__all__ = [
    "EXPORT_KIND",
    "ImportItem",
    "ImportReport",
    "LocalPickerImportService",
    "export_results",
]
