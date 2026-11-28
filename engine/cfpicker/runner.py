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
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .config import Profile
from .paths import artifacts_dir, default_reference_source, logs_dir
from .stage1 import build_pool, inspect_source, parse_networks, run_stage1, write_json_atomic
from .stage2 import run_stage2
from .tls import run_stage1_5
from .uploader import UploadResult, upload_results

EventFn = Callable[[dict[str, Any]], None]


@dataclass
class Scanner:
    profile: Profile
    workdir: Path | None = None
    on_event: EventFn | None = None
    log_path: Path | None = None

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
    ) -> list[dict[str, Any]]:
        cfg = self.profile.stage1
        if max_ips:
            cfg.max_ips = int(max_ips)
        src = Path(source or cfg.source or default_reference_source())
        self.emit("stage1_start", source=str(src), max_ips=cfg.max_ips, strict=cfg.strict)
        outcome = asyncio.run(
            run_stage1(
                cfg,
                src,
                on_progress=lambda e: self.emit(**e),
                cancelled=self.cancelled,
            )
        )
        self.report["source"] = outcome.source.to_dict()
        self.report["stage1"] = outcome.candidates
        self.report["stage1_stats"] = outcome.stats()
        write_json_atomic(self.workdir / "stage1.json", outcome.candidates)
        self.emit("stage1_done", **outcome.stats())
        return outcome.candidates

    def screen_tls(self, candidates: list[dict[str, Any]]) -> list[dict[str, Any]]:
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

    def verify_e2e(self, tls_results: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not self.profile.vless_uuid:
            raise RuntimeError("VLESS UUID is not configured in the profile")
        self.emit(
            "e2e_start",
            candidates=sum(1 for item in tls_results if item.get("tls_ok")),
        )
        results = run_stage2(
            self.profile,
            tls_results,
            on_progress=lambda e: self.emit(**e),
            cancelled=self.cancelled,
        )
        self.report["e2e"] = results
        write_json_atomic(self.workdir / "stage2.json", results)
        passed = sum(1 for item in results if item["e2e_ok"])
        self.emit("e2e_done", tested=len(results), passed=passed)
        return results

    def upload(self, e2e_results: list[dict[str, Any]]) -> UploadResult:
        self.emit("upload_start")
        result = upload_results(
            self.profile.api_base,
            self.profile.api_token,
            e2e_results,
            device_name=self.profile.device_name,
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

    def full_scan(
        self,
        source: Path | None = None,
        max_ips: int | None = None,
        do_upload: bool = True,
    ) -> dict[str, Any]:
        started = datetime.now(timezone.utc).isoformat(timespec="seconds")
        started_mono = time.perf_counter()
        self.emit("scan_start", started_at=started)
        stage1 = self.scan_stage1(source, max_ips)
        tls_results: list[dict[str, Any]] = []
        e2e_results: list[dict[str, Any]] = []
        upload_result: UploadResult | None = None

        if stage1 and not self.cancelled():
            tls_results = self.screen_tls(stage1)
        if tls_results and not self.cancelled():
            try:
                e2e_results = self.verify_e2e(tls_results)
            except RuntimeError as exc:
                self.emit("e2e_skipped", reason=str(exc))
        if e2e_results and do_upload and not self.cancelled():
            try:
                upload_result = self.upload(e2e_results)
            except Exception as exc:  # noqa: BLE001 - surfaced to the user
                self.emit("upload_failed", reason=f"{type(exc).__name__}: {exc}")

        self.report.update(
            {
                "started_at": started,
                "finished_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "elapsed_s": round(time.perf_counter() - started_mono, 1),
                "cancelled": self.cancelled(),
                "engine_version": self.profile.version,
                "stats": {
                    "stage1": len(stage1),
                    "tls_tested": len(tls_results),
                    "tls_ok": sum(1 for i in tls_results if i.get("tls_ok")),
                    "e2e_tested": len(e2e_results),
                    "e2e_pass": sum(1 for i in e2e_results if i.get("e2e_ok")),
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
