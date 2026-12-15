"""CF IP picker for the desktop scanner window.

The scan is the same two steps the phone does:

1. a real TLS handshake to a candidate address with the server name (SNI) of
   the profile, where the certificate must match that name;
2. a strict E2E check: a separate Xray core dials the candidate and the trace
   must come back with HTTP 200 and a complete body.

All scanning work lives in :mod:`cfpicker.local.pipeline`; this module only
maps one client profile to it, runs it on a worker thread and reports events.
"""

from __future__ import annotations

import asyncio
import queue
import random
import threading
from pathlib import Path
from typing import Any

from cfpicker.local.pipeline import (
    PipelineConfig,
    PipelineScanner,
    TlsStage1Probe,
    XrayE2eVerifier,
    build_ip_pool,
    tls_probe,
)
from cfpicker.paths import default_reference_source
from cfpicker.vpn.runtime import find_xray_binary

#: How many hosts of each /24 enter one run.  The phone starts with 2-3.
IPS_PER_24 = 2

#: Safety cap: a run never queues more candidates than this.
MAX_CANDIDATES = 2500

TARGET_PRESETS = (3, 5, 10, 20, 30)
TARGET_RANGE = (1, 200)


def params_from_profile(profile: Any) -> dict[str, Any]:
    """The scan parameters of one profile, or a reason why it cannot be scanned."""
    connection = profile.connection
    values = dict(connection.params)
    transport = str(connection.transport or "").lower()
    sni = str(
        values.get("sni") or values.get("serverName") or values.get("host") or ""
    ).strip()
    params: dict[str, Any] = {
        "transport": transport,
        "port": int(profile.port or 0),
        "sni": sni,
        "path": str(values.get("path") or "/"),
        "host": str(values.get("host") or sni),
        "mode": str(values.get("mode") or "auto"),
        "xpadding": str(values.get("xPaddingBytes") or "100-1000"),
        "protocol": str(connection.protocol or ""),
        "security": str(connection.security or ""),
        "expected_exit_ip": str(
            values.get("expectedExitIp") or values.get("expected_exit_ip") or ""
        )
        or None,
        "supported": False,
        "reason": "",
    }
    problems: list[str] = []
    if params["protocol"] != "vless":
        problems.append("нужен профиль VLESS")
    if params["security"] != "tls":
        problems.append("нужен TLS")
    if transport not in {"xhttp", "ws"}:
        problems.append("нужен транспорт XHTTP или WS")
    if not sni:
        problems.append("у профиля нет SNI")
    if problems:
        params["reason"] = ", ".join(problems)
    else:
        params["supported"] = True
    return params


def pipeline_config(params: dict[str, Any], *, target: int) -> PipelineConfig:
    """One pipeline config whose only transport is the profile's own."""
    transport = params["transport"]
    port = int(params["port"])
    return PipelineConfig(
        stage1_workers=48,
        tls_timeout=3.0,
        e2e_ip_workers=3,
        max_xray=6,
        target_configs=max(0, int(target)),
        xhttp_port=port if transport == "xhttp" else 443,
        ws_port=port if transport == "ws" else 2053,
        sni=str(params["sni"]),
        xhttp_path=str(params["path"]),
        xhttp_mode=str(params["mode"]),
        xpadding_bytes=str(params["xpadding"]),
        ws_path=str(params["path"]),
        ws_host=str(params["host"]),
        expected_exit_ip=params.get("expected_exit_ip") or None,
    )


def build_candidates(*, prefer: str = "", limit: int = MAX_CANDIDATES) -> list[str]:
    """A shuffled Cloudflare pool from the bundled list, with the real server first."""
    source = default_reference_source()
    try:
        text = Path(source).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return [prefer] if prefer else []
    pool, _networks = build_ip_pool(text, ips_per_24=IPS_PER_24)
    random.shuffle(pool)
    if prefer:
        pool = [prefer] + [item for item in pool if item != prefer]
    return pool[:limit]


class CountingProbe(TlsStage1Probe):
    """TLS probe of one transport that also counts /24 blocks for the screen."""

    def __init__(self, config: PipelineConfig, transport: str) -> None:
        super().__init__(config)
        self.transport = transport
        self.port = config.port_for(transport)
        self.tested = 0
        self.passed = 0
        self.blocks_seen: set[str] = set()
        self.blocks_tls: set[str] = set()

    async def probe(self, ip: str) -> dict[str, dict[str, Any]]:
        row = await tls_probe(
            ip, self.port, sni=self.config.sni, timeout=self.config.tls_timeout
        )
        block = ".".join(str(ip).split(".")[:3])
        self.tested += 1
        self.blocks_seen.add(block)
        if row.get("ok"):
            self.passed += 1
            self.blocks_tls.add(block)
        return {self.transport: row}

    def snapshot(self) -> dict[str, int]:
        return {
            "tested": self.tested,
            "passed": self.passed,
            "blocks_seen": len(self.blocks_seen),
            "blocks_tls": len(self.blocks_tls),
        }


class PickerSession:
    """One scan or one address check on a worker thread; events go to a queue."""

    def __init__(self, *, profile: Any, identity_value: str, target: int) -> None:
        self.profile = profile
        self.identity_value = identity_value
        self.target = max(1, int(target))
        self.params = params_from_profile(profile)
        self.events: "queue.Queue[dict[str, Any]]" = queue.Queue()
        self.busy = False
        self._thread: threading.Thread | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._scanner: PipelineScanner | None = None
        self._probe: CountingProbe | None = None

    # ------------------------------------------------------------------ events
    def _emit(self, event: dict[str, Any]) -> None:
        self.events.put(event)

    def poll(self) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        while True:
            try:
                rows.append(self.events.get_nowait())
            except queue.Empty:
                return rows

    # ------------------------------------------------------------------- start
    def start_scan(self) -> None:
        if self.busy:
            return
        if not self.params["supported"]:
            self._emit({"type": "error", "message": self.params["reason"]})
            return
        self.busy = True
        self._thread = threading.Thread(target=self._scan_thread, name="cfpicker-e2e", daemon=True)
        self._thread.start()

    def start_verify(self, ip: str) -> None:
        if self.busy:
            return
        if not self.params["supported"]:
            self._emit({"type": "error", "message": self.params["reason"]})
            return
        self.busy = True
        self._thread = threading.Thread(
            target=self._verify_thread, args=(ip,), name="cfpicker-verify", daemon=True
        )
        self._thread.start()

    def cancel(self) -> None:
        loop, scanner = self._loop, self._scanner
        if loop is not None and scanner is not None:
            try:
                loop.call_soon_threadsafe(scanner.cancel)
            except RuntimeError:
                pass

    # ----------------------------------------------------------------- workers
    def _scan_thread(self) -> None:
        try:
            asyncio.run(self._scan())
        except Exception as exc:  # noqa: BLE001 - shown on the screen
            self._emit({"type": "error", "message": f"{type(exc).__name__}: {exc}"})
        finally:
            self.busy = False

    async def _scan(self) -> None:
        config = pipeline_config(self.params, target=self.target)
        probe = CountingProbe(config, self.params["transport"])
        verifier = XrayE2eVerifier(
            config=config,
            identity=self.identity_value,
            xray_path=find_xray_binary() or "xray",
            allow_execution=True,
        )
        scanner = PipelineScanner(
            config,
            profile_id=str(self.profile.profile_id),
            protocol="vless",
            stage1_probe=probe,
            e2e_verifier=verifier,
            on_result=lambda result: self._emit(
                {"type": "result", "row": result.to_dict()}
            ),
        )
        self._loop = asyncio.get_running_loop()
        self._scanner = scanner
        candidates = build_candidates(prefer=str(self.profile.address or ""))
        self._emit({"type": "started", "candidates": len(candidates)})
        task = asyncio.create_task(scanner.run(candidates))
        while not task.done():
            await asyncio.sleep(0.4)
            self._emit(
                {
                    "type": "progress",
                    "progress": scanner.progress().to_dict(),
                    "probe": probe.snapshot(),
                }
            )
        report = await task
        self._emit(
            {
                "type": "progress",
                "progress": scanner.progress().to_dict(),
                "probe": probe.snapshot(),
            }
        )
        self._emit(
            {
                "type": "done",
                "report": report.to_dict(),
                "passed": len(report.strict_passes),
                "elapsed": report.elapsed_seconds,
            }
        )

    def _verify_thread(self, ip: str) -> None:
        try:
            row = asyncio.run(self._verify(ip))
            self._emit({"type": "verified", "row": row})
        except Exception as exc:  # noqa: BLE001 - shown on the screen
            self._emit({"type": "verified", "row": {"ip": ip, "error": str(exc), "e2e_ok": False}})
        finally:
            self.busy = False

    async def _verify(self, ip: str) -> dict[str, Any]:
        config = pipeline_config(self.params, target=1)
        transport = self.params["transport"]
        port = int(self.params["port"])
        tls = await tls_probe(
            ip, port, sni=str(self.params["sni"]), timeout=config.tls_timeout
        )
        row: dict[str, Any] = {
            "ip": ip,
            "port": port,
            "transport": transport,
            "tls_latency_ms": tls.get("latency_ms"),
            "tls_ok": bool(tls.get("ok")),
            "e2e_ok": False,
            "error": None if tls.get("ok") else f"TLS: {tls.get('error') or 'нет ответа'}",
        }
        if not tls.get("ok"):
            return row
        verifier = XrayE2eVerifier(
            config=config,
            identity=self.identity_value,
            xray_path=find_xray_binary() or "xray",
            allow_execution=True,
            # One address is checked at a time: the rate is worth the extra
            # download, a bulk scan keeps the speed measurement off.
            measure_speed=True,
        )
        e2e = await verifier.verify(ip, transport, port=port)
        row.update(e2e)
        row["tls_ok"] = True
        return row


def export_files(path: Path, summary: dict[str, Any], results: list[dict[str, Any]]) -> list[Path]:
    """Write ``picker_results.json`` and ``stage3_payload.json`` like the phone."""
    import json

    path = Path(path)
    detail = {"summary": summary, "results": results}
    path.write_text(json.dumps(detail, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    payload = {
        "results": [
            {
                "ip": row.get("ip"),
                "transport": row.get("transport"),
                "latency_ms": (row.get("latencies") or {}).get("e2e_ms")
                or row.get("e2e_latency_ms"),
                "e2e_ok": True,
            }
            for row in results
            if row.get("e2e_ok")
        ]
    }
    stages = path.with_name("stage3_payload.json")
    stages.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return [path, stages]


__all__ = [
    "CountingProbe",
    "MAX_CANDIDATES",
    "PickerSession",
    "TARGET_PRESETS",
    "TARGET_RANGE",
    "build_candidates",
    "export_files",
    "params_from_profile",
    "pipeline_config",
]
