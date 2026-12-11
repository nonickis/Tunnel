"""Normalised Auto-Picker result used by the local-first layer.

The strict verdict is delegated to :func:`cfpicker.stage2_checkpoint.is_confirmed_pass`
so there is exactly one definition of a confirmed PASS.  ``e2e_ok`` here is
therefore never trusted as an input flag: it is the verified verdict.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from ..stage2_checkpoint import is_confirmed_pass


class ResultError(ValueError):
    def __init__(self, message: str, *, kind: str = "invalid", index: int = -1) -> None:
        self.kind = kind
        self.index = index
        super().__init__(message)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _number(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _normalise_ip(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        raise ResultError("result has no ip/address", kind="missing_ip")
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        raise ResultError("result ip/address is invalid", kind="invalid_ip") from None


def _stable_id(
    profile_id: str,
    source: str,
    scanned_at: str,
    ip: str,
    transport: str,
    port: int,
    fingerprint: str,
) -> str:
    material = json.dumps(
        {
            "profile_id": profile_id,
            "source": source,
            "scanned_at": scanned_at,
            "ip": ip,
            "transport": transport,
            "port": port,
            "fingerprint": fingerprint,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]


@dataclass
class LocalPickerResult:
    result_id: str
    source: str
    scanned_at: str
    ip: str
    port: int
    transport: str
    protocol: str
    profile_id: str
    latencies: dict[str, Any] = field(default_factory=dict)
    stage1: dict[str, Any] = field(default_factory=dict)
    stage2: dict[str, Any] = field(default_factory=dict)
    e2e_ok: bool = False
    exit_ip: str | None = None
    check_params: dict[str, Any] = field(default_factory=dict)
    scanner_version: str = ""
    diagnostics: list[dict[str, Any]] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)

    # --------------------------------------------------------------- verdict
    def evidence(self) -> dict[str, Any]:
        """The Stage 2 dictionary the strict verdict is computed from."""
        evidence = dict(self.stage2)
        for key in (
            "e2e_ok", "mode", "http_code", "trace_complete", "error",
            "exit_ip", "exit_ip_verified", "colo", "e2e_latency_ms",
        ):
            if key in evidence:
                continue
            if key in self.extra:
                evidence[key] = self.extra[key]
            elif key == "exit_ip" and self.exit_ip is not None:
                evidence[key] = self.exit_ip
            elif key == "e2e_latency_ms" and "e2e_ms" in self.latencies:
                evidence[key] = self.latencies["e2e_ms"]
        return evidence

    def is_strict_pass(self, expected_exit_ip: str | None = None) -> bool:
        return is_confirmed_pass(self.evidence(), expected_exit_ip)

    # ----------------------------------------------------------- serialisation
    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": "cfpicker.local-result",
            "result_id": self.result_id,
            "source": self.source,
            "scanned_at": self.scanned_at,
            "ip": self.ip,
            "address": self.ip,
            "port": self.port,
            "transport": self.transport,
            "protocol": self.protocol,
            "profile_id": self.profile_id,
            "latencies": dict(self.latencies),
            "stage1": dict(self.stage1),
            "stage2": dict(self.stage2),
            "e2e_ok": bool(self.e2e_ok),
            "exit_ip": self.exit_ip,
            "check_params": dict(self.check_params),
            "scanner_version": self.scanner_version,
            "diagnostics": [dict(item) for item in self.diagnostics],
            "extra": dict(self.extra),
        }

    @classmethod
    def from_dict(
        cls,
        data: dict[str, Any],
        *,
        profile_id: str = "",
        protocol: str = "",
        source: str = "import",
        scanner_version: str = "",
        expected_exit_ip: str | None = None,
        index: int = -1,
    ) -> "LocalPickerResult":
        if not isinstance(data, dict):
            raise ResultError("result must be an object", kind="format", index=index)
        ip = _normalise_ip(data.get("ip") or data.get("address"))
        transport = str(data.get("transport") or "").strip().lower()
        if not transport:
            raise ResultError("result has no transport", kind="missing_transport", index=index)
        try:
            port = int(data.get("port") or 0)
        except (TypeError, ValueError):
            raise ResultError("result port is invalid", kind="invalid_port", index=index) from None
        if not 1 <= port <= 65535:
            raise ResultError("result port is out of range", kind="invalid_port", index=index)
        protocol = str(data.get("protocol") or protocol or "").strip().lower()
        claimed_profile = str(data.get("profile_id") or "")
        if claimed_profile and profile_id and claimed_profile != profile_id:
            raise ResultError(
                "result belongs to another profile", kind="profile_mismatch", index=index
            )
        profile_id = claimed_profile or profile_id
        if not profile_id:
            raise ResultError("result has no profile_id", kind="missing_profile", index=index)

        stage1 = data.get("stage1") if isinstance(data.get("stage1"), dict) else {}
        stage2 = data.get("stage2") if isinstance(data.get("stage2"), dict) else {}
        # A raw Stage 2 row carries the verdict at top level; a normalised
        # document may carry it inside ``stage2``.  Keep both.
        if not stage2:
            stage2 = {
                key: data[key]
                for key in (
                    "e2e_ok", "mode", "http_code", "trace_complete", "error",
                    "error_stage", "error_detail", "exit_ip", "exit_ip_verified",
                    "colo", "e2e_latency_ms", "tls_latency_ms", "attempts_count",
                    "attempt_history", "final_error", "transient", "fingerprint",
                )
                if key in data
            }
        evidence = dict(stage2)
        for key in ("e2e_ok", "mode", "http_code", "trace_complete", "error", "exit_ip", "exit_ip_verified"):
            if key in data and key not in evidence:
                evidence[key] = data[key]
        strict = is_confirmed_pass(evidence, expected_exit_ip)

        latency_source = data.get("latencies") if isinstance(data.get("latencies"), dict) else {}
        latencies = dict(latency_source)
        for key, source_key in (
            ("stage1_ms", "latency_ms"),
            ("tls_ms", "tls_latency_ms"),
            ("e2e_ms", "e2e_latency_ms"),
            ("tcp_ms", "tcp_ms"),
        ):
            if latencies.get(key) is None and data.get(source_key) is not None:
                latencies[key] = _number(data.get(source_key))

        fingerprint_source = data.get("check_params") if isinstance(data.get("check_params"), dict) else {}
        check_params = dict(fingerprint_source)
        for key in ("fingerprint", "expected_exit_ip", "test_url", "mode"):
            if key in data and key not in check_params:
                check_params[key] = data[key]

        scanned_at = str(data.get("scanned_at") or data.get("checked_at") or data.get("ts") or "")
        if not scanned_at:
            scanned_at = _now()
        explicit_id = str(data.get("result_id") or "").strip()
        fingerprint = str(check_params.get("fingerprint") or "")
        result_id = explicit_id or _stable_id(
            profile_id, source, scanned_at, ip, transport, port, fingerprint
        )

        diagnostics = data.get("diagnostics") if isinstance(data.get("diagnostics"), list) else []
        if not strict and data.get("e2e_ok") is True:
            diagnostics = list(diagnostics) + [
                {"kind": "e2e_claim_rejected", "message": "e2e_ok did not pass the strict verdict"}
            ]

        known = {
            "result_id", "source", "scanned_at", "checked_at", "ts", "ip", "address",
            "port", "transport", "protocol", "profile_id", "latencies", "stage1",
            "stage2", "e2e_ok", "exit_ip", "check_params", "scanner_version",
            "diagnostics", "extra", "latency_ms", "tls_latency_ms", "e2e_latency_ms",
            "tcp_ms", "fingerprint", "mode", "http_code", "trace_complete", "error",
            "error_stage", "error_detail", "exit_ip_verified", "colo", "attempts_count",
            "attempt_history", "final_error", "transient", "expected_exit_ip",
            "test_url", "kind",
        }
        extra = dict(data.get("extra") or {})
        for key, value in data.items():
            if key not in known and key not in extra:
                extra[key] = value

        return cls(
            result_id=result_id,
            source=str(data.get("source") or source),
            scanned_at=scanned_at,
            ip=ip,
            port=port,
            transport=transport,
            protocol=protocol,
            profile_id=profile_id,
            latencies=latencies,
            stage1=dict(stage1),
            stage2=dict(stage2),
            e2e_ok=strict,
            exit_ip=str(data.get("exit_ip") or stage2.get("exit_ip") or "") or None,
            check_params=check_params,
            scanner_version=str(data.get("scanner_version") or scanner_version or ""),
            diagnostics=[item for item in diagnostics if isinstance(item, dict)],
            extra=extra,
        )


__all__ = ["LocalPickerResult", "ResultError"]
