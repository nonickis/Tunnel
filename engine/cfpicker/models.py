"""Plain data models shared by every scanner stage.

Everything here is JSON-serialisable so results can be written to artifacts,
shown in the GUI and uploaded without lossy conversions.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class Candidate:
    """A Stage 1 candidate produced by the DrunkLeen-style discovery."""

    ip: str
    prefix: str
    prefix16: str
    source: str
    latency_ms: int | None = None
    attempts_ok: int = 0
    attempts_total: int = 0
    attempts: list[dict[str, Any]] = field(default_factory=list)
    stage1_ok: bool = False
    legacy_score: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Candidate":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass
class TlsResult:
    """TCP + TLS screening result for one (ip, transport) pair."""

    ip: str
    prefix: str
    prefix16: str
    transport: str
    port: int
    tcp_ok: bool = False
    tls_ok: bool = False
    tcp_ms: float | None = None
    tls_ms: float | None = None
    latency_ms: float | None = None
    alpn: str | None = None
    sni: str | None = None
    cert_subject: str | None = None
    cert_expires: str | None = None
    attempts: int = 1
    error: str | None = None
    error_detail: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "TlsResult":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass
class E2eResult:
    """Real VLESS end-to-end result for one (ip, transport) pair."""

    ip: str
    prefix: str | None
    prefix16: str | None
    transport: str
    port: int
    tls_latency_ms: float | None = None
    e2e_latency_ms: float | None = None
    http_code: int = 0
    body_bytes: int = 0
    trace_complete: bool = False
    exit_ip: str | None = None
    exit_ip_verified: bool = False
    colo: str | None = None
    e2e_ok: bool = False
    mode: str = "strict"
    error: str | None = None
    error_stage: str | None = None
    error_detail: str | None = None
    # Retry bookkeeping (populated by ``verify_candidate_with_retries``).
    # Plain ``verify_candidate`` leaves the defaults: one attempt, no history.
    attempts_count: int = 1
    attempt_history: list[dict[str, Any]] = field(default_factory=list)
    final_error: str | None = None
    transient: bool = False
    # Configuration fingerprint this result was produced under (see
    # ``stage2_checkpoint.pair_fingerprint``).  Optional: old artifacts and
    # direct constructions simply leave it ``None``.
    fingerprint: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "E2eResult":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})


@dataclass
class ScanReport:
    """Aggregate of one scan run; safe to export (contains no secrets)."""

    started_at: str
    finished_at: str | None = None
    stage1: list[dict[str, Any]] = field(default_factory=list)
    tls: list[dict[str, Any]] = field(default_factory=list)
    e2e: list[dict[str, Any]] = field(default_factory=list)
    cancelled: bool = False
    stats: dict[str, Any] = field(default_factory=dict)
    engine_version: str = "0.1.0"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
