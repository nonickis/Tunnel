"""Final Stage 2 pool: strict-PASS nodes, per transport, deterministic.

The module is pure - it reads in-memory result dictionaries and returns a new
dictionary.  It never touches the network, Xray, files or the clock, so the
same input always produces the same pool.

Admission is decided *only* by
:func:`cfpicker.stage2_checkpoint.is_confirmed_pass`, which re-checks the whole
strict verdict (``e2e_ok``, ``mode``, HTTP 200, complete trace, no error and a
confirmed public egress).  :func:`rejection_reason` exists purely to explain a
rejection in the report; it never decides anything.
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from .stage2_checkpoint import is_confirmed_pass


@dataclass(frozen=True)
class PoolSettings:
    """Pool policy.

    ``max_per_transport`` is applied to XHTTP and WS separately; ``0`` means no
    limit.  With ``require_fingerprint`` every admitted result must carry the
    fingerprint that is current for its transport.
    """

    max_per_transport: int = 0
    require_fingerprint: bool = True
    expected_exit_ip: str | None = None
    transports: tuple[str, ...] = ("xhttp", "ws")

    def __post_init__(self) -> None:
        if int(self.max_per_transport) < 0:
            raise ValueError("max_per_transport must be >= 0 (0 means no limit)")
        names: list[str] = []
        for name in self.transports:
            if not isinstance(name, str) or not name:
                raise ValueError("transport names must be non-empty strings")
            if name not in names:
                names.append(name)
        if not names:
            raise ValueError("at least one transport is required")
        object.__setattr__(self, "max_per_transport", int(self.max_per_transport))
        object.__setattr__(self, "transports", tuple(names))


# --------------------------------------------------------------------- helpers
def _public_ip(value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def _normalise_ip(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return str(ipaddress.IPv4Address(value.strip()))
    except ValueError:
        return None


def _number(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def rejection_reason(result: Any, expected_exit_ip: str | None = None) -> str:
    """Explain why :func:`is_confirmed_pass` would reject ``result``.

    Diagnostic only: :func:`build_pool` never uses this to decide admission.
    """
    if not isinstance(result, dict):
        return "invalid_result"
    if result.get("mode") != "strict":
        return "compat_mode"
    try:
        status = int(result.get("http_code") or 0)
    except (TypeError, ValueError):
        status = 0
    if status != 200:
        return "http_status"
    if result.get("trace_complete") is not True:
        return "incomplete_trace"
    if result.get("error") is not None:
        return "has_error"
    if expected_exit_ip:
        if result.get("exit_ip_verified") is not True:
            return "egress_unverified"
    elif not _public_ip(result.get("exit_ip")):
        return "egress_unverified"
    return "not_passed"


def _quality_key(result: dict[str, Any]) -> tuple[Any, ...]:
    """Best duplicate first: latency, then TLS latency, then canonical content.

    The final canonical-JSON component makes the choice independent of input
    order even when every latency is equal.
    """
    e2e = _number(result.get("e2e_latency_ms"))
    tls = _number(result.get("tls_latency_ms"))
    canonical = json.dumps(result, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return (
        e2e is None,
        e2e if e2e is not None else 0.0,
        tls is None,
        tls if tls is not None else 0.0,
        canonical,
    )


def _sort_key(record: dict[str, Any]) -> tuple[Any, ...]:
    e2e = _number(record.get("e2e_latency_ms"))
    tls = _number(record.get("tls_latency_ms"))
    try:
        numeric_ip = int(ipaddress.IPv4Address(record["ip"]))
    except (KeyError, ValueError):
        numeric_ip = 0
    return (
        e2e is None,
        e2e if e2e is not None else 0.0,
        tls is None,
        tls if tls is not None else 0.0,
        numeric_ip,
    )


def _entry(record: dict[str, Any], rank: int) -> dict[str, Any]:
    fingerprint = record.get("fingerprint")
    return {
        "rank": rank,
        "ip": record["ip"],
        "transport": record["transport"],
        "port": record.get("port"),
        "latency_ms": _number(record.get("e2e_latency_ms")),
        "tls_latency_ms": _number(record.get("tls_latency_ms")),
        "colo": record.get("colo"),
        "exit_ip": record.get("exit_ip"),
        "fingerprint": fingerprint if isinstance(fingerprint, str) else None,
    }


def _reject(ip: Any, transport: Any, reason: str) -> dict[str, str]:
    return {
        "ip": ip if isinstance(ip, str) else "",
        "transport": transport if isinstance(transport, str) else "",
        "reason": reason,
    }


# ------------------------------------------------------------------------ pool
def build_pool(
    results: Iterable[dict[str, Any]],
    current_fingerprints: Mapping[str, str] | None = None,
    settings: PoolSettings | None = None,
) -> dict[str, Any]:
    """Build the final per-transport pool from Stage 2 result dictionaries.

    * admission: :func:`is_confirmed_pass` only (compat results never qualify);
    * fingerprint: when required, the result must carry the fingerprint that is
      current for its transport (``current_fingerprints[transport]``);
    * dedup by ``(transport, ip)`` keeping the best latency;
    * deterministic order: ``e2e_latency_ms``, ``tls_latency_ms``, numeric IP,
      with ``None`` last;
    * ``max_per_transport`` is applied per transport, after sorting.

    The result is ``{"transports", "rejected", "stats"}`` and contains no
    UUID, token, profile or configuration data.
    """
    settings = settings or PoolSettings()
    transports = settings.transports
    fingerprints = current_fingerprints or {}

    pools: dict[str, list[dict[str, Any]]] = {name: [] for name in transports}
    rejected: list[dict[str, str]] = []
    stats: dict[str, Any] = {
        name: {"pass": 0, "rejected": 0, "truncated": 0} for name in transports
    }
    stats["duplicates"] = 0
    stats["stale_fingerprint"] = 0

    eligible: dict[tuple[str, str], list[dict[str, Any]]] = {}

    for item in results or []:
        if not isinstance(item, dict):
            rejected.append(_reject("", "", "invalid_result"))
            continue
        transport = item.get("transport")
        if transport not in transports:
            rejected.append(_reject(item.get("ip"), transport, "unsupported_transport"))
            continue
        ip = _normalise_ip(item.get("ip"))
        if ip is None:
            rejected.append(_reject(item.get("ip"), transport, "invalid_ip"))
            continue

        if not is_confirmed_pass(item, settings.expected_exit_ip):
            rejected.append(_reject(ip, transport, rejection_reason(item, settings.expected_exit_ip)))
            continue

        if settings.require_fingerprint:
            fingerprint = item.get("fingerprint")
            current = fingerprints.get(transport)
            if (
                not isinstance(fingerprint, str)
                or not fingerprint
                or not isinstance(current, str)
                or not current
                or fingerprint != current
            ):
                stats["stale_fingerprint"] += 1
                rejected.append(_reject(ip, transport, "stale_fingerprint"))
                continue

        record = dict(item)
        record["ip"] = ip
        eligible.setdefault((transport, ip), []).append(record)

    best: dict[tuple[str, str], dict[str, Any]] = {}
    for key, records in eligible.items():
        if len(records) == 1:
            best[key] = records[0]
            continue
        records.sort(key=_quality_key)
        best[key] = records[0]
        stats["duplicates"] += len(records) - 1
        for extra in records[1:]:
            rejected.append(_reject(key[1], key[0], "duplicate"))

    for name in transports:
        items = [record for (transport, _), record in best.items() if transport == name]
        items.sort(key=_sort_key)

        truncated = 0
        limit = settings.max_per_transport
        if limit and len(items) > limit:
            truncated = len(items) - limit
            for extra in items[limit:]:
                rejected.append(_reject(extra["ip"], name, "over_limit"))
            items = items[:limit]

        pools[name] = [_entry(record, rank) for rank, record in enumerate(items, 1)]
        stats[name]["pass"] = len(items)
        stats[name]["truncated"] = truncated

    for item in rejected:
        bucket = stats.get(item["transport"])
        if isinstance(bucket, dict) and item["reason"] != "over_limit":
            bucket["rejected"] += 1

    rejected.sort(key=lambda item: (item["transport"], item["ip"], item["reason"]))
    return {"transports": pools, "rejected": rejected, "stats": stats}
