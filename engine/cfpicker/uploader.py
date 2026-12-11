"""Stage 3 - upload verified nodes to the picker API.

Rules enforced here:

* only nodes that pass the full strict verdict (``is_confirmed_pass``) are
  uploaded - a bare ``e2e_ok`` flag is never enough, so a compat-mode run, an
  incomplete trace, a non-200 response or an unconfirmed egress cannot leak
  into the payload;
* the payload never contains the VLESS UUID, the API token or any local path;
* an Idempotency-Key derived from the payload makes retries safe server-side;
* browser-like headers are sent because Cloudflare Error 1010 blocks bare
  automation user agents (reproduced during Stage 0);
* 4xx responses are not retried, 5xx/network errors are retried with backoff.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import socket
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from . import API_VERSION, USER_AGENT
from .stage2_checkpoint import is_confirmed_pass

RETRYABLE = {408, 425, 429, 500, 502, 503, 504}


class UploadError(RuntimeError):
    def __init__(self, message: str, status: int | None = None, retryable: bool = False) -> None:
        super().__init__(message)
        self.status = status
        self.retryable = retryable


@dataclass
class UploadResult:
    status: int
    accepted: int = 0
    rejected: int = 0
    duplicates: int = 0
    subscription_url: str | None = None
    message: str = ""
    attempts: int = 1
    body: dict[str, Any] = field(default_factory=dict)


def _nodes_from_results(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Server node objects; one per ``(transport, ip)``, first one wins."""
    nodes: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for item in results or []:
        if not isinstance(item, dict):
            continue
        key = (item.get("transport", ""), item.get("ip", ""))
        if key in seen:
            continue
        seen.add(key)
        nodes.append(
            {
                "transport": item["transport"],
                "ip": item["ip"],
                "port": int(item["port"]),
                "latency_ms": item.get("e2e_latency_ms") or item.get("tls_latency_ms"),
                "colo": (item.get("colo") or "")[:8],
                "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            }
        )
    return nodes


def _envelope(nodes: list[dict[str, Any]], device_name: str) -> dict[str, Any]:
    return {
        "api_version": API_VERSION,
        "device_name": device_name[:64],
        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "nodes": nodes,
    }


def build_payload(e2e_results: list[dict[str, Any]], device_name: str = "") -> dict[str, Any]:
    """Build the scan payload from strict-PASS results only.

    ``is_confirmed_pass`` is the single admission criterion: ``e2e_ok`` alone,
    compat mode, a non-200 status, an incomplete trace, an error or an
    unconfirmed egress all exclude the pair.  Duplicate ``(transport, ip)``
    pairs collapse to one node.  The payload schema is unchanged.
    """
    admitted = [item for item in (e2e_results or []) if is_confirmed_pass(item)]
    return _envelope(_nodes_from_results(admitted), device_name)


def _ip_key(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def _pool_entries(pool: dict[str, Any]):
    """Yield ``(transport hint, entry)`` from a ``pool.json`` document."""
    nested = pool.get("transports") if isinstance(pool, dict) else None
    buckets = nested if isinstance(nested, dict) else pool if isinstance(pool, dict) else {}
    for name, entries in buckets.items():
        if not isinstance(entries, list):
            continue
        if name in {"xhttp", "ws"} or isinstance(nested, dict):
            for entry in entries:
                yield name, entry


def prepare_payload_from_pool(
    pool: dict[str, Any],
    stage2_results: list[dict[str, Any]],
    device_name: str = "",
    expected_exit_ip: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build the upload payload from ``pool.json`` plus the Stage 2 evidence.

    A pool entry is only a permit: the node is taken from the matching Stage 2
    result, which must agree on ``transport``, ``ip`` and ``fingerprint`` and
    must pass :func:`is_confirmed_pass` again.  Pool entries without an exact
    source result are dropped, so a tampered or hand-edited pool cannot add
    nodes.  The payload envelope is unchanged.
    """
    stats: dict[str, Any] = {
        "pool_nodes": 0,
        "matched": 0,
        "strict_pass": 0,
        "rejected_missing": 0,
        "rejected_fingerprint": 0,
        "rejected_strict": 0,
        "duplicates": 0,
        "prepared": 0,
    }
    rows = [item for item in (stage2_results or []) if isinstance(item, dict)]
    index: dict[tuple[Any, str], list[dict[str, Any]]] = {}
    for row in rows:
        ip = _ip_key(row.get("ip"))
        transport = row.get("transport")
        fingerprint = row.get("fingerprint")
        if not isinstance(transport, str) or not transport or ip is None:
            continue
        if not isinstance(fingerprint, str) or not fingerprint:
            continue
        index.setdefault((transport, ip), []).append(row)

    admitted: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for hint, entry in _pool_entries(pool):
        stats["pool_nodes"] += 1
        if not isinstance(entry, dict):
            stats["rejected_missing"] += 1
            continue
        transport = entry.get("transport") or hint
        ip = _ip_key(entry.get("ip"))
        fingerprint = entry.get("fingerprint")
        if ip is None or not isinstance(transport, str) or not transport:
            stats["rejected_missing"] += 1
            continue
        key = (transport, ip)
        if key in seen:
            stats["duplicates"] += 1
            continue
        if not isinstance(fingerprint, str) or not fingerprint:
            stats["rejected_fingerprint"] += 1
            continue
        candidates = index.get(key) or []
        exact = [row for row in candidates if row.get("fingerprint") == fingerprint]
        if not exact:
            if candidates:
                stats["rejected_fingerprint"] += 1
            else:
                stats["rejected_missing"] += 1
            continue
        stats["matched"] += 1
        confirmed = [row for row in exact if is_confirmed_pass(row, expected_exit_ip)]
        if not confirmed:
            stats["rejected_strict"] += 1
            continue
        confirmed.sort(
            key=lambda row: (
                row.get("e2e_latency_ms") is None,
                row.get("e2e_latency_ms") or 0.0,
            )
        )
        seen.add(key)
        admitted.append(confirmed[0])
        stats["strict_pass"] += 1

    nodes = _nodes_from_results(admitted)
    stats["prepared"] = len(nodes)
    return _envelope(nodes, device_name), stats


def build_payload_from_pool(
    pool: dict[str, Any],
    stage2_results: list[dict[str, Any]],
    device_name: str = "",
    expected_exit_ip: str | None = None,
) -> dict[str, Any]:
    """Pool-gated payload; see :func:`prepare_payload_from_pool`."""
    payload, _ = prepare_payload_from_pool(
        pool, stage2_results, device_name, expected_exit_ip
    )
    return payload


def payload_idempotency_key(payload: dict[str, Any]) -> str:
    material = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(material).hexdigest()[:48]


def _post(url: str, body: bytes, token: str, key: str, timeout: float) -> tuple[int, bytes]:
    request = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
            "Accept-Language": "en-US,en;q=0.9",
            "X-API-Version": str(API_VERSION),
            "Idempotency-Key": key,
            "Cache-Control": "no-store",
        },
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.status, response.read(65536)


def upload_results(
    api_base: str,
    api_token: str,
    e2e_results: list[dict[str, Any]],
    device_name: str = "",
    timeout: float = 20.0,
    retries: int = 2,
    sleep=time.sleep,
    payload: dict[str, Any] | None = None,
) -> UploadResult:
    if not api_token:
        raise UploadError("missing API token", retryable=False)
    if payload is None:
        payload = build_payload(e2e_results, device_name)
    if not payload["nodes"]:
        raise UploadError("no E2E-verified nodes to upload", retryable=False)

    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if len(body) > 256 * 1024:
        raise UploadError("payload too large", retryable=False)
    key = payload_idempotency_key(payload)
    url = api_base.rstrip("/") + "/api/scan"
    last_error: Exception | None = None

    for attempt in range(1, retries + 2):
        try:
            status, raw = _post(url, body, api_token, key, timeout)
        except urllib.error.HTTPError as exc:
            detail = exc.read(2048).decode("utf-8", "replace")
            if exc.code in RETRYABLE and attempt <= retries:
                last_error = UploadError(f"HTTP {exc.code}", exc.code, retryable=True)
                sleep(min(8.0, 0.5 * 2 ** (attempt - 1)))
                continue
            raise UploadError(
                f"upload rejected: HTTP {exc.code}: {_safe(detail)}",
                exc.code,
                retryable=exc.code in RETRYABLE,
            ) from None
        except (urllib.error.URLError, socket.timeout, TimeoutError) as exc:
            last_error = exc
            if attempt <= retries:
                sleep(min(8.0, 0.5 * 2 ** (attempt - 1)))
                continue
            raise UploadError(f"network error: {exc}", retryable=True) from None

        try:
            parsed = json.loads(raw.decode("utf-8")) if raw else {}
        except (ValueError, UnicodeDecodeError):
            parsed = {}
        return UploadResult(
            status=status,
            accepted=int(parsed.get("accepted", 0)),
            rejected=int(parsed.get("rejected", 0)),
            duplicates=int(parsed.get("duplicates", 0)),
            subscription_url=parsed.get("subscription_url"),
            message=str(parsed.get("message", ""))[:200],
            attempts=attempt,
            body=parsed,
        )

    raise UploadError(f"upload failed after retries: {last_error}", retryable=True)


def _safe(text: str) -> str:
    text = " ".join(text.split())
    return text[:200]
