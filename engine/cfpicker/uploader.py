"""Stage 3 - upload verified nodes to the picker API.

Rules enforced here:

* only ``e2e_ok`` nodes are uploaded;
* the payload never contains the VLESS UUID, the API token or any local path;
* an Idempotency-Key derived from the payload makes retries safe server-side;
* browser-like headers are sent because Cloudflare Error 1010 blocks bare
  automation user agents (reproduced during Stage 0);
* 4xx responses are not retried, 5xx/network errors are retried with backoff.
"""

from __future__ import annotations

import hashlib
import json
import socket
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from . import API_VERSION, USER_AGENT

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


def build_payload(e2e_results: list[dict[str, Any]], device_name: str = "") -> dict[str, Any]:
    nodes: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for item in e2e_results:
        if not item.get("e2e_ok"):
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
    return {
        "api_version": API_VERSION,
        "device_name": device_name[:64],
        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "nodes": nodes,
    }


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
) -> UploadResult:
    if not api_token:
        raise UploadError("missing API token", retryable=False)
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
