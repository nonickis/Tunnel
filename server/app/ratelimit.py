"""Small in-process rate limiter.

The deployment is a single uvicorn worker, so an in-memory sliding window is
sufficient and avoids a Redis dependency.  Keys are hashed client identifiers,
never raw IPs.
"""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from typing import Callable

from fastapi import HTTPException, Request, status

from .security import hash_ip


class RateLimiter:
    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()
        self._clock = clock

    def check(self, key: str, limit: int, window: int) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds)."""
        now = self._clock()
        with self._lock:
            bucket = self._hits[key]
            while bucket and now - bucket[0] >= window:
                bucket.popleft()
            if len(bucket) >= limit:
                retry = max(1, int(window - (now - bucket[0])) + 1)
                return False, retry
            bucket.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


def client_key(request: Request, pepper: str) -> str:
    """Trust CF-Connecting-IP only from a loopback peer (cloudflared)."""
    peer = request.client.host if request.client else "unknown"
    forwarded = ""
    if peer in {"127.0.0.1", "::1", "localhost"}:
        forwarded = request.headers.get("cf-connecting-ip", "").strip()
        if not forwarded:
            forwarded = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
    return hash_ip(pepper, forwarded or peer)


def enforce(
    request: Request,
    bucket: str,
    limit: int,
    window: int,
    subject: str | None = None,
) -> None:
    settings = request.app.state.settings
    limiter: RateLimiter = request.app.state.limiter
    key = f"{bucket}:{subject or client_key(request, settings.token_pepper)}"
    allowed, retry = limiter.check(key, limit, window)
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="rate limit exceeded",
            headers={"Retry-After": str(retry)},
        )
