"""Stage 1.5 - real TCP + TLS screening for both transports.

Unlike the Stage 1 reachability probe, this stage:

* connects to the real transport port (443 / 2053);
* uses the real SNI from the profile and the real ALPN list;
* verifies the certificate chain and hostname;
* records TCP and TLS latency separately and keeps every error;
* retries a candidate once before dropping it, so a single transient failure
  does not remove an otherwise good edge address.
"""

from __future__ import annotations

import asyncio
import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Iterable

from .config import TlsConfig, Transport
from .models import TlsResult

ProgressFn = Callable[[dict[str, Any]], None]


def _classify(exc: BaseException) -> tuple[str, str]:
    if isinstance(exc, ssl.SSLCertVerificationError):
        return "cert_verify", str(exc)[:200]
    if isinstance(exc, ssl.SSLError):
        return "tls_handshake", str(exc)[:200]
    if isinstance(exc, (asyncio.TimeoutError, TimeoutError, socket.timeout)):
        return "timeout", ""
    if isinstance(exc, ConnectionRefusedError):
        return "refused", ""
    if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
        return "reset", ""
    if isinstance(exc, socket.gaierror):
        return "dns", ""
    if isinstance(exc, OSError):
        return "network", str(exc)[:200]
    return type(exc).__name__, str(exc)[:200]


def _cert_info(sock: ssl.SSLSocket) -> tuple[str | None, str | None]:
    try:
        cert = sock.getpeercert() or {}
    except ValueError:
        return None, None
    subject = None
    for rdn in cert.get("subject", ()):
        for key, value in rdn:
            if key == "commonName":
                subject = value
    expires = cert.get("notAfter")
    if expires:
        try:
            expires = datetime.strptime(expires, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=timezone.utc
            ).isoformat(timespec="seconds")
        except ValueError:
            pass
    return subject, expires


async def check_one(
    ip: str,
    transport: Transport,
    cfg: TlsConfig,
    prefix: str = "",
    prefix16: str = "",
) -> TlsResult:
    """TCP connect + TLS handshake for one (ip, transport).

    ``tls_ok`` is only True after a completed, verified handshake with the
    expected ALPN protocol.
    """
    result = TlsResult(
        ip=ip,
        prefix=prefix,
        prefix16=prefix16 or ".".join(ip.split(".")[:2]),
        transport=transport.name,
        port=transport.port,
        sni=transport.sni,
    )
    last_error: tuple[str, str] | None = None
    overall = time.perf_counter()

    for attempt in range(1, cfg.retries + 2):
        result.attempts = attempt
        context = ssl.create_default_context()
        context.set_alpn_protocols(list(transport.alpn))
        writer: asyncio.StreamWriter | None = None
        tls_transport: asyncio.BaseTransport | None = None
        tcp_started = time.perf_counter()
        try:
            # Separate TCP from TLS so tcp_ok only means "the socket opened".
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, transport.port), timeout=cfg.timeout
            )
            result.tcp_ok = True
            result.tcp_ms = round((time.perf_counter() - tcp_started) * 1000.0, 1)

            loop = asyncio.get_running_loop()
            protocol = writer.transport.get_protocol()
            tls_started = time.perf_counter()
            tls_transport = await asyncio.wait_for(
                loop.start_tls(
                    writer.transport,
                    protocol,
                    context,
                    server_hostname=transport.sni,
                ),
                timeout=cfg.timeout,
            )
            result.tls_ms = round((time.perf_counter() - tls_started) * 1000.0, 1)
            tls_sock = tls_transport.get_extra_info("ssl_object")
            selected = tls_sock.selected_alpn_protocol() if tls_sock else None
            subject, expires = _cert_info(tls_sock) if tls_sock else (None, None)

            result.alpn = selected
            result.cert_subject = subject
            result.cert_expires = expires
            result.error = None
            result.error_detail = None

            if selected is None:
                result.tls_ok = False
                result.error = "alpn_missing"
                result.error_detail = "server did not negotiate ALPN"
            elif selected not in transport.alpn:
                result.tls_ok = False
                result.error = "alpn_mismatch"
                result.error_detail = f"negotiated {selected}"
            else:
                result.tls_ok = True
            result.latency_ms = round((time.perf_counter() - overall) * 1000.0, 1)
            return result
        except Exception as exc:  # noqa: BLE001 - classified below
            kind, detail = _classify(exc)
            last_error = (kind, detail)
            result.error = kind
            result.error_detail = detail or None
            if kind in {"cert_verify", "alpn_mismatch"}:
                break  # deterministic failure, retrying cannot help
            if attempt <= cfg.retries:
                await asyncio.sleep(min(0.3, 0.1 * attempt))
        finally:
            if tls_transport is not None:
                tls_transport.close()
            if writer is not None:
                writer.close()
            try:
                if writer is not None:
                    await writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass

    result.tls_ok = False
    if last_error:
        result.error, detail = last_error
        result.error_detail = detail or None
    result.latency_ms = round((time.perf_counter() - overall) * 1000.0, 1)
    return result


async def run_stage1_5(
    candidates: Iterable[dict[str, Any]],
    transports: Iterable[Transport],
    cfg: TlsConfig,
    on_progress: ProgressFn | None = None,
    cancelled: Callable[[], bool] | None = None,
) -> list[dict[str, Any]]:
    """Screen every candidate on every transport with bounded concurrency."""
    transports = tuple(transports)
    jobs: list[tuple[str, str, str, Transport]] = []
    for candidate in candidates:
        for transport in transports:
            jobs.append(
                (
                    candidate["ip"],
                    candidate.get("prefix", ""),
                    candidate.get("prefix16", ""),
                    transport,
                )
            )

    semaphore = asyncio.Semaphore(max(1, cfg.concurrency))
    results: list[dict[str, Any]] = []
    done = 0
    total = len(jobs)

    async def worker(
        ip: str, prefix: str, prefix16: str, transport: Transport
    ) -> dict[str, Any] | None:
        nonlocal done
        async with semaphore:
            if cancelled and cancelled():
                return None
            item = await check_one(ip, transport, cfg, prefix, prefix16)
        done += 1
        if on_progress and (done % 20 == 0 or done == total):
            on_progress(
                {"event": "tls_progress", "done": done, "total": total}
            )
        return item.to_dict()

    tasks = [asyncio.create_task(worker(*job)) for job in jobs]
    for task in asyncio.as_completed(tasks):
        item = await task
        if item is not None:
            results.append(item)

    results.sort(key=lambda r: (r["transport"], not r["tls_ok"], r.get("latency_ms") or 1e9))
    return results
