"""Stage 2 - real VLESS end-to-end verification through a local Xray.

Every candidate gets:

* its own temporary directory (0700) and its own free SOCKS port;
* a config file written with mode 0600 containing the user UUID;
* a started Xray subprocess, readiness checked by a real TCP connect;
* one HTTP request to the Cloudflare trace endpoint through SOCKS5;
* a strict verdict: HTTP 200, full trace, and (when configured) the expected
  egress IP.

The config file is overwritten and removed in ``finally`` even on cancellation,
and the subprocess is always terminated.
"""

from __future__ import annotations

import ipaddress
import json
import os
import random
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable, Iterable
from urllib.parse import urlparse

from . import USER_AGENT
from .config import E2eConfig, Profile, Transport
from .models import E2eResult
from .socks import SocksError, https_get_via_socks, parse_trace
from .stage1 import write_json_atomic

CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
ProgressFn = Callable[[dict[str, Any]], None]

#: Trace endpoint used when ``test_url`` is missing or not an absolute HTTPS URL.
DEFAULT_TRACE_HOST = "www.cloudflare.com"
DEFAULT_TRACE_PATH = "/cdn-cgi/trace"


def trace_target(test_url: str | None) -> tuple[str, str]:
    """``(host, request_path)`` for the E2E trace request.

    One shared implementation for the verifier and for
    :func:`stage2_checkpoint.pair_fingerprint`, so a fingerprint can never
    describe a different URL than the one actually fetched.  The query string
    is preserved; the URL port is ignored because the SOCKS request always
    targets 443.  Anything that is not an absolute ``https://`` URL with a
    hostname falls back to the project default.
    """
    parsed = urlparse(test_url or "")
    if parsed.scheme != "https" or not parsed.hostname:
        return DEFAULT_TRACE_HOST, DEFAULT_TRACE_PATH
    path = parsed.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return parsed.hostname, path


class XrayNotFound(RuntimeError):
    pass


def find_free_port(host: str = "127.0.0.1") -> int:
    """Deprecated single-shot helper; prefer :class:`PortAllocator`.

    Kept for compatibility.  It cannot know about ports another task already
    took, so Stage 2 itself uses the shared allocator below.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


class PortAllocator:
    """Thread-safe loopback port garage for concurrent E2E tasks.

    A port handed out here is never handed out again until it is released, so
    two workers cannot race onto the same SOCKS port.  The lock covers only
    the bookkeeping, never the E2E request itself.
    """

    def __init__(self, host: str = "127.0.0.1") -> None:
        self.host = host
        self._lock = threading.Lock()
        self._in_use: set[int] = set()

    def acquire(self, attempts: int = 64) -> int:
        with self._lock:
            for _ in range(attempts):
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                    sock.bind((self.host, 0))
                    port = int(sock.getsockname()[1])
                if port not in self._in_use:
                    self._in_use.add(port)
                    return port
            raise OSError("no free loopback port available")

    def release(self, port: int | None) -> None:
        if port is None:
            return
        with self._lock:
            self._in_use.discard(port)

    @property
    def in_use(self) -> frozenset[int]:
        with self._lock:
            return frozenset(self._in_use)


#: Shared allocator used by every ``verify_candidate`` call in this process.
PORT_ALLOCATOR = PortAllocator()


def build_xray_config(
    profile: Profile,
    transport: Transport,
    ip: str,
    socks_port: int,
    log_path: Path,
) -> dict[str, Any]:
    """Build the Xray config for a single candidate and transport."""
    stream: dict[str, Any] = {
        "network": transport.name,
        "security": "tls",
        "tlsSettings": {
            "serverName": transport.sni,
            "alpn": list(transport.alpn),
        },
    }
    if transport.name == "xhttp":
        settings = {"path": transport.path, "mode": transport.mode or "auto"}
        if transport.xpadding_bytes:
            settings["xPaddingBytes"] = transport.xpadding_bytes
        stream["xhttpSettings"] = settings
    elif transport.name == "ws":
        stream["wsSettings"] = {"path": transport.path, "host": transport.host or transport.sni}
    else:
        raise ValueError(f"unsupported transport: {transport.name}")

    return {
        "log": {"loglevel": "warning", "error": str(log_path)},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": False},
            }
        ],
        "outbounds": [
            {
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": ip,
                            "port": transport.port,
                            "users": [{"id": profile.vless_uuid, "encryption": "none"}],
                        }
                    ]
                },
                "streamSettings": stream,
            }
        ],
    }


#: Transports Stage 2 verifies.  Each one is an independent job.
JOB_TRANSPORTS: tuple[str, ...] = ("xhttp", "ws")


def _pair_latency(value: Any) -> float | None:
    """Best-effort float for a latency field; malformed values become None."""
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _job_sort_key(job: dict[str, Any]) -> tuple[Any, ...]:
    """Deterministic order: fastest first, then transport, then address.

    Missing latency sorts last.  Equal latency keeps a stable order via the
    transport name and the IP, so shuffling the input cannot reshuffle jobs.
    """
    latency = job.get("latency_ms")
    transport = job.get("transport")
    rank = (
        JOB_TRANSPORTS.index(transport)
        if transport in JOB_TRANSPORTS
        else len(JOB_TRANSPORTS)
    )
    return (
        latency is None,
        latency if latency is not None else 0.0,
        rank,
        str(job.get("ip") or ""),
    )


def build_jobs(
    tls_results: Iterable[dict[str, Any]] | None,
    cfg: E2eConfig | None = None,
    max_pairs: int | None = None,
) -> list[dict[str, Any]]:
    """Build one E2E job per successful ``(ip, transport)`` pair.

    Input is the Stage 1.5 artifact (``TlsResult.to_dict()`` rows).  A row is
    used only when ``tls_ok is True``, the transport is one of
    :data:`JOB_TRANSPORTS` and the IP is a valid IPv4 address; anything else is
    skipped without raising, so partial or corrupted input cannot break a run.

    ``max_pairs`` (or ``cfg.max_pairs`` when the argument is omitted) caps the
    total number of jobs; ``0`` or a negative value means "no limit".  The
    legacy ``cfg.top_n`` is deliberately **not** consulted: it used to keep
    only the fastest N candidates per transport, which is exactly the
    behaviour full-coverage verification must not inherit.

    Latency is used for ordering only - no candidate is ever dropped because
    it is slow.  Duplicate pairs are collapsed to the fastest record.  The
    function is pure: it opens no sockets, starts no process and reads no
    files.
    """
    if max_pairs is None:
        max_pairs = cfg.max_pairs if cfg is not None else 0
    try:
        limit = int(max_pairs)
    except (TypeError, ValueError):
        limit = 0
    if limit < 0:
        limit = 0

    if not tls_results:
        return []

    best: dict[tuple[str, str], dict[str, Any]] = {}
    for item in tls_results:
        if not isinstance(item, dict):
            continue
        transport = item.get("transport")
        if transport not in JOB_TRANSPORTS:
            continue
        # Identity check: a truthy string such as "yes" is not a TLS pass.
        if item.get("tls_ok") is not True:
            continue
        raw_ip = item.get("ip")
        if not isinstance(raw_ip, str) or not raw_ip.strip():
            continue
        try:
            ip = str(ipaddress.IPv4Address(raw_ip.strip()))
        except ValueError:
            continue

        job = {
            "ip": ip,
            "transport": transport,
            "prefix": item.get("prefix") or f"{'.'.join(ip.split('.')[:3])}.0/24",
            "prefix16": item.get("prefix16") or ".".join(ip.split(".")[:2]),
            "latency_ms": _pair_latency(item.get("latency_ms")),
        }
        key = (ip, transport)
        previous = best.get(key)
        if previous is None or _job_sort_key(job) < _job_sort_key(previous):
            best[key] = job

    jobs = sorted(best.values(), key=_job_sort_key)
    if limit:
        jobs = jobs[:limit]
    return jobs


#: Failures a retry cannot fix: the answer is deterministic.
PERMANENT_ERRORS: frozenset[str] = frozenset(
    {
        "exit_ip_mismatch",  # egress is fixed by the server, not by the edge
        "incomplete_trace",  # body is not a valid Cloudflare trace
        "xray_not_found",  # local binary/profile problem
        "xray_start_failed",
        "auth",  # SOCKS negotiation refused the method
        "address",
        "protocol",
    }
)

#: Failures that may disappear on a second attempt.  Kept explicit for
#: documentation; anything not in ``PERMANENT_ERRORS`` is treated as transient.
TRANSIENT_ERRORS: frozenset[str] = frozenset(
    {
        "timeout",
        "reset",
        "proxy",
        "connect",
        "closed",
        "network",
        "tls",
        "socks_not_ready",
        "xray_stopped",
        "unknown",
    }
)


def _field(result: Any, name: str, default: Any = None) -> Any:
    """Read a field from an ``E2eResult`` or its ``to_dict()`` form."""
    if isinstance(result, dict):
        return result.get(name, default)
    return getattr(result, name, default)


def is_transient(result: Any) -> bool:
    """Single source of truth for "may a retry fix this?".

    Works on both :class:`~cfpicker.models.E2eResult` and its dict form so the
    classifier can run on freshly finished attempts and on checkpoint rows.
    Unknown/ambiguous errors are treated as transient: a bounded retry is cheap
    and calling something permanent without evidence would drop a good edge.
    """
    if bool(_field(result, "e2e_ok")):
        return False
    error = _field(result, "error")
    if not error:
        return True
    if error in PERMANENT_ERRORS:
        return False
    if error == "http_status":
        raw = _field(result, "http_code", 0)
        try:
            code = int(raw or 0)
        except (TypeError, ValueError):
            code = 0
        if code == 429 or code >= 500:
            return True
        if 400 <= code < 500:
            return False
        return True
    # timeout / reset / proxy / connect / closed / tls / socks_not_ready /
    # xray_stopped / network / anything unknown.
    return True


def _classify_exception(exc: BaseException) -> tuple[str, str]:
    """Map an exception escaping ``verify_candidate`` to an error code."""
    name = type(exc).__name__
    if isinstance(exc, TimeoutError) or name in {"TimeoutError", "Timeout"}:
        return "timeout", "socks"
    if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
        return "reset", "socks"
    if isinstance(exc, OSError):
        return "network", "socks"
    return "unknown", "worker"


def _result_from_exception(
    profile: Profile,
    candidate: dict[str, Any],
    cfg: E2eConfig,
    transport_name: str | None,
    exc: BaseException,
) -> E2eResult:
    """Turn an unexpected exception into a normal result instead of a crash."""
    name = transport_name or candidate.get("transport") or ""
    port = 0
    if name:
        try:
            port = profile.transport(name).port
        except KeyError:
            port = 0
    code, stage = _classify_exception(exc)
    return E2eResult(
        ip=str(candidate.get("ip") or ""),
        prefix=candidate.get("prefix"),
        prefix16=candidate.get("prefix16"),
        transport=name,
        port=port,
        mode="strict" if cfg.strict else "compat",
        error=code,
        error_stage=stage,
        error_detail=f"{type(exc).__name__}: {exc}"[:200],
    )


def _history_entry(attempt: int, result: E2eResult) -> dict[str, Any]:
    """One attempt record: no UUID, no tokens, no config material."""
    return {
        "attempt": attempt,
        "ok": bool(result.e2e_ok),
        "error": result.error,
        "error_stage": result.error_stage,
        "latency_ms": result.e2e_latency_ms,
    }


def verify_candidate_with_retries(
    profile: Profile,
    candidate: dict[str, Any],
    cfg: E2eConfig | None = None,
    transport_name: str | None = None,
    retries: int | None = None,
    backoff_s: float | None = None,
    cancelled: Callable[[], bool] | None = None,
) -> E2eResult | None:
    """Run :func:`verify_candidate` with bounded retries for transient errors.

    The total number of attempts is ``retries + 1`` (``retries=0`` means a
    single attempt).  Only results whose :func:`is_transient` is true are
    retried; permanent failures return immediately.  Backoff grows linearly
    with a small jitter.

    Cancellation is checked before *every* attempt: if it fires before the
    first attempt ``None`` is returned (nothing was verified); if it fires
    between attempts the last result is returned with the history collected so
    far.  The final result always carries ``attempts_count``,
    ``attempt_history``, ``final_error`` and ``transient``.
    """
    cfg = cfg or profile.e2e
    total = max(0, int(cfg.retries if retries is None else retries))
    max_attempts = total + 1
    base = float(cfg.backoff_s if backoff_s is None else backoff_s)
    base = max(0.0, base)

    result: E2eResult | None = None
    history: list[dict[str, Any]] = []

    for attempt in range(1, max_attempts + 1):
        if cancelled and cancelled():
            break
        try:
            result = verify_candidate(
                profile, candidate, cfg=cfg, transport_name=transport_name
            )
        except Exception as exc:  # noqa: BLE001 - a bounded retry, never a crash
            result = _result_from_exception(profile, candidate, cfg, transport_name, exc)
        history.append(_history_entry(attempt, result))
        result.attempts_count = attempt
        result.attempt_history = list(history)
        result.final_error = result.error
        result.transient = is_transient(result)

        if result.e2e_ok:
            result.transient = False
            break
        if not result.transient:
            break
        if attempt >= max_attempts:
            break
        delay = min(30.0, base * attempt) + random.uniform(0.0, 0.15)
        if delay > 0:
            time.sleep(delay)

    if result is None:
        return None
    if not history:
        result.attempts_count = result.attempts_count or 1
    # A cancelled attempt that never ran keeps the last observed verdict.
    result.attempts_count = max(1, len(history))
    result.attempt_history = list(history)
    result.final_error = result.error
    result.transient = is_transient(result)
    return result


def _sanitize(text: str, secrets: Iterable[str]) -> str:
    for secret in secrets:
        if secret:
            text = text.replace(secret, "<redacted>")
    return text[-400:]


def _wait_socks(proc: subprocess.Popen[bytes], port: int, timeout: float) -> tuple[bool, str | None]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return False, "xray_stopped"
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                return True, None
        except OSError:
            time.sleep(0.1)
    return False, "socks_not_ready"


def _stop(proc: subprocess.Popen[bytes], timeout: float = 3.0) -> None:
    """Terminate an Xray process, escalating to kill after ``timeout``."""
    if proc.poll() is not None:
        return
    wait = max(0.1, float(timeout))
    proc.terminate()
    try:
        proc.wait(timeout=wait)
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            proc.wait(timeout=wait)
        except subprocess.TimeoutExpired:
            pass


def verify_candidate(
    profile: Profile,
    candidate: dict[str, Any],
    cfg: E2eConfig | None = None,
    transport_name: str | None = None,
) -> E2eResult:
    """Run one real VLESS E2E check.  Never raises for network failures."""
    cfg = cfg or profile.e2e
    transport = profile.transport(transport_name or candidate["transport"])
    ip = candidate["ip"]
    result = E2eResult(
        ip=ip,
        prefix=candidate.get("prefix"),
        prefix16=candidate.get("prefix16"),
        transport=transport.name,
        port=transport.port,
        tls_latency_ms=candidate.get("latency_ms"),
        mode="strict" if cfg.strict else "compat",
    )

    xray_bin = Path(profile.xray_path).expanduser()
    if not xray_bin.exists():
        result.error = "xray_not_found"
        result.error_stage = "xray"
        result.error_detail = f"binary not found: {xray_bin}"
        return result

    temp_dir = Path(tempfile.mkdtemp(prefix="cfpicker-e2e-"))
    config_path = temp_dir / "config.json"
    log_path = temp_dir / "xray-error.log"
    proc: subprocess.Popen[bytes] | None = None
    socks_port: int | None = None

    try:
        try:
            temp_dir.chmod(0o700)
        except OSError:
            pass
        # Thread-safe: two concurrent candidates never share a SOCKS port.
        socks_port = PORT_ALLOCATOR.acquire()
        config = build_xray_config(profile, transport, ip, socks_port, log_path)
        config_path.write_text(json.dumps(config), encoding="utf-8")
        try:
            config_path.chmod(0o600)
        except OSError:
            pass

        try:
            proc = subprocess.Popen(
                [str(xray_bin), "run", "-c", str(config_path)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=CREATE_NO_WINDOW,
            )
        except OSError as exc:
            result.error = "xray_start_failed"
            result.error_stage = "xray"
            result.error_detail = str(exc)[:200]
            return result

        ready, reason = _wait_socks(proc, socks_port, cfg.socks_timeout)
        if not ready:
            result.error = reason or "socks_not_ready"
            result.error_stage = "socks"
            return result

        trace_host, trace_path = trace_target(cfg.test_url)
        try:
            response = https_get_via_socks(
                "127.0.0.1",
                socks_port,
                trace_host,
                trace_path,
                timeout=cfg.request_timeout,
                user_agent=USER_AGENT,
            )
        except SocksError as exc:
            result.error = exc.stage
            result.error_stage = "socks" if exc.stage in {"proxy", "connect", "timeout"} else exc.stage
            result.error_detail = exc.detail
            return result

        result.e2e_latency_ms = round(response.total_ms, 1)
        result.http_code = response.status
        result.body_bytes = len(response.body)
        trace = parse_trace(response.body)
        result.exit_ip = trace.get("ip")
        result.colo = trace.get("colo")
        complete = trace_is_complete(response.status, trace)
        result.trace_complete = complete

        if response.status != 200:
            result.error = "http_status"
            result.error_stage = "http"
            result.error_detail = f"status={response.status}"
        elif not complete:
            result.error = "incomplete_trace"
            result.error_stage = "trace"
            result.error_detail = ",".join(sorted(trace))[:200] or "empty body"
        elif cfg.expected_exit_ip:
            result.exit_ip_verified = result.exit_ip == cfg.expected_exit_ip
            if not result.exit_ip_verified:
                result.error = "exit_ip_mismatch"
                result.error_stage = "egress"
                result.error_detail = "egress IP does not match the profile"
        # A configured expected IP is mandatory in strict mode; in compat mode
        # it is recorded but does not fail the candidate (comparative runs).
        if cfg.strict:
            result.e2e_ok = bool(
                complete
                and (not cfg.expected_exit_ip or result.exit_ip_verified)
                and result.error is None
            )
        else:
            result.e2e_ok = bool(complete)
    finally:
        if proc is not None:
            _stop(proc, cfg.shutdown_timeout)
        PORT_ALLOCATOR.release(socks_port)
        if not cfg.keep_temp:
            _secure_remove(config_path)
            shutil.rmtree(temp_dir, ignore_errors=True)

    if not result.e2e_ok and result.error is None:
        result.error = "unknown"
        result.error_stage = result.error_stage or "unknown"
    return result


TRACE_FIELDS = ("ip", "colo", "http", "visit_scheme", "tls")


def trace_is_complete(status: int, trace: dict[str, str]) -> bool:
    """A trace body is complete when it is a 200 with a real egress address.

    The trace ``http`` field is the HTTP *version* (``http/1.1``, ``http/2``),
    never a status code; the status comes from the response itself.
    """
    return (
        status == 200
        and all(key in trace for key in TRACE_FIELDS)
        and _is_public_ip(trace.get("ip"))
    )


def _is_public_ip(value: str | None) -> bool:
    if not value:
        return False
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def _secure_remove(path: Path) -> None:
    try:
        if path.exists():
            with open(path, "r+b") as handle:
                handle.seek(0, os.SEEK_END)
                size = handle.tell()
                handle.seek(0)
                handle.write(os.urandom(size))
                handle.flush()
                os.fsync(handle.fileno())
            path.unlink(missing_ok=True)
    except OSError:
        pass


def read_xray_log(path: Path, secrets: Iterable[str]) -> str | None:
    """Return a sanitised tail of the Xray log (UUID never leaks)."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    clean = _sanitize(text.strip(), secrets)
    return clean or None


class Stage2Results(list):
    """The historical ``list`` of pair results, plus a ``summary``.

    Subclassing ``list`` keeps every existing caller working (iteration,
    indexing, ``len``, JSON dumping) while exposing the structured counters on
    ``.summary`` instead of breaking the return contract.
    """

    summary: dict[str, Any]

    def __init__(self, items: Iterable[dict[str, Any]] = ()) -> None:
        super().__init__(items)
        self.summary = {}


def summarize_stage2(
    jobs: Iterable[dict[str, Any]],
    results: Iterable[dict[str, Any]],
    cfg: E2eConfig | None = None,
    reused_keys: Iterable[tuple[str, str]] = (),
) -> dict[str, Any]:
    """Per-transport Stage 2 counters; PASS is the full strict verdict."""
    from .stage2_checkpoint import is_confirmed_pass

    jobs = list(jobs)
    results = [
        item.to_dict() if hasattr(item, "to_dict") else item for item in results
    ]
    reused = set(reused_keys)
    expected_exit_ip = cfg.expected_exit_ip if cfg is not None else None

    names: list[str] = ["xhttp", "ws"]
    for job in jobs:
        name = job.get("transport")
        if name and name not in names:
            names.append(name)

    def empty() -> dict[str, int]:
        return {"jobs": 0, "pass": 0, "fail": 0, "reused": 0, "checked": 0}

    per = {name: empty() for name in names}
    for job in jobs:
        per.setdefault(job["transport"], empty())["jobs"] += 1

    for item in results:
        name = item.get("transport") or ""
        bucket = per.setdefault(name, empty())
        if (item.get("ip"), name) in reused:
            bucket["reused"] += 1
        else:
            bucket["checked"] += 1
        if is_confirmed_pass(item, expected_exit_ip):
            bucket["pass"] += 1
        else:
            bucket["fail"] += 1

    total = len(jobs)
    completed = len(results)
    return {
        "total_jobs": total,
        "completed": completed,
        "reused": sum(bucket["reused"] for bucket in per.values()),
        "checked": sum(bucket["checked"] for bucket in per.values()),
        "cancelled": max(0, total - completed),
        "failed": sum(bucket["fail"] for bucket in per.values()),
        "transports": per,
    }


def run_stage2(
    profile: Profile,
    tls_results: Iterable[dict[str, Any]],
    cfg: E2eConfig | None = None,
    top_n: int | None = None,
    on_progress: ProgressFn | None = None,
    cancelled: Callable[[], bool] | None = None,
    *,
    checkpoint_path: Path | str | None = None,
    resume: bool = True,
    recheck_failed: bool = False,
    max_pairs: int | None = None,
) -> Stage2Results:
    """Verify every TLS-passing ``(ip, transport)`` pair.

    Selection is :func:`build_jobs` (deduplicated, deterministic order).
    ``top_n`` is accepted for backwards compatibility and **ignored** - it used
    to keep only the fastest N candidates per transport.  The only cap is
    ``max_pairs`` (argument, else ``cfg.max_pairs``; ``0`` = every pair) and it
    applies to the total number of unique pairs.

    Each pair is verified through :func:`verify_candidate_with_retries`; the
    strict verdict of :func:`verify_candidate` is unchanged.  With
    ``checkpoint_path`` every finished pair is appended immediately:

    * confirmed PASS with the current fingerprint -> reused;
    * transient failure -> rechecked;
    * permanent failure -> reused only with ``cfg.reuse_permanent`` and never
      with ``recheck_failed``;
    * different fingerprint -> always rechecked;
    * ``resume=False`` disables reuse but keeps the file untouched.

    Returns a :class:`Stage2Results` (a ``list`` with ``.summary``).
    """
    from .stage2_checkpoint import CheckpointStore, checkpoint_key, pair_fingerprint

    cfg = cfg or profile.e2e
    if max_pairs is None:
        limit = int(cfg.max_pairs or 0)
    else:
        limit = int(max_pairs)
    if limit < 0:
        limit = 0

    jobs = build_jobs(tls_results, max_pairs=limit)
    fingerprints = {
        transport.name: pair_fingerprint(profile, transport, cfg)
        for transport in profile.transports
    }
    store = (
        CheckpointStore(checkpoint_path, expected_exit_ip=cfg.expected_exit_ip)
        if checkpoint_path
        else None
    )
    reuse_permanent = bool(cfg.reuse_permanent and not recheck_failed)

    pending: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []
    reused_keys: set[tuple[str, str]] = set()

    for job in jobs:
        fingerprint = fingerprints.get(job["transport"]) or ""
        if store is not None and resume:
            saved = store.get_reusable(
                checkpoint_key(job["ip"], job["transport"]),
                fingerprint,
                reuse_permanent=reuse_permanent,
            )
            if saved is not None:
                results.append(dict(saved))
                reused_keys.add((job["ip"], job["transport"]))
                continue
        pending.append(job)

    done = 0
    counter_lock = threading.Lock()

    def run_one(job: dict[str, Any]) -> E2eResult | None:
        return verify_candidate_with_retries(
            profile, job, cfg=cfg, cancelled=cancelled
        )

    if pending:
        workers = max(1, min(int(cfg.workers), len(pending)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {}
            for job in pending:
                if cancelled and cancelled():
                    break  # no new pair starts after cancellation
                futures[pool.submit(run_one, job)] = job

            for future in as_completed(futures):
                job = futures[future]
                try:
                    result = future.result()
                except Exception as exc:  # noqa: BLE001 - one pair must not sink the run
                    result = _result_from_exception(profile, job, cfg, None, exc)
                if result is None:
                    continue  # cancelled before its first attempt

                result.fingerprint = fingerprints.get(result.transport)
                item = result.to_dict()
                if store is not None:
                    try:
                        store.save(
                            item,
                            result.fingerprint or "",
                            key=checkpoint_key(result.ip, result.transport),
                        )
                    except (OSError, ValueError):
                        # A checkpoint write failure must not lose the result that
                        # is already in memory, nor the pairs that follow.
                        pass
                results.append(item)
                with counter_lock:
                    done += 1
                    position = done
                if on_progress:
                    on_progress(
                        {
                            "event": "e2e_progress",
                            "done": position,
                            "total": len(pending),
                            "ip": item.get("ip"),
                            "transport": item.get("transport"),
                            "ok": bool(item.get("e2e_ok")),
                            "error": item.get("error"),
                            "transient": bool(item.get("transient")),
                            "attempt": item.get("attempts_count", 1),
                        }
                    )

    payload = Stage2Results(results)
    payload.summary = summarize_stage2(jobs, results, cfg, reused_keys)
    return payload


def save_stage2(path: Path, results: list[dict[str, Any]]) -> None:
    write_json_atomic(path, results)
