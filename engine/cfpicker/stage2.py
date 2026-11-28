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

import json
import os
import shutil
import socket
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable, Iterable

from . import USER_AGENT
from .config import E2eConfig, Profile, Transport
from .models import E2eResult
from .socks import SocksError, https_get_via_socks, parse_trace
from .stage1 import write_json_atomic

CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
ProgressFn = Callable[[dict[str, Any]], None]


class XrayNotFound(RuntimeError):
    pass


def find_free_port(host: str = "127.0.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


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


def _stop(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            proc.wait(timeout=3)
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
    socks_port = find_free_port()

    try:
        try:
            temp_dir.chmod(0o700)
        except OSError:
            pass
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

        try:
            response = https_get_via_socks(
                "127.0.0.1",
                socks_port,
                "www.cloudflare.com",
                "/cdn-cgi/trace",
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
        complete = (
            response.status == 200
            and all(key in trace for key in ("ip", "colo", "http"))
            and trace.get("http") == "200"
        )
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
            _stop(proc)
        if not cfg.keep_temp:
            _secure_remove(config_path)
            shutil.rmtree(temp_dir, ignore_errors=True)

    if not result.e2e_ok and result.error is None:
        result.error = "unknown"
        result.error_stage = result.error_stage or "unknown"
    return result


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


def run_stage2(
    profile: Profile,
    tls_results: Iterable[dict[str, Any]],
    cfg: E2eConfig | None = None,
    top_n: int | None = None,
    on_progress: ProgressFn | None = None,
    cancelled: Callable[[], bool] | None = None,
) -> list[dict[str, Any]]:
    """Verify the best TLS-passing candidates of both transports."""
    cfg = cfg or profile.e2e
    limit = top_n or cfg.top_n
    selected: list[dict[str, Any]] = []
    for name in ("xhttp", "ws"):
        subset = [
            item
            for item in tls_results
            if item.get("transport") == name and item.get("tls_ok")
        ]
        subset.sort(key=lambda item: item.get("latency_ms") or 1e9)
        selected.extend(subset[:limit])

    results: list[dict[str, Any]] = []
    if not selected:
        return results

    total = len(selected)
    done = 0

    def task(item: dict[str, Any]) -> dict[str, Any] | None:
        nonlocal done
        if cancelled and cancelled():
            return None
        result = verify_candidate(profile, item, cfg)
        done += 1
        if on_progress:
            on_progress(
                {
                    "event": "e2e_progress",
                    "done": done,
                    "total": total,
                    "ip": result.ip,
                    "transport": result.transport,
                    "ok": result.e2e_ok,
                    "error": result.error,
                }
            )
        return result.to_dict()

    with ThreadPoolExecutor(max_workers=max(1, cfg.workers)) as pool:
        for item in pool.map(task, selected):
            if item is not None:
                results.append(item)
    return results


def save_stage2(path: Path, results: list[dict[str, Any]]) -> None:
    write_json_atomic(path, results)
