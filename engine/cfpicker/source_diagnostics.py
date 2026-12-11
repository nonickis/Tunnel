"""Read-only diagnostics for one IPv4 provider.

A diagnostic request answers *why* a provider works or fails.  It never writes
to the provider store, never publishes a generation and never changes
``sources.json``: the bytes are fetched into memory, capped and parsed, and the
result is returned to the caller.  Real refreshes still go through
``prepare_stage1_source`` / ``update_source``.
"""

from __future__ import annotations

import hashlib
import ipaddress
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeout
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from time import monotonic
from typing import Any, Callable, Mapping
from urllib.parse import urlsplit

from .source_db import inspect_source_file
from .source_update import (
    MAX_BYTES,
    TIMEOUT_S,
    HttpFetchError,
    HttpResponse,
    InvalidSourceError,
    https_get,
    ssl_context,
)
from .sources.spec import SourceSpec, SourceSpecError
from .sources.store import bundled_file, provider_paths

#: Prefix lengths Stage 1 accepts; diagnostics reports the same bounds.
MIN_PREFIX_LEN = 16
MAX_PREFIX_LEN = 24


class DiagnosticError(RuntimeError):
    """The provider cannot be diagnosed at all (e.g. unsafe path)."""


@dataclass(frozen=True)
class DiagnosticCheck:
    name: str
    ok: bool | None
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "ok": self.ok, "detail": self.detail}


@dataclass(frozen=True)
class DiagnosticReport:
    provider_id: str
    success: bool
    status: str
    http_status: int | None = None
    response_time_ms: int | None = None
    bytes_received: int = 0
    total_lines: int = 0
    valid_prefixes: int = 0
    invalid_lines: int = 0
    duplicate_prefixes: int = 0
    sha256: str | None = None
    version: str | None = None
    error_code: str | None = None
    error_message: str | None = None
    checked_at: str = ""
    changed: bool | None = None
    offline: bool = False
    source_kind: str = ""
    checks: tuple[DiagnosticCheck, ...] = field(default_factory=tuple)
    #: Independent network stage results.  ``None`` means the stage was not
    #: run (offline/local provider or an injected test client).
    dns_ok: bool | None = None
    resolved_addresses: tuple[str, ...] = ()
    dns_time_ms: int | None = None
    dns_error: str | None = None
    tcp_ok: bool | None = None
    connect_time_ms: int | None = None
    tcp_error: str | None = None
    tls_ok: bool | None = None
    tls_time_ms: int | None = None
    tls_protocol: str | None = None
    certificate_ok: bool | None = None
    tls_error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider_id": self.provider_id,
            "success": self.success,
            "status": self.status,
            "http_status": self.http_status,
            "response_time_ms": self.response_time_ms,
            "bytes_received": self.bytes_received,
            "total_lines": self.total_lines,
            "valid_prefixes": self.valid_prefixes,
            "invalid_lines": self.invalid_lines,
            "duplicate_prefixes": self.duplicate_prefixes,
            "sha256": self.sha256,
            "version": self.version,
            "error_code": self.error_code,
            "error_message": self.error_message,
            "checked_at": self.checked_at,
            "changed": self.changed,
            "offline": self.offline,
            "source_kind": self.source_kind,
            "dns_ok": self.dns_ok,
            "resolved_addresses": list(self.resolved_addresses),
            "dns_time_ms": self.dns_time_ms,
            "dns_error": self.dns_error,
            "tcp_ok": self.tcp_ok,
            "connect_time_ms": self.connect_time_ms,
            "tcp_error": self.tcp_error,
            "tls_ok": self.tls_ok,
            "tls_time_ms": self.tls_time_ms,
            "tls_protocol": self.tls_protocol,
            "certificate_ok": self.certificate_ok,
            "tls_error": self.tls_error,
            "checks": [check.to_dict() for check in self.checks],
        }


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _checks(**values: tuple[bool | None, str]) -> tuple[DiagnosticCheck, ...]:
    order = (
        "url_format",
        "dns",
        "tcp",
        "tls",
        "http_request",
        "http_status",
        "response_size",
        "encoding",
        "cidr_format",
        "ipv4",
        "prefix_length",
        "unique_prefixes",
        "min_prefixes",
        "sha256",
        "changed",
    )
    return tuple(
        DiagnosticCheck(name, values.get(name, (None, "not checked"))[0],
                        values.get(name, (None, "not checked"))[1])
        for name in order
    )


@dataclass
class _Parsed:
    total_lines: int = 0
    valid: set[str] = field(default_factory=set)
    invalid: int = 0
    duplicates: int = 0
    cidr_ok: bool = True
    ipv4_ok: bool = True
    prefix_ok: bool = True


def parse_prefix_lines(text: str) -> _Parsed:
    """Classify every line with the project's own /16../24 IPv4 rules."""
    parsed = _Parsed()
    seen: set[str] = set()
    for raw in text.splitlines():
        parsed.total_lines += 1
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 1:
            parsed.invalid += 1
            parsed.cidr_ok = False
            continue
        try:
            network = ipaddress.ip_network(parts[0], strict=False)
        except ValueError:
            parsed.invalid += 1
            parsed.cidr_ok = False
            continue
        if network.version != 4:
            parsed.invalid += 1
            parsed.ipv4_ok = False
            continue
        if not MIN_PREFIX_LEN <= network.prefixlen <= MAX_PREFIX_LEN:
            parsed.invalid += 1
            parsed.prefix_ok = False
            continue
        cidr = str(network)
        if cidr in seen:
            parsed.duplicates += 1
            continue
        seen.add(cidr)
        parsed.valid.add(cidr)
    return parsed


def _read_capped(path: Path, max_bytes: int) -> bytes:
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise DiagnosticError(f"missing: {type(exc).__name__}") from None
    if size > max_bytes:
        raise DiagnosticError(f"too_large: {size} > {max_bytes}")
    try:
        return path.read_bytes()
    except OSError as exc:
        raise DiagnosticError(f"unreadable: {type(exc).__name__}") from None


def _local_path(
    spec: SourceSpec,
    *,
    root: Path | None,
    bundled_dir: Path | None,
) -> Path:
    if spec.type == "file":
        return Path(spec.path or "")
    if spec.type == "bundled":
        if spec.bundled is None:
            raise DiagnosticError("missing_bundled_name")
        return bundled_file(spec.bundled, bundled_dir)
    paths = provider_paths(spec, root, bundled_dir)
    for candidate in (paths.active, paths.backup, paths.bundled):
        if candidate.is_file():
            return candidate
    return paths.active


def _current_sha(spec: SourceSpec, *, root: Path | None, bundled_dir: Path | None) -> str | None:
    try:
        path = _local_path(spec, root=root, bundled_dir=bundled_dir)
        inspection = inspect_source_file(path, 0)
        return inspection.sha256
    except (DiagnosticError, OSError, ValueError):
        return None


@dataclass(frozen=True)
class NetworkProbe:
    """Results of the independent DNS -> TCP -> TLS stages."""

    dns_ok: bool
    addresses: tuple[str, ...] = ()
    dns_time_ms: int | None = None
    dns_error: str | None = None
    tcp_ok: bool | None = None
    connect_time_ms: int | None = None
    tcp_error: str | None = None
    tls_ok: bool | None = None
    tls_time_ms: int | None = None
    tls_protocol: str | None = None
    certificate_ok: bool | None = None
    tls_error: str | None = None
    blocked: bool = False

    def fields(self) -> dict[str, Any]:
        return {
            "dns_ok": self.dns_ok,
            "resolved_addresses": self.addresses,
            "dns_time_ms": self.dns_time_ms,
            "dns_error": self.dns_error,
            "tcp_ok": self.tcp_ok,
            "connect_time_ms": self.connect_time_ms,
            "tcp_error": self.tcp_error,
            "tls_ok": self.tls_ok,
            "tls_time_ms": self.tls_time_ms,
            "tls_protocol": self.tls_protocol,
            "certificate_ok": self.certificate_ok,
            "tls_error": self.tls_error,
        }


def _is_public_address(address: str) -> bool:
    try:
        return ipaddress.ip_address(address.split("%", 1)[0]).is_global
    except ValueError:
        return False


def _resolve_addresses(
    host: str, port: int, timeout: float
) -> tuple[str, ...]:
    """Resolve with a hard wall-clock bound, then reject non-public targets.

    Diagnostics must not become an SSRF oracle: local, private, link-local and
    reserved addresses are refused even when a public hostname resolves to one
    (DNS rebinding included).  Certificate verification is never disabled.
    """
    executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="cfpicker-dns")
    future = executor.submit(
        socket.getaddrinfo, host, port, 0, socket.SOCK_STREAM
    )
    try:
        infos = future.result(timeout=timeout)
    except FuturesTimeout:
        executor.shutdown(wait=False, cancel_futures=True)
        raise DiagnosticError("dns_timeout") from None
    except socket.gaierror as exc:
        raise DiagnosticError(f"dns_error: {exc}") from None
    except OSError as exc:
        raise DiagnosticError(f"dns_error: {type(exc).__name__}: {exc}") from None
    finally:
        executor.shutdown(wait=False, cancel_futures=True)
    addresses: list[str] = []
    for info in infos:
        address = str(info[4][0])
        if address not in addresses:
            addresses.append(address)
    if not addresses:
        raise DiagnosticError("dns_error: no addresses")
    blocked = [address for address in addresses if not _is_public_address(address)]
    if blocked:
        raise DiagnosticError(
            "blocked_address: "
            + ", ".join(blocked[:3])
            + " is not a public address"
        )
    return tuple(addresses)


def probe_network(url: str, timeout: float) -> NetworkProbe:
    """DNS, TCP and TLS as separate stages with separate timings.

    The TLS handshake uses :func:`ssl.create_default_context`: hostname and
    certificate verification stay enabled.  The probe connection is closed
    before the HTTP request (which uses the updater's HTTPS client), so no
    stale socket is reused.
    """
    try:
        parsed = urlsplit(url)
    except ValueError as exc:
        raise DiagnosticError(f"url_format: {exc}") from None
    if parsed.scheme != "https" or not parsed.hostname:
        raise DiagnosticError("url_format: an https URL is required")
    host = parsed.hostname
    port = parsed.port or 443
    if not 1 <= port <= 65535:
        raise DiagnosticError("url_format: invalid port")

    started = monotonic()
    try:
        addresses = _resolve_addresses(host, port, timeout)
    except DiagnosticError as exc:
        text = str(exc)
        return NetworkProbe(
            dns_ok=not text.startswith("dns_")
            and not text.startswith("blocked_address"),
            dns_time_ms=int((monotonic() - started) * 1000),
            dns_error=text,
            blocked=text.startswith("blocked_address"),
        )
    dns_ms = int((monotonic() - started) * 1000)

    sock: socket.socket | None = None
    connect_started = monotonic()
    last_error: str | None = None
    for address in addresses:
        try:
            sock = socket.create_connection((address, port), timeout=timeout)
            break
        except (OSError, TimeoutError) as exc:
            last_error = f"{type(exc).__name__}: {exc}"
    connect_ms = int((monotonic() - connect_started) * 1000)
    if sock is None:
        return NetworkProbe(
            dns_ok=True,
            addresses=addresses,
            dns_time_ms=dns_ms,
            tcp_ok=False,
            connect_time_ms=connect_ms,
            tcp_error=last_error or "connection failed",
        )

    tls_started = monotonic()
    try:
        # Same verifying context as the real updater (certifi inside an APK,
        # platform store on desktop); certificate checks are never disabled.
        context = ssl_context()
        tls_sock = context.wrap_socket(sock, server_hostname=host)
    except (ssl.SSLError, ssl.CertificateError, OSError, RuntimeError) as exc:
        try:
            sock.close()
        except OSError:
            pass
        return NetworkProbe(
            dns_ok=True,
            addresses=addresses,
            dns_time_ms=dns_ms,
            tcp_ok=True,
            connect_time_ms=connect_ms,
            tls_ok=False,
            tls_time_ms=int((monotonic() - tls_started) * 1000),
            certificate_ok=False,
            tls_error=f"{type(exc).__name__}: {exc}",
        )
    tls_ms = int((monotonic() - tls_started) * 1000)
    protocol = tls_sock.version()
    try:
        cipher = tls_sock.cipher()
        if cipher and not protocol:
            protocol = str(cipher[1])
        tls_sock.close()
    except OSError:
        pass
    return NetworkProbe(
        dns_ok=True,
        addresses=addresses,
        dns_time_ms=dns_ms,
        tcp_ok=True,
        connect_time_ms=connect_ms,
        tls_ok=True,
        tls_time_ms=tls_ms,
        tls_protocol=protocol,
        certificate_ok=True,
    )


def _network_checks(probe: NetworkProbe | None) -> dict[str, tuple[bool | None, str]]:
    if probe is None:
        return {
            "dns": (None, "not checked (injected client)"),
            "tcp": (None, "not checked (injected client)"),
            "tls": (None, "not checked (injected client)"),
        }
    if not probe.dns_ok:
        return {
            "dns": (False, probe.dns_error or "DNS failed"),
            "tcp": (None, "not reached"),
            "tls": (None, "not reached"),
        }
    if probe.tcp_ok is False:
        return {
            "dns": (True, ", ".join(probe.addresses)),
            "tcp": (False, probe.tcp_error or "connection failed"),
            "tls": (None, "not reached"),
        }
    if probe.tls_ok is False:
        return {
            "dns": (True, ", ".join(probe.addresses)),
            "tcp": (True, "connected"),
            "tls": (False, probe.tls_error or "TLS handshake failed"),
        }
    return {
        "dns": (True, ", ".join(probe.addresses)),
        "tcp": (True, f"connected in {probe.connect_time_ms} ms"),
        "tls": (
            True,
            f"{probe.tls_protocol or 'TLS'} in {probe.tls_time_ms} ms",
        ),
    }


def _failure(
    spec: SourceSpec,
    *,
    status: str,
    code: str,
    message: str,
    checks: tuple[DiagnosticCheck, ...],
    offline: bool,
    source_kind: str,
    http_status: int | None = None,
    elapsed_ms: int | None = None,
    received: int = 0,
    network: NetworkProbe | None = None,
) -> DiagnosticReport:
    return DiagnosticReport(
        provider_id=spec.id,
        success=False,
        status=status,
        http_status=http_status,
        response_time_ms=elapsed_ms,
        bytes_received=received,
        error_code=code,
        error_message=message[:300],
        checked_at=_now(),
        offline=offline,
        source_kind=source_kind,
        checks=checks,
        **(network.fields() if network is not None else {}),
    )


def _build_report(
    spec: SourceSpec,
    *,
    data: bytes,
    status: str,
    offline: bool,
    source_kind: str,
    http_status: int | None,
    elapsed_ms: int | None,
    checks: tuple[DiagnosticCheck, ...],
    current_sha: str | None,
    network: NetworkProbe | None = None,
) -> DiagnosticReport:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return _failure(
            spec,
            status="encoding_error",
            code="encoding_error",
            message="response is not valid UTF-8",
            checks=checks,
            offline=offline,
            source_kind=source_kind,
            http_status=http_status,
            elapsed_ms=elapsed_ms,
            received=len(data),
            network=network,
        )
    parsed = parse_prefix_lines(text)
    digest = hashlib.sha256(data).hexdigest()
    changed = current_sha != digest
    checks = tuple(
        DiagnosticCheck(
            check.name,
            {
                "encoding": True,
                "cidr_format": parsed.cidr_ok,
                "ipv4": parsed.ipv4_ok,
                "prefix_length": parsed.prefix_ok,
                "unique_prefixes": len(parsed.valid) > 0,
                "sha256": True,
                "changed": True,
            }.get(check.name, check.ok),
            (
                f"{parsed.invalid} invalid line(s)"
                if check.name == "cidr_format" and parsed.invalid
                else check.detail
            ),
        )
        for check in checks
    )
    # Invalid lines are reported, but only the usable prefix count decides
    # success - the same rule the real updater applies.
    ok = len(parsed.valid) >= spec.min_prefixes
    error_code = None
    error_message = None
    final_status = "offline_ok" if offline else "ok"
    if not parsed.valid:
        ok = False
        final_status = "invalid_content"
        error_code = "no_prefixes"
        error_message = "no valid /16../24 IPv4 prefixes in the response"
    elif len(parsed.valid) < spec.min_prefixes:
        ok = False
        final_status = "too_few_prefixes"
        error_code = "too_few_prefixes"
        error_message = (
            f"{len(parsed.valid)} valid prefix(es), minimum is {spec.min_prefixes}"
        )
    return DiagnosticReport(
        provider_id=spec.id,
        success=ok,
        status=final_status,
        http_status=http_status,
        response_time_ms=elapsed_ms,
        bytes_received=len(data),
        total_lines=parsed.total_lines,
        valid_prefixes=len(parsed.valid),
        invalid_lines=parsed.invalid,
        duplicate_prefixes=parsed.duplicates,
        sha256=digest,
        version=f"sha256:{digest}",
        error_code=error_code,
        error_message=error_message,
        checked_at=_now(),
        changed=changed,
        offline=offline,
        source_kind=source_kind,
        checks=checks,
        **(network.fields() if network is not None else {}),
    )


def diagnose_provider(
    spec: SourceSpec,
    *,
    root: Path | None = None,
    bundled_dir: Path | None = None,
    client: Callable[..., HttpResponse] | None = None,
    timeout: float | None = None,
    max_bytes: int = MAX_BYTES,
    offline: bool = False,
    network_probe: Callable[[str, float], NetworkProbe] | None = None,
) -> DiagnosticReport:
    """Check one provider without touching its stored working copy.

    ``offline=True`` (and every ``file``/``bundled`` provider) inspects the
    local copy only: no request is made.  A URL provider is fetched into memory
    with the same HTTPS client and size cap as the real updater, then parsed;
    nothing is written or published.
    """
    if not isinstance(max_bytes, int) or max_bytes <= 0:
        raise DiagnosticError("max_bytes must be a positive integer")
    effective_timeout = float(timeout or spec.timeout or TIMEOUT_S)
    current_sha = _current_sha(spec, root=root, bundled_dir=bundled_dir)
    local_only = offline or spec.type != "url"

    network: NetworkProbe | None = None
    if not local_only:
        if network_probe is not None:
            try:
                network = network_probe(spec.url or "", effective_timeout)
            except DiagnosticError as exc:
                text = str(exc)
                network = NetworkProbe(
                    dns_ok=not text.startswith(("dns_", "blocked_address")),
                    dns_error=text,
                    blocked=text.startswith("blocked_address"),
                )
            except Exception as exc:  # noqa: BLE001 - probe is an injected seam
                network = NetworkProbe(
                    dns_ok=False,
                    dns_error=f"{type(exc).__name__}: {exc}",
                )
        elif client is None:
            network = probe_network(spec.url or "", effective_timeout)

    if network is not None and not network.dns_ok:
        blocked = network.blocked or (network.dns_error or "").startswith(
            "blocked_address"
        )
        return _failure(
            spec,
            status="blocked_address" if blocked else "dns_error",
            code="blocked_address" if blocked else "dns_error",
            message=network.dns_error or "DNS lookup failed",
            checks=_checks(
                url_format=(True, spec.url or ""),
                dns=(False, network.dns_error or "host did not resolve"),
                tcp=(None, "not reached"),
                tls=(None, "not reached"),
            ),
            offline=False,
            source_kind=spec.type,
            elapsed_ms=None,
            network=network,
        )
    if network is not None and network.tcp_ok is False:
        return _failure(
            spec,
            status="tcp_error",
            code="tcp_error",
            message=network.tcp_error or "TCP connection failed",
            checks=_checks(
                url_format=(True, spec.url or ""),
                dns=(True, ", ".join(network.addresses)),
                tcp=(False, network.tcp_error or "connection failed"),
                tls=(None, "not reached"),
            ),
            offline=False,
            source_kind=spec.type,
            elapsed_ms=network.connect_time_ms,
            network=network,
        )
    if network is not None and network.tls_ok is False:
        return _failure(
            spec,
            status="tls_error",
            code="tls_error",
            message=network.tls_error or "TLS handshake failed",
            checks=_checks(
                url_format=(True, spec.url or ""),
                dns=(True, ", ".join(network.addresses)),
                tcp=(True, "connected"),
                tls=(False, network.tls_error or "TLS handshake failed"),
            ),
            offline=False,
            source_kind=spec.type,
            elapsed_ms=network.tls_time_ms,
            network=network,
        )

    net_checks = _network_checks(network)
    base_checks = _checks(
        url_format=(True, spec.url or f"{spec.type} provider"),
        **net_checks,
        http_request=(None, "not checked offline" if local_only else "not checked"),
        http_status=(None, "not checked offline" if local_only else "not checked"),
    )

    if local_only:
        try:
            path = _local_path(spec, root=root, bundled_dir=bundled_dir)
            data = _read_capped(path, max_bytes)
        except DiagnosticError as exc:
            code = str(exc).split(":", 1)[0]
            return _failure(
                spec,
                status="missing_local" if code == "missing" else "invalid_local",
                code=code,
                message=str(exc),
                checks=base_checks,
                offline=True,
                source_kind=spec.type,
            )
        except (OSError, ValueError) as exc:
            return _failure(
                spec,
                status="invalid_local",
                code="local_error",
                message=f"{type(exc).__name__}: {exc}",
                checks=base_checks,
                offline=True,
                source_kind=spec.type,
            )
        return _build_report(
            spec,
            data=data,
            status="offline_ok",
            offline=True,
            source_kind=spec.type,
            http_status=None,
            elapsed_ms=None,
            checks=base_checks,
            current_sha=current_sha,
        )

    getter = client or (
        lambda url, headers, seconds: https_get(
            url, headers, seconds, max_bytes=max_bytes
        )
    )
    started = monotonic()
    try:
        response = getter(spec.url or "", {"Accept": "text/plain"}, effective_timeout)
    except (ssl.SSLError, ssl.CertificateError) as exc:
        return _failure(
            spec,
            status="tls_error",
            code="tls_error",
            message=f"{type(exc).__name__}: {exc}",
            checks=_checks(
                url_format=(True, spec.url or ""),
                **{**net_checks, "tls": (False, "TLS handshake failed")},
            ),
            offline=False,
            source_kind=spec.type,
            elapsed_ms=int((monotonic() - started) * 1000),
            network=network,
        )
    except socket.gaierror as exc:
        return _failure(
            spec,
            status="dns_error",
            code="dns_error",
            message=f"DNS lookup failed: {exc}",
            checks=_checks(
                url_format=(True, spec.url or ""),
                **{**net_checks, "dns": (False, "host did not resolve")},
            ),
            offline=False,
            source_kind=spec.type,
            elapsed_ms=int((monotonic() - started) * 1000),
            network=network,
        )
    except (socket.timeout, TimeoutError):
        return _failure(
            spec,
            status="timeout",
            code="timeout",
            message=f"request timed out after {effective_timeout:g}s",
            checks=_checks(
                url_format=(True, spec.url or ""),
                **net_checks,
                http_request=(False, "timeout"),
            ),
            offline=False,
            source_kind=spec.type,
            elapsed_ms=int((monotonic() - started) * 1000),
            network=network,
        )
    except InvalidSourceError as exc:
        return _failure(
            spec,
            status="too_large" if "large" in str(exc) else "invalid_local",
            code=getattr(exc, "code", "invalid_source"),
            message=str(exc),
            checks=_checks(
                url_format=(True, spec.url or ""),
                **net_checks,
                http_request=(True, "response received"),
            ),
            offline=False,
            source_kind=spec.type,
            elapsed_ms=int((monotonic() - started) * 1000),
            network=network,
        )
    except HttpFetchError as exc:
        return _failure(
            spec,
            status="http_error",
            code="http_error",
            message=str(exc),
            checks=_checks(
                url_format=(True, spec.url or ""),
                **net_checks,
                http_request=(True, "response received"),
                http_status=(False, str(exc)),
            ),
            offline=False,
            source_kind=spec.type,
            http_status=exc.status,
            elapsed_ms=int((monotonic() - started) * 1000),
            network=network,
        )
    except OSError as exc:  # URLError and low-level socket failures
        return _failure(
            spec,
            status="network_error",
            code="network_error",
            message=f"{type(exc).__name__}: {exc}",
            checks=_checks(
                url_format=(True, spec.url or ""),
                **net_checks,
                http_request=(False, "connection failed"),
            ),
            offline=False,
            source_kind=spec.type,
            elapsed_ms=int((monotonic() - started) * 1000),
            network=network,
        )

    elapsed_ms = int((monotonic() - started) * 1000)
    data = bytes(getattr(response, "body", b"") or b"")
    http_status = int(getattr(response, "status", 0) or 0)
    if len(data) > max_bytes:
        return _failure(
            spec,
            status="too_large",
            code="response_too_large",
            message=f"{len(data)} > {max_bytes} bytes",
            checks=_checks(
                url_format=(True, spec.url or ""),
                **net_checks,
                http_request=(True, "response received"),
                http_status=(True, str(http_status)),
                response_size=(False, "response above the size cap"),
            ),
            offline=False,
            source_kind=spec.type,
            http_status=http_status,
            elapsed_ms=elapsed_ms,
            received=len(data),
            network=network,
        )
    if not 200 <= http_status < 300:
        return _failure(
            spec,
            status="http_error",
            code="http_status",
            message=f"unexpected HTTP status {http_status}",
            checks=_checks(
                url_format=(True, spec.url or ""),
                **net_checks,
                http_request=(True, "response received"),
                http_status=(False, str(http_status)),
            ),
            offline=False,
            source_kind=spec.type,
            http_status=http_status,
            elapsed_ms=elapsed_ms,
            received=len(data),
            network=network,
        )
    checks = _checks(
        url_format=(True, spec.url or ""),
        **net_checks,
        http_request=(True, "response received"),
        http_status=(True, str(http_status)),
        response_size=(True, f"{len(data)} bytes"),
        encoding=(True, "UTF-8"),
    )
    return _build_report(
        spec,
        data=data,
        status="ok",
        offline=False,
        source_kind=spec.type,
        http_status=http_status,
        elapsed_ms=elapsed_ms,
        checks=checks,
        current_sha=current_sha,
        network=network,
    )


__all__ = [
    "DiagnosticCheck",
    "DiagnosticError",
    "DiagnosticReport",
    "diagnose_provider",
    "parse_prefix_lines",
]
