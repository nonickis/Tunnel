"""Stage 1 - DrunkLeen-style Cloudflare edge discovery.

Reference behaviour (``scan_stage1_drunkleen.py``) is preserved structurally:

* IPv4 CIDR source, /16..-24 accepted, /24 ranges are sampled;
* 30 random hosts per /24, shuffled into one pool;
* at most 3 accepted addresses per /16;
* 5 sequential probes with the DrunkLeen timeouts (0.6/0.48/0.4/...);
* acceptance requires all 5 probes and a mean latency under the threshold.

Two intentional corrections are applied (documented in ARCHITECTURE.md):

1. A failed probe is **never** counted as a success.  The legacy script did
   ``successes += 1`` inside ``except Exception``, so unreachable addresses
   could pass.  That scoring is still reachable with ``strict=False`` for
   side-by-side comparison (``legacy_score`` in the artifacts).
2. Latency is the mean of the probes that actually ran instead of a fixed
   division by five.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import random
import ssl
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable

from . import USER_AGENT
from .config import DEFAULT_SNI, Stage1Config

ProbeFn = Callable[[str, Stage1Config, float], Awaitable[float]]


class ProbeError(RuntimeError):
    """A single probe failed; ``kind`` is a stable machine-readable reason."""

    def __init__(self, kind: str, detail: str = "") -> None:
        super().__init__(kind)
        self.kind = kind
        self.detail = detail[:200]


def _classify(exc: BaseException) -> str:
    if isinstance(exc, ProbeError):
        return exc.kind
    if isinstance(exc, (asyncio.TimeoutError, TimeoutError)):
        return "timeout"
    if isinstance(exc, ssl.SSLCertVerificationError):
        return "cert_verify"
    if isinstance(exc, ssl.SSLError):
        return "tls"
    if isinstance(exc, ConnectionRefusedError):
        return "refused"
    if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
        return "reset"
    if isinstance(exc, asyncio.IncompleteReadError):
        return "closed"
    if isinstance(exc, OSError):
        return "network"
    return type(exc).__name__


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


@dataclass
class SourceInfo:
    path: str
    sha256: str
    prefixes: int
    bytes: int
    loaded_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds")
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "sha256": self.sha256,
            "prefixes": self.prefixes,
            "bytes": self.bytes,
            "loaded_at": self.loaded_at,
        }


def parse_networks_text(text: str) -> list[ipaddress.IPv4Network]:
    """Parse a CIDR list from text, ignoring comments and out-of-range prefixes."""
    networks: list[ipaddress.IPv4Network] = []
    seen: set[str] = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("//", "#", ";")):
            continue
        # Some snapshots separate entries with commas or whitespace.
        for token in line.replace(",", " ").split():
            try:
                net = ipaddress.ip_network(token, strict=False)
            except ValueError:
                continue
            if net.version != 4 or not 16 <= net.prefixlen <= 24:
                continue
            key = str(net)
            if key in seen:
                continue
            seen.add(key)
            networks.append(net)
    return networks


def parse_networks_bytes(data: bytes) -> list[ipaddress.IPv4Network]:
    """Parse a CIDR list from raw bytes.

    Exactly the same rules as :func:`parse_networks` (UTF-8 with undecodable
    bytes replaced, comments, separators, /16../24 range, normalisation), but
    the caller supplies the snapshot it already hashed, so a digest and the
    prefixes it describes can never come from two different file versions.
    """
    return parse_networks_text(data.decode("utf-8", errors="replace"))


def parse_networks(path: Path) -> list[ipaddress.IPv4Network]:
    """Parse the CIDR list, ignoring comments and out-of-range prefixes.

    One read of ``path``; the same bytes are hashed and parsed by callers that
    need both (see :func:`parse_networks_bytes`).
    """
    return parse_networks_bytes(path.read_bytes())


def inspect_source(path: Path) -> SourceInfo:
    networks = parse_networks(path)
    if not networks:
        raise ValueError(f"no usable IPv4 prefixes in {path}")
    stat = path.stat()
    return SourceInfo(
        path=str(path),
        sha256=sha256_file(path),
        prefixes=len(networks),
        bytes=stat.st_size,
    )


def build_pool(
    networks: list[ipaddress.IPv4Network],
    ips_per_24: int = 30,
    rng: random.Random | None = None,
) -> list[str]:
    """Expand every range to /24s and sample ``ips_per_24`` hosts per /24."""
    if not 1 <= ips_per_24 <= 254:
        raise ValueError("ips_per_24 must be between 1 and 254")
    rnd = rng or random.Random()
    pool: list[str] = []
    seen: set[str] = set()
    for net in networks:
        subnets = [net] if net.prefixlen == 24 else list(net.subnets(new_prefix=24))
        for subnet in subnets:
            base = int(subnet.network_address)
            for host in rnd.sample(range(1, 255), ips_per_24):
                # Overlapping source prefixes (e.g. /16 and a /24 inside it) must
                # not yield the same address twice: a duplicate would consume a
                # Stage 1 probe slot and an E2E slot for nothing.
                address = str(ipaddress.IPv4Address(base + host))
                if address in seen:
                    continue
                seen.add(address)
                pool.append(address)
    rnd.shuffle(pool)
    return pool


async def probe_once(ip: str, cfg: Stage1Config, timeout: float) -> float:
    """One DrunkLeen probe: TLS to the edge, GET, read response headers.

    Returns latency in milliseconds.  The certificate is intentionally not
    verified by default: any completed TLS + HTTP exchange proves reachability.
    The SNI must still be a real hostname - Cloudflare answers a bare IP with
    ``handshake failure``, which would silently eliminate every candidate (this
    was observed in a live run: 500/500 addresses failed until the fronting
    hostname was used).  ``cfg.sni`` overrides the default hostname.
    """
    context = ssl.create_default_context()
    context.set_alpn_protocols(["http/1.1"])
    if not cfg.verify_tls:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

    host_header = f"{ip}:{cfg.port}"
    request = (
        f"GET {cfg.path} HTTP/1.1\r\n"
        f"Host: {host_header}\r\n"
        f"Origin: https://drunkleen.github.io\r\n"
        "Accept: */*\r\n"
        f"User-Agent: {USER_AGENT}\r\n"
        "Connection: close\r\n\r\n"
    )

    started = time.perf_counter()
    writer: asyncio.StreamWriter | None = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                ip,
                cfg.port,
                ssl=context,
                server_hostname=cfg.sni or DEFAULT_SNI,
                limit=65536,
            ),
            timeout=timeout,
        )
        writer.write(request.encode("ascii", "ignore"))
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        remaining = max(0.05, timeout - (time.perf_counter() - started))
        headers = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=remaining)
        if not headers.startswith(b"HTTP/"):
            raise ProbeError("bad_response", headers[:40].decode("latin-1", "replace"))
        status_line = headers.split(b"\r\n", 1)[0]
        try:
            status = int(status_line.split()[1])
        except (IndexError, ValueError):
            raise ProbeError("bad_status", status_line.decode("latin-1", "replace")) from None
        if not 100 <= status <= 599:
            raise ProbeError("bad_status", str(status))
        return (time.perf_counter() - started) * 1000.0
    except asyncio.TimeoutError:
        raise ProbeError("timeout") from None
    except ssl.SSLError as exc:
        raise ProbeError("tls", str(exc)) from exc
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:  # noqa: BLE001 - closing must never raise
                pass


@dataclass
class Stage1Outcome:
    candidates: list[dict[str, Any]]
    tested: int
    skipped: int
    pool_size: int
    elapsed_s: float
    source: SourceInfo
    cancelled: bool = False
    timed_out: bool = False
    legacy_mode: bool = False
    error_counts: dict[str, int] = field(default_factory=dict)

    def stats(self) -> dict[str, Any]:
        return {
            "tested": self.tested,
            "skipped_prefix16": self.skipped,
            "found": len(self.candidates),
            "pool_size": self.pool_size,
            "elapsed_s": round(self.elapsed_s, 1),
            "different_prefix16": len({c["prefix16"] for c in self.candidates}),
            "legacy_mode": self.legacy_mode,
            "timed_out": self.timed_out,
            "errors": dict(sorted(self.error_counts.items())),
            "source": self.source.to_dict(),
        }


async def measure_ip(
    ip: str,
    cfg: Stage1Config,
    probe: ProbeFn | None = None,
) -> dict[str, Any]:
    """Run the DrunkLeen attempt loop for a single address."""
    fn = probe or probe_once
    attempts: list[dict[str, Any]] = []
    successes = 0
    aborted = False
    started = time.perf_counter()
    strict = cfg.strict

    for timeout in cfg.timeouts:
        if aborted:
            attempts.append({"ok": False, "ms": None, "error": "not_attempted"})
            continue
        try:
            elapsed_ms = float(await fn(ip, cfg, float(timeout)))
        except Exception as exc:  # noqa: BLE001 - classified below
            kind = _classify(exc)
            attempts.append({"ok": False, "ms": None, "error": kind})
            if strict or kind == "timeout":
                aborted = True
            else:
                # Legacy scoring: the reference implementation counted every
                # non-abort failure as a successful fetch.
                successes += 1
            continue
        attempts.append({"ok": True, "ms": round(elapsed_ms, 1), "error": None})
        successes += 1

    total_ms = (time.perf_counter() - started) * 1000.0
    successful_ms = [a["ms"] for a in attempts if a["ok"]]
    if successful_ms:
        latency = int(round(sum(successful_ms) / len(successful_ms)))
    else:
        latency = int(round(total_ms / max(1, len(cfg.timeouts))))

    required = len(cfg.timeouts)
    if strict:
        accepted = successes == required and latency <= cfg.max_latency_ms
        legacy = False
    else:
        legacy = successes == required and latency <= cfg.max_latency_ms
        accepted = legacy

    attempted = sum(1 for a in attempts if a["error"] != "not_attempted")
    return {
        "attempts_ok": successes,
        "attempts_total": attempted,
        "attempts_required": required,
        "attempts": attempts,
        "latency_ms": latency,
        "stage1_ok": accepted,
        "legacy_score": legacy if not strict else None,
    }


async def run_stage1(
    cfg: Stage1Config,
    source: Path,
    on_progress: Callable[[dict[str, Any]], None] | None = None,
    cancelled: Callable[[], bool] | None = None,
    probe: ProbeFn | None = None,
) -> Stage1Outcome:
    """Discover candidates.  ``probe`` is injectable for deterministic tests."""
    info = inspect_source(source)
    networks = parse_networks(source)
    rng = random.Random(cfg.seed) if cfg.seed is not None else random.Random()
    pool = build_pool(networks, cfg.ips_per_24, rng)

    found: list[dict[str, Any]] = []
    prefix_counts: dict[str, int] = {}
    error_counts: dict[str, int] = {}
    tested = 0
    skipped = 0
    started = time.perf_counter()
    was_cancelled = False
    timed_out = False

    for ip in pool:
        if cancelled and cancelled():
            was_cancelled = True
            break
        if cfg.deadline_seconds and time.perf_counter() - started >= cfg.deadline_seconds:
            timed_out = True
            break
        prefix = str(ipaddress.ip_network(ip + "/24", strict=False))
        prefix16 = ".".join(ip.split(".")[:2])
        if prefix_counts.get(prefix16, 0) >= cfg.max_per_prefix16:
            skipped += 1
            continue
        if cfg.max_checked and tested >= cfg.max_checked:
            break

        tested += 1
        measured = await measure_ip(ip, cfg, probe)

        first_error = next(
            (
                a["error"]
                for a in measured["attempts"]
                if a["error"] and a["error"] != "not_attempted"
            ),
            None,
        )
        if first_error:
            error_counts[first_error] = error_counts.get(first_error, 0) + 1

        if measured["stage1_ok"]:
            found.append(
                {
                    "ip": ip,
                    "latency_ms": measured["latency_ms"],
                    "prefix": prefix,
                    "prefix16": prefix16,
                    "source": source.name,
                    "attempts_ok": measured["attempts_ok"],
                    "attempts_total": measured["attempts_total"],
                    "attempts_required": measured["attempts_required"],
                    "attempts": measured["attempts"],
                    "stage1_ok": True,
                    "legacy_score": measured["legacy_score"],
                }
            )
            prefix_counts[prefix16] = prefix_counts.get(prefix16, 0) + 1

        if on_progress and (tested % 25 == 0 or measured["stage1_ok"]):
            on_progress(
                {
                    "event": "stage1_progress",
                    "tested": tested,
                    "found": len(found),
                    "skipped": skipped,
                    "elapsed_s": round(time.perf_counter() - started, 1),
                }
            )

        if len(found) >= cfg.max_ips:
            break
        if cfg.pause_seconds:
            await asyncio.sleep(cfg.pause_seconds)

    found.sort(key=lambda item: item["latency_ms"])
    return Stage1Outcome(
        candidates=found,
        tested=tested,
        skipped=skipped,
        pool_size=len(pool),
        elapsed_s=time.perf_counter() - started,
        source=info,
        cancelled=was_cancelled,
        timed_out=timed_out,
        legacy_mode=not cfg.strict,
        error_counts=error_counts,
    )


def write_json_atomic(path: Path, payload: Any) -> None:
    """Write JSON via a temp file + replace so a crash cannot corrupt results."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        tmp.chmod(0o600)
    except OSError:
        pass
    tmp.replace(path)
