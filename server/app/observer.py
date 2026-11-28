"""Observation-only tracker of UUID <-> external IP sessions.

Xray behind Cloudflare sees Cloudflare edge addresses, not end-user addresses,
so the stock ``limit_ip`` counters are unusable.  This module only *observes*
what the logs actually contain; it never blocks a connection.

Expected input is a JSONL/plain access log with lines like:

    2026/11/28 12:00:00 203.0.113.7:51234 accepted tcp:example.com:443 \
        [inbound-443 >> vless] email: cfp-abc

The parser is deliberately tolerant; unknown lines are counted, not parsed.
"""

from __future__ import annotations

import ipaddress
import re
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

IP_EMAIL = re.compile(
    r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3}):\d+\s+.*?email:\s*(?P<email>[\w.\-@]+)"
)


@dataclass
class SessionSnapshot:
    email: str
    ips: list[str]
    over_limit: bool
    ttl_seconds: int


@dataclass
class ObserverReport:
    lines: int = 0
    parsed: int = 0
    ignored: int = 0
    users: list[SessionSnapshot] = field(default_factory=list)
    never_enforced: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "lines": self.lines,
            "parsed": self.parsed,
            "ignored": self.ignored,
            "never_enforced": True,
            "users": [
                {
                    "email": u.email,
                    "ip_count": len(u.ips),
                    "over_limit": u.over_limit,
                    "ips": u.ips,
                }
                for u in self.users
            ],
        }


class SessionObserver:
    """Track (email -> set of source IPs) with an inactivity TTL."""

    def __init__(
        self,
        ttl_seconds: int = 120,
        limit: int = 5,
        clock=time.monotonic,
    ) -> None:
        self.ttl_seconds = ttl_seconds
        self.limit = limit
        self._clock = clock
        self._sessions: dict[str, dict[str, float]] = defaultdict(dict)
        self._lock = threading.Lock()

    def observe(self, email: str, ip: str) -> None:
        now = self._clock()
        with self._lock:
            bucket = self._sessions[email]
            bucket[ip] = now
            for known, seen in list(bucket.items()):
                if now - seen > self.ttl_seconds:
                    del bucket[known]

    def snapshot(self, email: str) -> SessionSnapshot:
        now = self._clock()
        with self._lock:
            bucket = self._sessions.get(email, {})
            active = [
                ip for ip, seen in bucket.items() if now - seen <= self.ttl_seconds
            ]
        return SessionSnapshot(
            email=email,
            ips=sorted(active),
            over_limit=len(active) > self.limit,
            ttl_seconds=self.ttl_seconds,
        )

    def report(self, emails: Iterable[str] | None = None) -> ObserverReport:
        with self._lock:
            keys = sorted(emails if emails is not None else self._sessions.keys())
        return ObserverReport(
            users=[self.snapshot(email) for email in keys],
        )

    def ingest_lines(self, lines: Iterable[str]) -> ObserverReport:
        report = ObserverReport()
        for line in lines:
            report.lines += 1
            match = IP_EMAIL.search(line)
            if not match:
                report.ignored += 1
                continue
            ip = match.group("ip")
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                report.ignored += 1
                continue
            self.observe(match.group("email"), ip)
            report.parsed += 1
        report.users = self.report().users
        return report

    def ingest_file(self, path: Path) -> ObserverReport:
        try:
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                return self.ingest_lines(handle)
        except OSError:
            return ObserverReport()


def is_cloudflare_address(ip: str, ranges: Iterable[str]) -> bool:
    """True when ``ip`` belongs to a published Cloudflare range."""
    address = ipaddress.ip_address(ip)
    for item in ranges:
        try:
            network = ipaddress.ip_network(item.strip(), strict=False)
        except ValueError:
            continue
        if address in network:
            return True
    return False


def load_cloudflare_ranges(path: Path) -> list[str]:
    try:
        return [
            line.strip()
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith(("#", "//"))
        ]
    except OSError:
        return []
