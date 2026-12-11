"""Stage 2 checkpoint: one append-only JSONL line per ``(ip, transport)`` pair.

The checkpoint exists so an interrupted full-coverage E2E run can resume
without re-verifying pairs that are already confirmed.  It is intentionally a
separate module: :func:`cfpicker.stage2.run_stage2` does not use it yet.

Safety rules:

* one line per pair, written with ``flush`` + ``os.fsync`` so a hard stop can
  damage at most the last line;
* the VLESS UUID is never stored - only its SHA-256 inside the fingerprint;
* a stored ``e2e_ok`` flag alone never makes a record a confirmed PASS: the
  full strict verdict is re-checked on read (see :func:`is_confirmed_pass`).
"""

from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import E2eConfig, Profile, Transport
from .stage2 import (
    DEFAULT_TRACE_HOST,
    DEFAULT_TRACE_PATH,
    is_transient,
    trace_target,
)

CHECKPOINT_NAME = "stage2.jsonl"

# ``DEFAULT_TRACE_HOST``/``DEFAULT_TRACE_PATH``/``trace_target`` are imported
# from :mod:`cfpicker.stage2` (the verifier uses the same implementation) and
# stay importable from this module for existing callers.

# --------------------------------------------------------------------- helpers
def checkpoint_key(ip: str, transport: str) -> str:
    """Stable key for one verification pair."""
    return f"{transport}|{ip}"


def uuid_digest(uuid: str | None) -> str:
    """Full SHA-256 of the UUID; the UUID itself never leaves this function."""
    return hashlib.sha256((uuid or "").encode("utf-8")).hexdigest()


def fingerprint_material(
    profile: Profile, transport: Transport, cfg: E2eConfig
) -> dict[str, Any]:
    """Canonical, order-independent description of everything that matters."""
    host, path = trace_target(cfg.test_url)
    return {
        "transport": transport.name,
        "port": transport.port,
        "sni": transport.sni,
        "alpn": list(transport.alpn),
        "path": transport.path,
        "host": transport.host,
        "mode": transport.mode,
        "xpadding": transport.xpadding_bytes,
        "expected_exit_ip": cfg.expected_exit_ip or "",
        "test_host": host,
        "test_path": path,
        "uuid_sha256": uuid_digest(profile.vless_uuid),
    }


def pair_fingerprint(profile: Profile, transport: Transport, cfg: E2eConfig) -> str:
    """Full SHA-256 over :func:`fingerprint_material` (64 hex characters)."""
    material = fingerprint_material(profile, transport, cfg)
    canonical = json.dumps(
        material, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _is_public_ip(value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def is_confirmed_pass(result: dict[str, Any], expected_exit_ip: str | None = None) -> bool:
    """Full strict PASS check, independent of any ``e2e_ok`` flag in the file.

    Requirements: strict mode, HTTP 200, complete trace, no error and a verified
    egress.  ``exit_ip_verified`` can only be set by the verifier when the
    profile pins an expected egress; without such a pin the trace must still
    carry a public egress address.
    """
    if not isinstance(result, dict):
        return False
    if result.get("e2e_ok") is not True:
        return False
    if result.get("mode") != "strict":
        return False
    try:
        if int(result.get("http_code") or 0) != 200:
            return False
    except (TypeError, ValueError):
        return False
    if result.get("trace_complete") is not True:
        return False
    if result.get("error") is not None:
        return False
    if result.get("exit_ip_verified") is True:
        return True
    if expected_exit_ip:
        return False
    # No pinned egress: the verifier cannot set the flag, so accept a real
    # public egress from a complete trace instead of silently invalidating
    # every PASS.
    return _is_public_ip(result.get("exit_ip"))


def _valid_record(item: Any) -> tuple[str, dict[str, Any]] | None:
    """Return ``(key, record)`` for a structurally valid line, else ``None``."""
    if not isinstance(item, dict):
        return None
    key = item.get("key")
    fingerprint = item.get("fingerprint")
    result = item.get("result")
    if not isinstance(key, str) or not key:
        return None
    if not isinstance(fingerprint, str) or not fingerprint:
        return None
    if not isinstance(result, dict):
        return None
    ip = result.get("ip")
    transport = result.get("transport")
    if not isinstance(ip, str) or not ip:
        return None
    if not isinstance(transport, str) or not transport:
        return None
    # The key must describe the result it carries; a mismatch is corruption.
    if checkpoint_key(ip, transport) != key:
        return None
    return key, {
        "fingerprint": fingerprint,
        "result": result,
        "ts": item.get("ts") if isinstance(item.get("ts"), str) else None,
    }


# ---------------------------------------------------------------------- store
class CheckpointStore:
    """Append-only store of Stage 2 pair results.

    ``expected_exit_ip`` is only used by :meth:`get_reusable` to decide whether
    a stored PASS proves a pinned egress.  Pass the same value the verification
    profile used (or leave it ``None``).
    """

    def __init__(
        self,
        path: str | Path,
        *,
        expected_exit_ip: str | None = None,
    ) -> None:
        self.path = Path(path)
        self.expected_exit_ip = expected_exit_ip
        self._records: dict[str, dict[str, Any]] | None = None
        self._skipped_corrupt = 0
        self._duplicates = 0
        self._appended = 0

    # ------------------------------------------------------------------ reading
    def load(self) -> dict[str, dict[str, Any]]:
        """(Re)read the file.  Corrupt lines are skipped and counted."""
        records: dict[str, dict[str, Any]] = {}
        skipped = 0
        duplicates = 0
        if not self.path.exists():
            self._records = records
            self._skipped_corrupt = 0
            self._duplicates = 0
            return records

        try:
            text = self.path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            self._records = records
            self._skipped_corrupt = 0
            self._duplicates = 0
            return records

        for line in text.splitlines():
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except (ValueError, TypeError):
                skipped += 1
                continue
            parsed = _valid_record(item)
            if parsed is None:
                skipped += 1
                continue
            key, record = parsed
            if key in records:
                duplicates += 1  # later lines win, deterministically
            records[key] = record

        self._records = records
        self._skipped_corrupt = skipped
        self._duplicates = duplicates
        return records

    def _ensure_loaded(self) -> dict[str, dict[str, Any]]:
        if self._records is None:
            self.load()
        assert self._records is not None
        return self._records

    def get(self, key: str) -> dict[str, Any] | None:
        record = self._ensure_loaded().get(key)
        if record is None:
            return None
        return copy.deepcopy(record)

    def keys(self) -> list[str]:
        return sorted(self._ensure_loaded())

    def __len__(self) -> int:
        return len(self._ensure_loaded())

    # ------------------------------------------------------------------ writing
    def save(
        self,
        result: Any,
        fingerprint: str,
        *,
        key: str | None = None,
    ) -> str:
        """Append one pair result.  Creates the file (and parents) on demand."""
        payload = result.to_dict() if hasattr(result, "to_dict") else dict(result)
        ip = str(payload.get("ip") or "")
        transport = str(payload.get("transport") or "")
        if not ip or not transport:
            raise ValueError("result must carry ip and transport")
        if not isinstance(fingerprint, str) or not fingerprint:
            raise ValueError("fingerprint must be a non-empty string")
        key = key or checkpoint_key(ip, transport)

        record = {
            "key": key,
            "fingerprint": fingerprint,
            "result": payload,
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
        with self.path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(line + "\n")
            handle.flush()
            os.fsync(handle.fileno())

        self._ensure_loaded()[key] = {
            "fingerprint": fingerprint,
            "result": payload,
            "ts": record["ts"],
        }
        self._appended += 1
        return key

    # -------------------------------------------------------------- reuse policy
    def get_reusable(
        self,
        key: str,
        fingerprint: str,
        *,
        reuse_permanent: bool = True,
    ) -> dict[str, Any] | None:
        """Return a stored result that may be reused, or ``None``.

        * PASS is reusable only when the fingerprint matches *and* the full
          strict verdict still holds (compat results never qualify).
        * A transient failure is never reusable.
        * A permanent failure is reusable only with ``reuse_permanent``.
        * A different fingerprint always forces re-verification.
        """
        record = self.get(key)
        if record is None:
            return None
        if not fingerprint or record.get("fingerprint") != fingerprint:
            return None
        result = record.get("result") or {}
        if is_confirmed_pass(result, self.expected_exit_ip):
            return result
        if not reuse_permanent:
            return None
        # A record that claims success but fails the strict verdict (e.g. a
        # compat run) is never a confirmed PASS and must be re-verified.
        if result.get("e2e_ok") is True:
            return None
        if is_transient(result):
            return None
        return result

    # ------------------------------------------------------------------- stats
    def get_stats(self) -> dict[str, Any]:
        records = self._ensure_loaded()
        return {
            "path": str(self.path),
            "records": len(records),
            "skipped_corrupt": self._skipped_corrupt,
            "duplicates": self._duplicates,
            "appended": self._appended,
            "exists": self.path.exists(),
            "size_bytes": self.path.stat().st_size if self.path.exists() else 0,
        }


def checkpoint_stats(store: CheckpointStore | None) -> dict[str, Any]:
    """Convenience helper for callers that may not have a store."""
    return store.get_stats() if store is not None else {}
