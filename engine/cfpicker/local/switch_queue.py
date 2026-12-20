"""Addresses proven moments ago, ready for the next switch.

Windows port of the phone's ``SwitchQueue``.  The background watch puts every
address that just answered at the tail of the queue of its pool; a switch
takes the head of the queue first, so the tunnel moves to an address that was
checked seconds ago instead of walking through dead candidates.

Every pool has its own queue.  An entry older than :data:`TTL_SECONDS` is
stale and is dropped: an address that answered five minutes ago says nothing
about now.
"""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any

TTL_SECONDS = 5 * 60.0
MAX_SIZE = 12


class SwitchQueue:
    """Fresh verified addresses per pool, persisted to the local data root."""

    def __init__(self, root: Path | str | None = None) -> None:
        from .pools import LocalPickerStore

        base = Path(root) if root else LocalPickerStore.default_root()
        self.path = base / "switch-queue.json"
        self._lock = threading.RLock()
        self._by_pool: dict[str, list[dict[str, Any]]] = {}
        self._restore()

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def entry_key(ip: str, transport: str, port: Any) -> str:
        return f"{ip}|{str(transport or '').lower()}|{int(port or 0)}"

    # ------------------------------------------------------------------ mutation
    def enqueue(
        self,
        pool_key: str,
        *,
        ip: str,
        transport: str,
        port: Any,
        verified_at: float | None = None,
    ) -> None:
        """Put a proven address at the tail; a repeat check moves it there again."""
        pool_key = str(pool_key or "")
        ip = str(ip or "").strip()
        if not pool_key or not ip:
            return
        moment = float(time.time() if verified_at is None else verified_at)
        key = self.entry_key(ip, transport, port)
        with self._lock:
            items = self._by_pool.setdefault(pool_key, [])
            items[:] = [item for item in items if item.get("key") != key]
            items.append(
                {
                    "key": key,
                    "ip": ip,
                    "transport": str(transport or "").lower(),
                    "port": int(port or 0),
                    "verified_at": moment,
                }
            )
            while len(items) > MAX_SIZE:
                items.pop(0)
            self._persist()

    def remove(self, pool_key: str, ip: str) -> None:
        """Drop an address from the queue (after it was used or failed)."""
        pool_key = str(pool_key or "")
        wanted = str(ip or "").strip().lower()
        if not pool_key or not wanted:
            return
        with self._lock:
            items = self._by_pool.get(pool_key)
            if not items:
                return
            kept = [item for item in items if str(item.get("ip") or "").lower() != wanted]
            if len(kept) != len(items):
                self._by_pool[pool_key] = kept
                self._persist()

    def clear(self, pool_key: str) -> None:
        with self._lock:
            if self._by_pool.pop(str(pool_key or ""), None) is not None:
                self._persist()

    # -------------------------------------------------------------------- facts
    def fresh(self, pool_key: str, *, now: float | None = None) -> list[dict[str, Any]]:
        """Fresh entries of one pool, head first (oldest verified first)."""
        moment = float(time.time() if now is None else now)
        with self._lock:
            items = list(self._by_pool.get(str(pool_key or "")) or [])
        return [item for item in items if moment - float(item.get("verified_at") or 0) <= TTL_SECONDS]

    def size(self, pool_key: str, *, now: float | None = None) -> int:
        return len(self.fresh(pool_key, now=now))

    def candidates(
        self,
        pool_key: str,
        pool: Any,
        *,
        except_ip: str = "",
        now: float | None = None,
    ) -> list[Any]:
        """Fresh nodes of the pool in queue order, minus the current address.

        Stale, missing and non-usable addresses are left out, so a switch never
        goes back to an address the tunnel just left or one that is resting.
        """
        items = self.fresh(pool_key, now=now)
        if not items:
            return []
        try:
            usable = {
                str(node.ip or "").strip().lower(): node for node in pool.usable_nodes()
            }
        except Exception:  # noqa: BLE001 - a broken pool must not break a switch
            return []
        excluded = str(except_ip or "").strip().lower()
        out: list[Any] = []
        for item in items:
            ip = str(item.get("ip") or "").strip().lower()
            if not ip or ip == excluded:
                continue
            node = usable.get(ip)
            if node is not None and node not in out:
                out.append(node)
        return out

    # ---------------------------------------------------------------- storage
    def _persist(self) -> None:
        document: dict[str, Any] = {"schema_version": 1, "pools": self._by_pool}
        temporary = self.path.with_name(f".{self.path.name}.tmp")
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            temporary.write_text(
                json.dumps(document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
            )
            os.replace(temporary, self.path)
        except OSError:
            pass

    def _restore(self) -> None:
        try:
            document = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        pools = document.get("pools") if isinstance(document, dict) else None
        if not isinstance(pools, dict):
            return
        for pool_key, items in pools.items():
            if not isinstance(items, list):
                continue
            rows: list[dict[str, Any]] = []
            for item in items:
                if not isinstance(item, dict):
                    continue
                ip = str(item.get("ip") or "").strip()
                if not ip:
                    continue
                transport = str(item.get("transport") or "").lower()
                port = int(item.get("port") or 0)
                rows.append(
                    {
                        "key": self.entry_key(ip, transport, port),
                        "ip": ip,
                        "transport": transport,
                        "port": port,
                        "verified_at": float(item.get("verified_at") or 0),
                    }
                )
            if rows:
                self._by_pool[str(pool_key)] = rows[-MAX_SIZE:]


__all__ = ["MAX_SIZE", "TTL_SECONDS", "SwitchQueue"]
