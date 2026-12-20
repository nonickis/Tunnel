"""Background watch of the pool while a Picker tunnel runs.

Windows port of the phone's ``AddressWatch``.  One address at a time is
checked with a real TLS handshake (SNI and certificate of the profile) while
the live tunnel keeps its own path.  The watch shares its turns between the
active addresses (re-proven from time to time) and the rejected ones (checked
again now and then):

* an address that answers is marked in the pool and put at the tail of the
  switch queue, so the next switch takes an address proven moments ago;
* an address that fails is marked in the pool and dropped from the queue.

The watch never touches the live tunnel: the UI decides when to switch.
"""

from __future__ import annotations

import asyncio
import threading
import time
from typing import Any, Callable

from cfpicker.local.pipeline import tls_probe
from cfpicker.local.pools import LocalPickerStore
from cfpicker.local.switch_queue import SwitchQueue

#: Pause between two checks: one address about every twenty seconds.
PAUSE_SECONDS = 20.0
FIRST_PAUSE_SECONDS = 8.0
#: How long an active address stays trusted before it is checked again.
STABLE_RECHECK_SECONDS = 3 * 60.0
#: Smallest gap between two checks of the same rejected address.
REJECTED_RECHECK_SECONDS = 5 * 60.0
#: Background log lines are rare: one note a minute is enough.
NOTE_PAUSE_SECONDS = 60.0
#: Bound of the in-memory "last checked" map.
MAX_REMEMBERED = 400


def _tls_probe(ip: str, port: int, sni: str, timeout: float) -> dict[str, Any]:
    return asyncio.run(tls_probe(ip, port, sni=sni, timeout=timeout))


class AddressWatch:
    """One background thread that keeps the address pool fresh."""

    def __init__(
        self,
        provider: Callable[[], dict[str, Any] | None],
        *,
        store: LocalPickerStore | None = None,
        queue: SwitchQueue | None = None,
        probe: Callable[[str, int, str, float], dict[str, Any]] | None = None,
        on_note: Callable[[str], None] | None = None,
        pause: float = PAUSE_SECONDS,
        first_pause: float = FIRST_PAUSE_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        #: ``provider()`` returns ``{"profile", "sni", "port", "live_ip"}`` or None.
        self._provider = provider
        self._store = store or LocalPickerStore()
        self._queue = queue or SwitchQueue(self._store.root)
        self._probe = probe or _tls_probe
        self._on_note = on_note
        self._pause = float(pause)
        self._first_pause = float(first_pause)
        self._clock = clock
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._last_checked: dict[str, float] = {}
        self._last_note = 0.0
        self._turn = 0

    # -------------------------------------------------------------- lifecycle
    def start(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop.clear()
            self._thread = threading.Thread(
                target=self._loop, name="cfpicker-address-watch", daemon=True
            )
            self._thread.start()

    def stop(self, *, timeout: float = 2.0) -> None:
        self._stop.set()
        with self._lock:
            thread = self._thread
            self._thread = None
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=timeout)

    def is_running(self) -> bool:
        with self._lock:
            return self._thread is not None and self._thread.is_alive()

    # ------------------------------------------------------------------- loop
    def _loop(self) -> None:
        if self._stop.wait(self._first_pause):
            return
        while not self._stop.is_set():
            try:
                self.step()
            except Exception:  # noqa: BLE001 - one bad check must not stop the watch
                pass
            if self._stop.wait(self._pause):
                return

    def step(self) -> str:
        """Check one due address; returns what happened (for logs and tests)."""
        data = self._provider()
        if not data:
            return "idle"
        profile = data.get("profile")
        if profile is None:
            return "idle"
        sni = str(data.get("sni") or "")
        port = int(data.get("port") or 0)
        live_ip = str(data.get("live_ip") or "").strip()
        try:
            pool = self._store.pool(profile)
            nodes = [
                node
                for node in pool.nodes(include_expired=False)
                if node.state in {"active", "quarantined"}
                and str(node.ip or "").strip() != live_ip
                and str(node.ip or "").strip()
            ]
        except Exception:  # noqa: BLE001 - a broken pool is not a reason to fail
            return "idle"
        if not nodes:
            return "idle"
        if not sni:
            return "idle"
        now = self._clock()

        def due(node: Any, gap: float) -> bool:
            return now - float(self._last_checked.get(node.node_id) or 0.0) >= gap

        active = [node for node in nodes if node.state == "active"]
        rejected = [node for node in nodes if node.state != "active"]
        active_due = sorted(
            (node for node in active if due(node, STABLE_RECHECK_SECONDS)),
            key=lambda node: self._last_checked.get(node.node_id, 0.0),
        )
        rejected_due = sorted(
            (node for node in rejected if due(node, REJECTED_RECHECK_SECONDS)),
            key=lambda node: self._last_checked.get(node.node_id, 0.0),
        )
        take_active = self._turn % 2 == 0
        self._turn += 1
        if take_active:
            node = next(iter(active_due or rejected_due), None)
        else:
            node = next(iter(rejected_due or active_due), None)
        if node is None:
            return "idle"
        if len(self._last_checked) >= MAX_REMEMBERED:
            self._last_checked.clear()
        self._last_checked[node.node_id] = now

        try:
            trace = self._probe(node.ip, port or int(node.port or 443), sni, 5.0)
        except Exception as exc:  # noqa: BLE001 - a failed probe is just a miss
            trace = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        if trace.get("ok"):
            latency = trace.get("latency_ms")
            pool.mark_watch(node.ip, ok=True, latency_ms=latency)
            self._queue.enqueue(
                pool.key,
                ip=node.ip,
                transport=node.transport,
                port=node.port,
                verified_at=time.time(),
            )
            size = self._queue.size(pool.key)
            self._note(
                f"Фоновая проверка: {node.ip} отвечает · в очереди {size}"
            )
            return "ok"
        reason = str(trace.get("error") or trace.get("detail") or "нет ответа")[:120]
        pool.mark_watch(node.ip, ok=False, reason=reason)
        self._queue.remove(pool.key, node.ip)
        self._note(f"Фоновая проверка: {node.ip} не ответил · {reason}")
        return "fail"

    def _note(self, text: str) -> None:
        if self._on_note is None:
            return
        now = self._clock()
        if now - self._last_note < NOTE_PAUSE_SECONDS:
            return
        self._last_note = now
        try:
            self._on_note(text)
        except Exception:  # noqa: BLE001 - the watch must go on
            pass


__all__ = [
    "AddressWatch",
    "FIRST_PAUSE_SECONDS",
    "PAUSE_SECONDS",
    "REJECTED_RECHECK_SECONDS",
    "STABLE_RECHECK_SECONDS",
]
