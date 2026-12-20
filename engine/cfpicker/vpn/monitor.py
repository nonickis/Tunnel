"""Connection monitoring and bounded reconnection.

:class:`ConnectionMonitor` is a plain thread that periodically asks the engine
whether it is alive and whether the tunnel still carries traffic.  It never
restarts anything itself: it reports, and the engine decides using
:class:`ReconnectPolicy` and :class:`ReconnectController`.

The controller exists so that reconnection cannot become a restart loop: the
number of attempts, the delay between them and the delay ceiling are explicit,
every delay is cancellable, and a manual ``disconnect`` clears the cancel flag's
counterpart so no automatic attempt survives it.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from .health import HealthResult


@dataclass(frozen=True)
class ReconnectPolicy:
    """Bounded, cancellable reconnection."""

    max_attempts: int = 3
    base_delay: float = 0.5
    max_delay: float = 8.0
    multiplier: float = 2.0
    health_interval: float = 15.0
    health_timeout: float = 5.0
    #: Extra attempts after a network-change event (Wi-Fi <-> mobile).
    network_change_attempts: int = 2

    def __post_init__(self) -> None:
        if self.max_attempts < 0:
            raise ValueError("max_attempts must be >= 0")
        if self.base_delay < 0 or self.max_delay < 0:
            raise ValueError("delays must be >= 0")
        if self.multiplier < 1.0:
            raise ValueError("multiplier must be >= 1.0")
        if self.health_interval <= 0:
            raise ValueError("health_interval must be positive")

    def delay_for(self, attempt: int) -> float:
        raw = self.base_delay * (self.multiplier ** max(0, attempt - 1))
        return min(self.max_delay, raw)


@dataclass
class ReconnectReport:
    attempts: int = 0
    succeeded: bool = False
    cancelled: bool = False
    exhausted: bool = False
    last_error: str = ""
    delays: list[float] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "attempts": self.attempts,
            "succeeded": self.succeeded,
            "cancelled": self.cancelled,
            "exhausted": self.exhausted,
            "last_error": self.last_error,
            "delays": list(self.delays),
        }


class ReconnectController:
    """Run at most ``max_attempts`` attempts, with cancellable delays."""

    def __init__(
        self,
        policy: ReconnectPolicy,
        *,
        cancel: threading.Event | None = None,
        on_attempt: Callable[[int, float], None] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.policy = policy
        self.cancel = cancel or threading.Event()
        self._on_attempt = on_attempt
        self._clock = clock

    def _wait(self, delay: float) -> bool:
        """Sleep ``delay``; ``False`` means the wait was cancelled."""
        deadline = self._clock() + max(0.0, delay)
        while True:
            remaining = deadline - self._clock()
            if remaining <= 0:
                return not self.cancel.is_set()
            if self.cancel.wait(min(remaining, 0.05)):
                return False

    def run(
        self,
        attempt: Callable[[], bool],
        *,
        max_attempts: int | None = None,
    ) -> ReconnectReport:
        limit = self.policy.max_attempts if max_attempts is None else max(0, int(max_attempts))
        report = ReconnectReport()
        for index in range(1, limit + 1):
            if self.cancel.is_set():
                report.cancelled = True
                return report
            delay = self.policy.delay_for(index)
            report.delays.append(delay)
            if self._on_attempt is not None:
                try:
                    self._on_attempt(index, delay)
                except Exception:  # noqa: BLE001 - observers must not stop reconnection
                    pass
            if delay and not self._wait(delay):
                report.cancelled = True
                return report
            if self.cancel.is_set():
                report.cancelled = True
                return report
            report.attempts = index
            try:
                ok = bool(attempt())
            except Exception as exc:  # noqa: BLE001 - a failed attempt is a failed attempt
                ok = False
                report.last_error = f"{type(exc).__name__}: {exc}"[:200]
            if ok:
                report.succeeded = True
                return report
        report.exhausted = True
        return report


class ConnectionMonitor:
    """Periodic liveness + health checks in one background thread."""

    def __init__(
        self,
        *,
        probe: Callable[[], HealthResult],
        is_running: Callable[[], bool],
        policy: ReconnectPolicy | None = None,
        on_healthy: Callable[[HealthResult], None] | None = None,
        on_unhealthy: Callable[[HealthResult], None] | None = None,
        on_engine_down: Callable[[], None] | None = None,
        is_forwarder_running: Callable[[], bool] | None = None,
        on_forwarder_down: Callable[[], None] | None = None,
        unhealthy_after: int = 2,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.policy = policy or ReconnectPolicy()
        #: Consecutive failed probes before the tunnel is reported unhealthy.
        #: One slow request on a busy line must not restart the whole engine:
        #: a restart drops every open connection of the user.
        self._unhealthy_after = max(1, int(unhealthy_after))
        self._probe = probe
        self._is_running = is_running
        self._on_healthy = on_healthy
        self._on_unhealthy = on_unhealthy
        self._on_engine_down = on_engine_down
        #: The TUN side of the data plane: a dead forwarder must stop the tunnel
        #: even when the engine itself still answers on loopback.
        self._is_forwarder_running = is_forwarder_running
        self._on_forwarder_down = on_forwarder_down
        self._clock = clock
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._lock = threading.RLock()
        self._last: HealthResult | None = None
        self._checks = 0
        self._failures = 0
        self._streak = 0

    # ------------------------------------------------------------------ facts
    @property
    def last_result(self) -> HealthResult | None:
        with self._lock:
            return self._last

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "running": self._thread is not None and self._thread.is_alive(),
                "checks": self._checks,
                "failures": self._failures,
                "last": self._last.to_dict() if self._last else None,
            }

    # -------------------------------------------------------------- lifecycle
    def start(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop.clear()
            self._thread = threading.Thread(
                target=self._loop, name="cfpicker-vpn-monitor", daemon=True
            )
            self._thread.start()

    def stop(self) -> None:
        with self._lock:
            thread = self._thread
            self._thread = None
        self._stop.set()
        if thread is not None and thread.is_alive():
            thread.join(timeout=3.0)

    def check_now(self) -> HealthResult:
        result = self._run_probe()
        self._dispatch(result)
        return result

    # ---------------------------------------------------------------- internals
    def _loop(self) -> None:
        while not self._stop.is_set():
            if self._stop.wait(self.policy.health_interval):
                return
            if self._is_forwarder_running is not None:
                try:
                    forwarder_alive = bool(self._is_forwarder_running())
                except Exception:  # noqa: BLE001 - unknown is not "dead"
                    forwarder_alive = True
                if not forwarder_alive:
                    self._fire(self._on_forwarder_down)
                    return
            result = self._run_probe()
            if self._stop.is_set():
                return
            if result.ok:
                self._streak = 0
                self._dispatch(result)
                continue
            if not self._is_running():
                callback = self._on_engine_down
                self._fire(callback)
                return
            self._streak += 1
            if self._streak >= self._unhealthy_after:
                self._dispatch(result)

    def _run_probe(self) -> HealthResult:
        try:
            result = self._probe()
        except Exception as exc:  # noqa: BLE001 - probe failures are health failures
            result = HealthResult(ok=False, detail=f"{type(exc).__name__}: {exc}"[:200], checked_at=time.time())
        with self._lock:
            self._last = result
            self._checks += 1
            if not result.ok:
                self._failures += 1
        return result

    def _dispatch(self, result: HealthResult) -> None:
        self._fire(self._on_healthy if result.ok else self._on_unhealthy)

    @staticmethod
    def _fire(callback: Callable[..., None] | None) -> None:
        if callback is None:
            return
        try:
            callback()  # type: ignore[call-arg]
        except TypeError:
            pass
        except Exception:  # noqa: BLE001 - a bad callback must not kill the monitor
            pass


__all__ = [
    "ConnectionMonitor",
    "ReconnectController",
    "ReconnectPolicy",
    "ReconnectReport",
]
