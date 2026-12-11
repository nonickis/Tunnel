"""Checked connection state machine for the VPN engine.

``CONNECTED`` is guarded: the machine refuses to enter it without explicit
readiness confirmation (``confirmed=True``), so a UI can never show a tunnel
that was not actually verified.  All state changes happen under one lock and
every change is appended to a bounded history that the diagnostics view reads.
"""

from __future__ import annotations

import threading
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Iterable

from .errors import StateTransitionError


class VPNState(str, Enum):
    STOPPED = "STOPPED"
    INITIALIZING = "INITIALIZING"
    STARTING = "STARTING"
    CONNECTING = "CONNECTING"
    CONNECTED = "CONNECTED"
    RECONNECTING = "RECONNECTING"
    DISCONNECTING = "DISCONNECTING"
    DISCONNECTED = "DISCONNECTED"
    FAILED = "FAILED"


#: Allowed transitions.  Everything else raises :class:`StateTransitionError`.
TRANSITIONS: dict[VPNState, frozenset[VPNState]] = {
    VPNState.STOPPED: frozenset({VPNState.INITIALIZING}),
    VPNState.INITIALIZING: frozenset(
        {VPNState.STARTING, VPNState.DISCONNECTED, VPNState.FAILED, VPNState.STOPPED}
    ),
    VPNState.STARTING: frozenset(
        {
            VPNState.CONNECTING,
            VPNState.DISCONNECTING,
            VPNState.FAILED,
            VPNState.STOPPED,
        }
    ),
    VPNState.CONNECTING: frozenset(
        {
            VPNState.CONNECTED,
            VPNState.RECONNECTING,
            VPNState.DISCONNECTING,
            VPNState.FAILED,
        }
    ),
    VPNState.CONNECTED: frozenset(
        {VPNState.DISCONNECTING, VPNState.RECONNECTING, VPNState.FAILED}
    ),
    VPNState.RECONNECTING: frozenset(
        {VPNState.CONNECTING, VPNState.DISCONNECTING, VPNState.FAILED}
    ),
    VPNState.DISCONNECTING: frozenset(
        {VPNState.DISCONNECTED, VPNState.STOPPED, VPNState.FAILED}
    ),
    VPNState.DISCONNECTED: frozenset(
        {VPNState.INITIALIZING, VPNState.STARTING, VPNState.STOPPED}
    ),
    VPNState.FAILED: frozenset(
        {VPNState.INITIALIZING, VPNState.STARTING, VPNState.DISCONNECTING, VPNState.STOPPED}
    ),
}

#: States in which a tunnel is (claimed to be) carrying traffic.
ACTIVE_STATES = frozenset({VPNState.CONNECTED})
#: States where another operation must not start.
BUSY_STATES = frozenset(
    {
        VPNState.INITIALIZING,
        VPNState.STARTING,
        VPNState.CONNECTING,
        VPNState.DISCONNECTING,
    }
)
TERMINAL_STATES = frozenset({VPNState.STOPPED, VPNState.DISCONNECTED, VPNState.FAILED})


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


@dataclass(frozen=True)
class StateChange:
    previous: VPNState
    state: VPNState
    note: str
    at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "from": self.previous.value,
            "to": self.state.value,
            "note": self.note,
            "at": self.at,
        }


Listener = Callable[[StateChange], None]


class StateMachine:
    """Thread-safe state machine with history and optional listeners."""

    def __init__(
        self,
        initial: VPNState = VPNState.STOPPED,
        *,
        history: int = 200,
        clock: Callable[[], str] = _now,
    ) -> None:
        self._state = initial
        self._lock = threading.RLock()
        self._history: deque[StateChange] = deque(maxlen=max(1, int(history)))
        self._listeners: list[Listener] = []
        self._clock = clock

    # ------------------------------------------------------------------ facts
    @property
    def state(self) -> VPNState:
        with self._lock:
            return self._state

    def is_(self, *states: VPNState) -> bool:
        with self._lock:
            return self._state in states

    def can(self, target: VPNState) -> bool:
        with self._lock:
            return target in TRANSITIONS.get(self._state, frozenset())

    def history(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = list(self._history)[-max(1, int(limit)) :]
        return [row.to_dict() for row in rows]

    # -------------------------------------------------------------- listeners
    def subscribe(self, listener: Listener) -> Callable[[], None]:
        with self._lock:
            self._listeners.append(listener)

        def unsubscribe() -> None:
            with self._lock:
                if listener in self._listeners:
                    self._listeners.remove(listener)

        return unsubscribe

    # --------------------------------------------------------------- mutation
    def to(self, target: VPNState, *, note: str = "", confirmed: bool = False) -> StateChange:
        """Move to ``target`` or raise :class:`StateTransitionError`."""
        if not isinstance(target, VPNState):
            raise StateTransitionError(f"unknown state {target!r}", kind="invalid_state")
        with self._lock:
            current = self._state
            if target is current:
                # Idempotent self-transition: never fabricate a history entry.
                return StateChange(current, target, note, self._clock())
            if target not in TRANSITIONS.get(current, frozenset()):
                raise StateTransitionError(
                    f"cannot move from {current.value} to {target.value}",
                    kind="invalid_transition",
                    details={"from": current.value, "to": target.value},
                )
            if target is VPNState.CONNECTED and not confirmed:
                raise StateTransitionError(
                    "CONNECTED requires confirmed tunnel readiness",
                    kind="unconfirmed_readiness",
                )
            self._state = target
            change = StateChange(current, target, note[:300], self._clock())
            self._history.append(change)
            listeners = list(self._listeners)
        for listener in listeners:
            try:
                listener(change)
            except Exception:  # noqa: BLE001 - a bad listener must not break the engine
                continue
        return change

    def force(self, target: VPNState, *, note: str = "") -> StateChange:
        """Emergency reset used by ``shutdown``/recovery; records ``forced``."""
        with self._lock:
            current = self._state
            if target is current:
                return StateChange(current, target, note, self._clock())
            self._state = target
            change = StateChange(current, target, f"forced: {note}"[:300], self._clock())
            self._history.append(change)
        return change


def describe_path(start: VPNState, targets: Iterable[VPNState]) -> dict[str, Any]:
    """Small helper for diagnostics: which targets are reachable right now."""
    allowed = TRANSITIONS.get(start, frozenset())
    return {
        "from": start.value,
        "allowed": sorted(item.value for item in allowed),
        "requested": {item.value: item in allowed for item in targets},
    }


__all__ = [
    "ACTIVE_STATES",
    "BUSY_STATES",
    "Listener",
    "StateChange",
    "StateMachine",
    "TERMINAL_STATES",
    "TRANSITIONS",
    "VPNState",
    "describe_path",
]
