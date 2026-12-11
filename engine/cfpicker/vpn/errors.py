"""Error types for the unified VPN engine.

Every error carries a machine-readable ``kind`` so the GUI and the Android
front-end can branch without parsing English messages.  ``details`` never
contains secrets: callers pass already-redacted data.
"""

from __future__ import annotations

from typing import Any


class VPNError(RuntimeError):
    def __init__(
        self,
        message: str,
        *,
        kind: str = "invalid",
        details: dict[str, Any] | None = None,
    ) -> None:
        self.kind = kind
        self.details = dict(details or {})
        super().__init__(message)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "message": str(self),
            "details": dict(self.details),
        }


class StateTransitionError(VPNError):
    """The requested state change is not allowed by the state machine."""


class EngineConfigError(VPNError):
    """A profile cannot be turned into a runnable engine configuration.

    Raised instead of silently simplifying a transport, security layer or
    parameter set.
    """


class EngineRuntimeError(VPNError):
    """The Xray runtime could not start, stopped unexpectedly or timed out."""


class PlatformError(VPNError):
    """The platform adapter cannot perform the requested operation."""


class ProfileResolutionError(VPNError):
    """The profile/store/pool cannot supply a usable connection."""


__all__ = [
    "EngineConfigError",
    "EngineRuntimeError",
    "PlatformError",
    "ProfileResolutionError",
    "StateTransitionError",
    "VPNError",
]
