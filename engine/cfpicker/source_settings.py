"""Per-profile source providers and strategy settings.

Kept in its own module so :mod:`cfpicker.config` can embed it without importing
the pipeline at module load (``stage1`` depends on ``config``, so the registry
must only be imported lazily here).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # pragma: no cover - typing only
    from .sources.registry import SourcesConfig

FALLBACK_POLICIES = ("auto", "strict")
PARTIAL_POLICIES = ("allow", "require_complete")


@dataclass
class SourcesSection:
    """Per-profile source providers and strategy.

    ``config`` is a complete ``sources.json`` document, so a profile owns its
    providers, their order, enabled flags and the single/merge mode.  A profile
    without this section keeps using the global ``sources.json`` exactly as
    before.  Invalid content is remembered in ``error`` instead of discarding
    the whole profile; :meth:`sources_config` then refuses to guess.
    """

    config: dict[str, Any] | None = None
    offline: bool = False
    fallback_policy: str = "auto"
    partial_policy: str = "allow"
    error: str | None = field(default=None, compare=False)

    def is_configured(self) -> bool:
        return self.config is not None

    def sources_config(self) -> "SourcesConfig | None":
        from .sources.registry import SourceConfigError, SourcesConfig

        if self.config is None:
            return None
        if self.error:
            raise SourceConfigError(self.error)
        return SourcesConfig.from_dict(self.config)

    def set_config(self, config: "SourcesConfig") -> None:
        self.config = config.to_dict()
        self.error = None

    def validate_settings(self) -> None:
        if self.fallback_policy not in FALLBACK_POLICIES:
            raise ValueError(
                f"sources.fallback_policy must be one of {list(FALLBACK_POLICIES)}"
            )
        if self.partial_policy not in PARTIAL_POLICIES:
            raise ValueError(
                f"sources.partial_policy must be one of {list(PARTIAL_POLICIES)}"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "config": self.config,
            "offline": bool(self.offline),
            "fallback_policy": self.fallback_policy,
            "partial_policy": self.partial_policy,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "SourcesSection":
        from .sources.registry import SourceConfigError, SourcesConfig

        section = cls()
        if data is None:
            return section
        if not isinstance(data, dict):
            section.error = "profile.sources must be a JSON object"
            return section
        raw = data.get("config")
        if raw is not None:
            if not isinstance(raw, dict):
                section.error = "profile.sources.config must be a JSON object"
            else:
                section.config = raw
                try:
                    SourcesConfig.from_dict(raw)
                except SourceConfigError as exc:
                    section.error = f"profile.sources.config: {exc}"
        offline = data.get("offline", False)
        section.offline = offline if isinstance(offline, bool) else False
        fallback = data.get("fallback_policy", "auto")
        if fallback in FALLBACK_POLICIES:
            section.fallback_policy = fallback
        else:
            section.error = (
                (section.error + "; " if section.error else "")
                + f"unknown fallback_policy {fallback!r}"
            )
        partial = data.get("partial_policy", "allow")
        if partial in PARTIAL_POLICIES:
            section.partial_policy = partial
        else:
            section.error = (
                (section.error + "; " if section.error else "")
                + f"unknown partial_policy {partial!r}"
            )
        return section


__all__ = ["FALLBACK_POLICIES", "PARTIAL_POLICIES", "SourcesSection"]
