"""Anti-DPI: split the first bytes of the TLS handshake into small pieces.

A middle box that reads the TLS ClientHello learns the server name from it.
Xray's ``finalmask`` cuts that first write into pieces the box cannot
reassemble, so the name stays hidden.  Only the connection to the edge is
touched: the profile, the routing and the picker stay exactly as they are.

The presets are the same ones the Android client uses (``AntiDpi.kt``), so one
name means one split shape on both platforms.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Fragment:
    """One ``finalmask`` rule: packet kind, piece sizes, pauses and a limit."""

    packets: str = "tlshello"
    lengths: tuple[str, ...] = ("100-200",)
    delays: tuple[str, ...] = ("0",)
    max_split: str = ""

    def to_json(self) -> dict[str, Any]:
        settings: dict[str, Any] = {
            "packets": self.packets,
            "lengths": list(self.lengths),
            "delays": list(self.delays),
        }
        if self.max_split:
            settings["maxSplit"] = self.max_split
        return {"type": "fragment", "settings": settings}


#: ``id -> (label, Fragment)``.  Simple modes first: they are what the main
#: screen offers.
FRAGMENT_PRESETS: dict[str, tuple[str, Fragment]] = {
    "soft": ("Мягкий", Fragment(lengths=("100-200",), delays=("0",))),
    "medium": ("Средний", Fragment(lengths=("40-80",), delays=("5-10",), max_split="4-8")),
    "hard": ("Жёсткий", Fragment(lengths=("5-10",), delays=("1-3",), max_split="8-16")),
    "alt11": ("ALT11", Fragment(lengths=("1-2", "5-10"), delays=("0",), max_split="8")),
    "alt12": ("ALT12", Fragment(lengths=("1-2", "5-10"), delays=("1-2",), max_split="10")),
    "alt13": ("ALT13", Fragment(lengths=("1-2", "5-10"), delays=("1-3",), max_split="8")),
    "alt6": ("ALT6", Fragment(lengths=("1-2", "5-10"), delays=("0",), max_split="12")),
    "exp": ("EXP", Fragment(lengths=("1-2", "3-8"), delays=("0",), max_split="8")),
    "alt": ("ALT", Fragment(lengths=("1-2", "10-30"), delays=("0",), max_split="16")),
    "alt2": ("ALT2", Fragment(lengths=("2-3", "5-10"), delays=("0",), max_split="12")),
    "alt7": ("ALT7", Fragment(lengths=("2-3", "5-10"), delays=("1-2",), max_split="12")),
    "alt3": (
        "ALT3",
        Fragment(lengths=("1-2", "5-10", "10-30"), delays=("1-2",), max_split="12"),
    ),
    "alt4": ("ALT4", Fragment(lengths=("2-4", "5-10"), delays=("1-2",), max_split="10")),
    "alt5": (
        "ALT5",
        Fragment(lengths=("1-2", "2-5", "5-10"), delays=("0",), max_split="14"),
    ),
    "alt9": (
        "ALT9",
        Fragment(lengths=("1-2", "5-10", "20-40"), delays=("1-3",), max_split="12"),
    ),
    "alt8": ("ALT8", Fragment(lengths=("1-2", "10-20"), delays=("0",), max_split="12")),
    "alt10": ("ALT10", Fragment(lengths=("3-5", "10-20"), delays=("0",), max_split="10")),
    "fake-tls": (
        "FAKE TLS AUTO",
        Fragment(lengths=("2-4", "10-20"), delays=("1-2",), max_split="12"),
    ),
}


def fragment_for(name: str) -> Fragment | None:
    """The rule of one preset; ``None`` for off or an unknown name."""
    entry = FRAGMENT_PRESETS.get(str(name or "").strip().lower())
    return entry[1] if entry else None


def preset_labels() -> list[tuple[str, str]]:
    """``(id, label)`` pairs in display order; the first pair is "off"."""
    return [("", "Выкл")] + [(key, value[0]) for key, value in FRAGMENT_PRESETS.items()]


__all__ = ["FRAGMENT_PRESETS", "Fragment", "fragment_for", "preset_labels"]
