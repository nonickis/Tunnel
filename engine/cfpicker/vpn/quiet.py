"""Start helper processes without a console window on Windows.

The packaged app has no console of its own.  A console program started without
``CREATE_NO_WINDOW`` gets a visible black window, and every route, taskkill,
xray or curl call would flash one.  All spawn sites use this module.
"""

from __future__ import annotations

import subprocess
import sys


def no_window() -> int:
    """``CREATE_NO_WINDOW`` on Windows, ``0`` everywhere else."""
    if sys.platform.startswith("win"):
        return getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    return 0


def quiet_run(command, **kwargs):
    """``subprocess.run`` that never shows a console window on Windows."""
    kwargs.setdefault("creationflags", no_window())
    return subprocess.run(command, **kwargs)


__all__ = ["no_window", "quiet_run"]
