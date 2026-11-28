"""Entry point for the standalone Windows build and `python desktop/main.py`."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENGINE = ROOT / "engine"
if str(ENGINE) not in sys.path:
    sys.path.insert(0, str(ENGINE))

from gui import main  # noqa: E402

if __name__ == "__main__":
    main()
