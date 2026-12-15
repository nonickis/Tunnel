"""Entry point for the standalone Windows build and `python desktop/main.py`.

The default screen is the simple phone-like window.  ``--advanced`` opens the
tabbed engineering window (scanning, sources, profiles, VPS onboarding,
diagnostics) in its own process, so both windows never share one Tk root.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENGINE = ROOT / "engine"
if str(ENGINE) not in sys.path:
    sys.path.insert(0, str(ENGINE))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "desktop") not in sys.path:
    sys.path.insert(0, str(ROOT / "desktop"))


def use_bundled_binaries() -> None:
    """Point the engine at the Xray, TUN forwarder and Wintun shipped next to the app.

    A packaged build has no PATH entry and no repository, so the executables
    come from the bundle directory.  An explicit environment variable wins.
    """
    base = Path(getattr(sys, "_MEIPASS", "")) if getattr(sys, "_MEIPASS", None) else Path(
        sys.executable
    ).resolve().parent
    candidates = (base, base / "vpn")
    for directory in candidates:
        xray = directory / "xray.exe"
        if xray.is_file() and not os.environ.get("CFP_XRAY_PATH"):
            os.environ["CFP_XRAY_PATH"] = str(xray)
        for hev_dir in (directory / "hev", directory):
            hev = hev_dir / "hev-socks5-tunnel.exe"
            if not hev.is_file():
                continue
            if not os.environ.get("CFP_HEV_TUNNEL_PATH"):
                os.environ["CFP_HEV_TUNNEL_PATH"] = str(hev)
            wintun = hev_dir / "wintun.dll"
            if wintun.is_file() and not os.environ.get("CFP_WINTUN_DLL"):
                os.environ["CFP_WINTUN_DLL"] = str(wintun)


def main() -> None:
    use_bundled_binaries()
    advanced = "--advanced" in sys.argv
    if advanced:
        if "--tab" in sys.argv:
            index = sys.argv.index("--tab")
            if index + 1 < len(sys.argv):
                os.environ["CFPICKER_TAB"] = sys.argv[index + 1]
        from gui import main as advanced_main

        advanced_main()
        return
    from simple_window import launch

    launch()


if __name__ == "__main__":
    main()
