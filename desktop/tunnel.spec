# PyInstaller spec: produces dist/Tunnel/Tunnel.exe
# Build from the repository root:
#   .venv\Scripts\python.exe -m pip install pyinstaller
#   .venv\Scripts\python.exe -m PyInstaller desktop\tunnel.spec --noconfirm
#
# The application also needs Xray, the TUN forwarder and Wintun.  They are
# copied into the bundle when they are present on the build machine; without
# them the client still starts and only the Tunnel mode reports a missing
# binary.
import os
import shutil
from pathlib import Path

ROOT = Path(SPECPATH).resolve().parent
ENGINE = ROOT / "engine"
DATA = ENGINE / "cfpicker" / "data"

WINGET = (
    Path(os.environ.get("LOCALAPPDATA", ""))
    / "Microsoft"
    / "WinGet"
    / "Packages"
    / "XTLS.Xray-core_Microsoft.Winget.Source_8wekyb3d8bbwe"
)
HEV_DIR = ROOT / ".cache" / "vpn-forwarder" / "win64" / "hev-socks5-tunnel"


def first(*candidates):
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return Path(candidate)
    return None


xray = first(WINGET / "xray.exe", shutil.which("xray.exe"), shutil.which("xray"))
geoip = first(WINGET / "geoip.dat", ROOT / "app" / "mobile" / "src" / "main" / "assets" / "geoip.dat")
geosite = first(WINGET / "geosite.dat")
hev = first(HEV_DIR / "hev-socks5-tunnel.exe")
wintun = first(HEV_DIR / "wintun.dll", WINGET / "wintun.dll")

binaries = []
datas = [(str(DATA), "cfpicker_data")]
if xray:
    binaries.append((str(xray), "."))
if hev:
    binaries.append((str(hev), "hev"))
if wintun:
    binaries.append((str(wintun), "hev"))
for name, path in (("geoip.dat", geoip), ("geosite.dat", geosite)):
    if path:
        datas.append((str(path), "."))

a = Analysis(
    [str(ROOT / "desktop" / "main.py")],
    pathex=[str(ENGINE), str(ROOT / "desktop"), str(ROOT)],
    binaries=binaries,
    datas=datas,
    hiddenimports=[
        "cfpicker.cli",
        "cfpicker.register",
        "cfpicker.clients.importer",
        "cfpicker.clients.store",
        "cfpicker.vpn.config",
        "cfpicker.vpn.engine",
        "cfpicker.vpn.windows",
        "cfpicker.vpn.runtime",
        "cfpicker.vpn.forwarder",
        "cfpicker.vpn.netif",
        "simple_window",
        "desktop.simple_window",
        "e2e_picker",
        "desktop.e2e_picker",
        "address_watch",
        "desktop.address_watch",
        "cfpicker.local.pipeline",
        "cfpicker.local.switch_queue",
    ],
    hookspath=[],
    runtime_hooks=[],
    excludes=["pytest", "fastapi", "uvicorn", "httpx"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="Tunnel",
    debug=False,
    strip=False,
    upx=False,
    console=False,
    icon=str(ROOT / "icon.ico") if (ROOT / "icon.ico").is_file() else None,
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name="Tunnel",
)
