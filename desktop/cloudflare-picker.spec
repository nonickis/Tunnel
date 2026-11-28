# PyInstaller spec: produces dist/CloudflarePicker/CloudflarePicker.exe
# Build from the repository root:
#   .venv\Scripts\python.exe -m pip install pyinstaller
#   .venv\Scripts\python.exe -m PyInstaller desktop\cloudflare-picker.spec --noconfirm
import sys
from pathlib import Path

ROOT = Path(SPECPATH).resolve().parent
ENGINE = ROOT / "engine"
DATA = ENGINE / "cfpicker" / "data"

a = Analysis(
    [str(ROOT / "desktop" / "main.py")],
    pathex=[str(ENGINE), str(ROOT / "desktop")],
    binaries=[],
    datas=[(str(DATA), "cfpicker_data")],
    hiddenimports=["cfpicker.cli", "cfpicker.register"],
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
    name="CloudflarePicker",
    debug=False,
    strip=False,
    upx=False,
    console=False,
    icon=None,
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name="CloudflarePicker",
)
