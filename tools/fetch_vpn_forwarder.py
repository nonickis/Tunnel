#!/usr/bin/env python3
"""Fetch the pinned TUN forwarder (hev-socks5-tunnel 2.20.0, MIT).

The data plane needs a real forwarder binary; building it would require MSVC +
clang on Windows and the Android NDK on Linux, neither of which is part of this
project.  Upstream publishes signed release artefacts for exactly these targets,
so the reproducible path is: download the pinned release, verify its SHA-256,
unpack it next to the application.

    python tools/fetch_vpn_forwarder.py            # Windows binary + wintun.dll
    python tools/fetch_vpn_forwarder.py --android  # jar + .so for the APK

Nothing is downloaded at application runtime: ``--android`` writes into
``android/libs`` (packaged by buildozer), the Windows files go to
``.cache/vpn-forwarder`` and are copied by the installer/packaging step.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import sys
import urllib.request
import zipfile
from pathlib import Path

VERSION = "2.20.0"
BASE = f"https://github.com/heiher/hev-socks5-tunnel/releases/download/{VERSION}"

#: sha256 of the artefacts of the pinned release; a mismatch aborts the install.
ASSETS = {
    "hev-socks5-tunnel-win-x64.zip": "34fb2bef8000c2c6f948694caeaaf90ee0c307a124e8e436485953804b06c99d",
    "hev-socks5-tunnel.aar": "ae8a2e96b80b4eccccd037805a4bb4a278090c89dbcae8bc6fcb7634e9a255b9",
}

ROOT = Path(__file__).resolve().parent.parent
WINDOWS_DIR = ROOT / ".cache" / "vpn-forwarder" / "win64" / "hev-socks5-tunnel"
ANDROID_LIBS = ROOT / "android" / "libs"
ANDROID_ABIS = ("arm64-v8a", "armeabi-v7a", "x86", "x86_64")


def download(name: str, *, timeout: float = 120.0) -> bytes:
    url = f"{BASE}/{name}"
    print(f"downloading {url}")
    with urllib.request.urlopen(url, timeout=timeout) as response:  # noqa: S310 - pinned URL
        payload = response.read()
    digest = hashlib.sha256(payload).hexdigest()
    expected = ASSETS[name]
    if digest != expected:
        raise SystemExit(
            f"sha256 mismatch for {name}\n  expected {expected}\n  actual   {digest}"
        )
    print(f"  {len(payload)} bytes, sha256 ok")
    return payload


def install_windows() -> Path:
    payload = download("hev-socks5-tunnel-win-x64.zip")
    WINDOWS_DIR.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        for member in archive.namelist():
            name = member.replace("\\", "/").rsplit("/", 1)[-1]
            if name.lower() in {"hev-socks5-tunnel.exe", "wintun.dll"}:
                target = WINDOWS_DIR / name
                target.write_bytes(archive.read(member))
                print(f"  {name} -> {target}")
    return WINDOWS_DIR


def install_android() -> Path:
    payload = download("hev-socks5-tunnel.aar")
    ANDROID_LIBS.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        for member in archive.namelist():
            if member.startswith("jni/") and member.endswith("libhev-socks5-tunnel.so"):
                abi = member.split("/")[1]
                if abi not in ANDROID_ABIS:
                    continue
                target = ANDROID_LIBS / abi / "libhev-socks5-tunnel.so"
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(archive.read(member))
                print(f"  {abi}/libhev-socks5-tunnel.so -> {target}")
        # hev.htproxy.TProxyService: the JNI binding class of the AAR.
        jar = archive.read("classes.jar")
        target = ANDROID_LIBS / "hev-htproxy.jar"
        target.write_bytes(jar)
        print(f"  classes.jar -> {target}")
    return ANDROID_LIBS


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--android", action="store_true", help="install the Android jar and .so files")
    parser.add_argument("--windows", action="store_true", help="install the Windows forwarder")
    args = parser.parse_args(argv)
    do_android = args.android or not args.windows
    do_windows = args.windows or not args.android
    if do_windows:
        print(f"windows forwarder {VERSION}: {install_windows()}")
    if do_android:
        print(f"android forwarder {VERSION}: {install_android()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
