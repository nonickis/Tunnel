"""Secret storage with the operating system keystore when available.

Windows: user-scoped DPAPI (CryptProtectData/CryptUnprotectData), so the file
is useless when copied to another Windows account or machine.  Other platforms:
owner-only file permissions (0600) with a loud warning in diagnostics.
"""

from __future__ import annotations

import base64
import ctypes
import json
import os
import sys
from ctypes import wintypes
from pathlib import Path
from typing import Any

SECRET_FIELDS = ("api_token", "subscription_token", "vless_uuid")


class SecureStoreError(RuntimeError):
    pass


class _DataBlob(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _blob(data: bytes) -> tuple[_DataBlob, Any]:
    buffer = ctypes.create_string_buffer(data, len(data))
    return _DataBlob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char))), buffer


def _dpapi(data: bytes, protect: bool) -> bytes:
    if not sys.platform.startswith("win"):
        raise SecureStoreError("DPAPI is only available on Windows")
    crypt32 = ctypes.windll.crypt32  # type: ignore[attr-defined]
    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    blob_in, keepalive = _blob(data)
    blob_out = _DataBlob()
    flags = 0x1  # CRYPTPROTECT_UI_FORBIDDEN
    if protect:
        ok = crypt32.CryptProtectData(
            ctypes.byref(blob_in), "CloudflarePicker", None, None, None, flags,
            ctypes.byref(blob_out),
        )
    else:
        ok = crypt32.CryptUnprotectData(
            ctypes.byref(blob_in), None, None, None, None, flags,
            ctypes.byref(blob_out),
        )
    if not ok:
        raise SecureStoreError(f"DPAPI call failed (error {kernel32.GetLastError()})")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)
        del keepalive


def protect(data: bytes) -> bytes:
    if sys.platform.startswith("win"):
        return b"DPAPI1:" + _dpapi(data, protect=True)
    return b"PLAIN1:" + data


def unprotect(data: bytes) -> bytes:
    if data.startswith(b"DPAPI1:"):
        return _dpapi(data[7:], protect=False)
    if data.startswith(b"PLAIN1:"):
        return data[7:]
    raise SecureStoreError("unknown secret container format")


def backend_name() -> str:
    return "dpapi" if sys.platform.startswith("win") else "file-permissions"


def save_secrets(path: Path, secrets: dict[str, str]) -> None:
    payload = json.dumps(
        {k: secrets.get(k, "") for k in SECRET_FIELDS},
        ensure_ascii=False,
    ).encode("utf-8")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(base64.b64encode(protect(payload)))
    try:
        path.chmod(0o600)
    except OSError:
        pass


def load_secrets(path: Path) -> dict[str, str]:
    if not path.exists():
        return {k: "" for k in SECRET_FIELDS}
    try:
        raw = base64.b64decode(path.read_bytes(), validate=True)
        data = json.loads(unprotect(raw).decode("utf-8"))
    except Exception as exc:  # noqa: BLE001 - never echo secret material
        raise SecureStoreError(
            "cannot read secret store; delete it and log in again"
        ) from exc
    return {k: str(data.get(k, "")) for k in SECRET_FIELDS}


def clear_secrets(path: Path) -> None:
    if path.exists():
        try:
            with open(path, "r+b") as handle:
                handle.write(os.urandom(len(handle.read())))
                handle.flush()
                os.fsync(handle.fileno())
        except OSError:
            pass
        path.unlink(missing_ok=True)
