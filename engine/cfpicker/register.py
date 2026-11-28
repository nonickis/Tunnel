"""Registration client (invite code -> personal credentials)."""

from __future__ import annotations

import json
import urllib.error
import urllib.request

from . import API_VERSION, USER_AGENT


class RegistrationError(RuntimeError):
    pass


def register_account(
    api_base: str,
    invite_code: str,
    device_name: str = "desktop",
    timeout: float = 20.0,
) -> dict[str, str]:
    body = json.dumps(
        {
            "invite_code": invite_code.strip(),
            "device_name": device_name[:64],
            "api_version": API_VERSION,
        }
    ).encode("utf-8")
    request = urllib.request.Request(
        api_base.rstrip("/") + "/api/register",
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
            "X-API-Version": str(API_VERSION),
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = json.loads(response.read(65536).decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            detail = json.loads(exc.read(4096).decode("utf-8"))
            message = detail.get("detail") or detail.get("message") or str(exc.code)
        except Exception:  # noqa: BLE001
            message = f"HTTP {exc.code}"
        raise RegistrationError(str(message)) from None
    except (urllib.error.URLError, TimeoutError, ValueError) as exc:
        raise RegistrationError(f"registration failed: {exc}") from None

    required = {"api_token", "subscription_token", "vless_uuid"}
    missing = required - set(payload)
    if missing:
        raise RegistrationError("server response is missing credentials")
    if not str(payload["api_token"]).startswith("cfc_"):
        raise RegistrationError("unexpected API token format")
    return payload
