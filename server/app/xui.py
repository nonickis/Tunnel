"""3x-ui HTTP API client.

Safety properties:

* the token is read from a file and never logged, echoed or put in an exception;
* only loopback base URLs are allowed unless ``allow_remote`` is explicitly set,
  so a misconfiguration cannot ship the admin token to a third party;
* writes are only performed by explicit admin actions;
* every call has a timeout and bounded retries for idempotent operations.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx


class XUIError(RuntimeError):
    def __init__(self, message: str, status: int | None = None, kind: str = "api") -> None:
        super().__init__(message)
        self.status = status
        self.kind = kind


@dataclass
class XUIResult:
    ok: bool
    data: Any = None
    error: str | None = None
    status: int | None = None


def load_token(path: Path) -> str:
    try:
        token = path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise XUIError(f"cannot read X-UI token file: {exc.strerror or 'unavailable'}", kind="token") from None
    if not token:
        raise XUIError("X-UI token file is empty", kind="token")
    return token


class XUIClient:
    def __init__(
        self,
        base_url: str,
        token: str | None = None,
        token_path: Path | None = None,
        timeout: float = 10.0,
        retries: int = 2,
        allow_remote: bool = False,
        transport: httpx.BaseTransport | None = None,
        backoff: float = 0.4,
    ) -> None:
        parsed = urlparse(base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise XUIError("invalid X-UI base URL", kind="config")
        loopback = parsed.hostname in {"127.0.0.1", "::1", "localhost"}
        if not loopback and not allow_remote:
            raise XUIError(
                "X-UI base URL is not loopback; set allow_remote explicitly", kind="config"
            )
        self.base_url = base_url.rstrip("/")
        self._token = token
        self._token_path = token_path
        self.timeout = timeout
        self.retries = max(0, retries)
        self.backoff = backoff
        self._client = httpx.Client(
            base_url=self.base_url,
            timeout=timeout,
            transport=transport,
            follow_redirects=False,
        )

    # ------------------------------------------------------------------ basics
    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "XUIClient":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def _auth_token(self) -> str:
        if self._token:
            return self._token
        if self._token_path:
            self._token = load_token(self._token_path)
            return self._token
        raise XUIError("no X-UI token configured", kind="token")

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._auth_token()}",
            "Accept": "application/json",
            "User-Agent": "CloudflarePicker-Admin/0.1",
        }

    def _scrub(self, text: str) -> str:
        token = self._token or ""
        if token:
            text = text.replace(token, "<redacted>")
        return text[:300]

    def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
    ) -> Any:
        last_error: Exception | None = None
        attempts = self.retries + 1 if method in {"GET", "HEAD"} else 1
        for attempt in range(1, attempts + 1):
            try:
                response = self._client.request(
                    method,
                    path,
                    headers=self._headers(),
                    json=json_body,
                    params=params,
                )
            except httpx.TimeoutException:
                last_error = XUIError("X-UI request timed out", kind="timeout")
            except httpx.TransportError as exc:
                last_error = XUIError(
                    f"X-UI transport error: {type(exc).__name__}", kind="network"
                )
            else:
                if response.status_code in {401, 403}:
                    raise XUIError("X-UI rejected the token", status=response.status_code, kind="auth")
                if response.status_code >= 500 and attempt < attempts:
                    last_error = XUIError(
                        "X-UI server error", status=response.status_code, kind="server"
                    )
                elif response.status_code >= 400:
                    raise XUIError(
                        f"X-UI HTTP {response.status_code}: {self._scrub(response.text)}",
                        status=response.status_code,
                        kind="http",
                    )
                else:
                    try:
                        payload = response.json()
                    except ValueError:
                        raise XUIError("X-UI returned non-JSON", kind="format") from None
                    if isinstance(payload, dict) and payload.get("success") is False:
                        raise XUIError(
                            f"X-UI error: {self._scrub(str(payload.get('msg')))}", kind="api"
                        )
                    return payload.get("obj") if isinstance(payload, dict) and "obj" in payload else payload
            if attempt < attempts:
                time.sleep(self.backoff * attempt)
        raise last_error or XUIError("X-UI request failed")

    # --------------------------------------------------------------- read only
    def health(self) -> dict[str, Any]:
        inbounds = self.list_inbounds()
        return {"ok": True, "inbounds": len(inbounds)}

    def list_inbounds(self) -> list[dict[str, Any]]:
        payload = self._request("GET", "/panel/api/inbounds/list")
        if isinstance(payload, list):
            return payload
        if isinstance(payload, dict) and isinstance(payload.get("inbounds"), list):
            return payload["inbounds"]
        return []

    def find_client(self, email: str) -> dict[str, Any] | None:
        for inbound in self.list_inbounds():
            settings = inbound.get("settings")
            if isinstance(settings, str):
                try:
                    settings = json.loads(settings)
                except ValueError:
                    continue
            for client in (settings or {}).get("clients", []):
                if client.get("email") == email:
                    return {
                        "inbound_id": inbound.get("id"),
                        "client": client,
                        "protocol": inbound.get("protocol"),
                        "port": inbound.get("port"),
                    }
        return None

    def client_ips(self, email: str) -> list[str]:
        """Observed source addresses of one client.

        3.x-ui exposes them only in bulk (``GET /panel/api/server/clientIps``);
        ``/panel/api/clients/ips/{email}`` returns 404 on 3.11.0 (verified
        during discovery), so the per-client view is filtered locally.
        """
        payload = self.server_client_ips()
        rows = payload if isinstance(payload, list) else []
        if isinstance(payload, dict):
            for key in ("ips", "clientIps", "list"):
                if isinstance(payload.get(key), list):
                    rows = payload[key]
                    break
        found: list[str] = []
        for row in rows:
            if not isinstance(row, dict) or row.get("clientEmail") != email:
                continue
            for entry in row.get("ips") or []:
                if isinstance(entry, dict):
                    if entry.get("ip"):
                        found.append(str(entry["ip"]))
                else:
                    found.append(str(entry))
        return found

    def server_client_ips(self) -> Any:
        """``[{"id", "clientEmail", "ips": [{"ip", "timestamp"}]}]`` on 3.11.0."""
        return self._request("GET", "/panel/api/server/clientIps")

    # ------------------------------------------------------------------- write
    def add_client(
        self,
        *,
        email: str,
        uuid: str,
        inbound_ids: list[int],
        limit_ip: int = 0,
    ) -> dict[str, Any]:
        """Add one client to the given inbounds (used only on explicit approval)."""
        client = {
            "email": email,
            "id": uuid,
            "flow": "",
            "limitIp": int(limit_ip),
            "totalGB": 0,
            "expiryTime": 0,
            "enable": True,
            "tgId": "",
            "subId": "",
            "comment": "cf-auto-picker",
        }
        existing = self.find_client(email)
        if existing:
            return {"created": False, "existing": existing["inbound_id"]}
        try:
            self._request(
                "POST",
                "/panel/api/clients/add",
                json_body={"client": client, "inboundIds": inbound_ids},
            )
        except XUIError as exc:
            if exc.status not in {404, 405}:
                raise
            for inbound_id in inbound_ids:
                self._request(
                    "POST",
                    f"/panel/api/inbounds/addClient",
                    json_body={
                        "id": inbound_id,
                        "settings": json.dumps({"clients": [client]}),
                    },
                )
        return {"created": True, "inbounds": inbound_ids}

    def delete_client(self, email: str, inbound_id: int) -> dict[str, Any]:
        existing = self.find_client(email)
        if not existing:
            return {"deleted": False, "reason": "not_found"}
        client_id = existing["client"].get("id") or existing["client"].get("password")
        self._request(
            "POST",
            f"/panel/api/inbounds/{inbound_id}/delClient/{client_id}",
        )
        return {"deleted": True}

    def update_client(self, email: str, changes: dict[str, Any]) -> dict[str, Any]:
        existing = self.find_client(email)
        if not existing:
            raise XUIError("client not found", kind="not_found")
        client = {**existing["client"], **changes}
        self._request(
            "POST",
            f"/panel/api/inbounds/{existing['inbound_id']}/updateClient/{client.get('id')}",
            json_body={"id": existing["inbound_id"], "settings": json.dumps({"clients": [client]})},
        )
        return {"updated": True}


def probe(base_url: str, token_path: Path, timeout: float = 5.0) -> XUIResult:
    """Read-only readiness check used by the admin dashboard."""
    try:
        with XUIClient(base_url, token_path=token_path, timeout=timeout, retries=0) as client:
            data = client.health()
        return XUIResult(ok=True, data=data)
    except XUIError as exc:
        return XUIResult(ok=False, error=str(exc))
