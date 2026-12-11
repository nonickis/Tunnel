"""Loopback HTTP API for the Auto-Picker agent.

The server intentionally uses only the standard library so the systemd unit
does not depend on a virtualenv package install.  All endpoints are fixed; there
is no path parameter that reaches a shell and no arbitrary file endpoint.
"""

from __future__ import annotations

import json
import time
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from . import API_VERSION, __version__
from .autopicker import AutoPickerAdapter, AutoPickerError
from .backups import BackupError, BackupManager
from .config import AgentConfig
from .operations import AgentOperationLog
from .security import AuthManager
from .services import discover_services
from .system import health_payload, system_info
from .xui import XUIAdapter, XUIError

MAX_RESPONSE_BYTES = 4 * 1024 * 1024


class AgentServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, config: AgentConfig, *, started_at: float | None = None) -> None:
        config.validate()
        self.config = config
        self.started_at = started_at or time.monotonic()
        self.auth = AuthManager(config)
        self.backups = BackupManager(config)
        self.operations = AgentOperationLog(config.data_dir)
        self.xui = XUIAdapter(
            config.xui_base_url,
            config.xui_token_file,
            timeout=config.xui_timeout,
        )
        self.autopicker = AutoPickerAdapter(
            config.autopicker_base_url,
            config.autopicker_token_file,
            timeout=config.autopicker_timeout,
        )
        super().__init__((config.host, config.port), AgentHandler)

    def server_close(self) -> None:
        super().server_close()


class AgentHandler(BaseHTTPRequestHandler):
    server_version = f"CloudflarePickerAgent/{__version__}"
    sys_version = ""

    @property
    def app(self) -> AgentServer:
        return self.server  # type: ignore[return-value]

    def log_message(self, fmt: str, *args: Any) -> None:
        # Deliberately omit headers and bodies: they can contain bearer tokens.
        print(
            "%s - - [%s] %s"
            % (self.address_string(), self.log_date_time_string(), fmt % args),
            flush=True,
        )

    def _json(self, status: int, payload: dict[str, Any], headers: dict[str, str] | None = None) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(body) > MAX_RESPONSE_BYTES:
            body = json.dumps({"detail": "response too large"}).encode("utf-8")
            status = 500
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _body(self) -> dict[str, Any] | None:
        raw_length = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_length)
        except ValueError:
            self._json(400, {"detail": "invalid Content-Length"})
            return None
        if length < 0 or length > self.app.config.max_body_bytes:
            self._json(413, {"detail": "request body too large"})
            return None
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        try:
            value = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            self._json(400, {"detail": "invalid JSON body"})
            return None
        if not isinstance(value, dict):
            self._json(400, {"detail": "JSON body must be an object"})
            return None
        return value

    def _authorise(self) -> bool:
        ok, reason = self.app.auth.authenticate(self.headers, self.client_address[0])
        if ok:
            return True
        status = 429 if reason == "rate_limited" else 401
        headers = {"WWW-Authenticate": "Bearer"}
        if status == 429:
            headers["Retry-After"] = "60"
        self._json(status, {"detail": reason}, headers)
        return False

    def _route(self, method: str, path: str) -> tuple[int, dict[str, Any], dict[str, str]] | None:
        parts = [item for item in path.split("/") if item]
        if path == "/health" and method == "GET":
            return 200, health_payload(__version__, self.app.started_at), {}
        if path == "/api/v1/version" and method == "GET":
            return 200, {
                "agent_version": __version__,
                "api_version": API_VERSION,
                "server_id": self.app.config.server_id,
            }, {}
        if len(parts) < 2 or parts[0] != "api" or parts[1] != "v1":
            return 404, {"detail": "not found"}, {}
        if not self._authorise():
            return None
        endpoint = parts[2:]

        if endpoint == ["system"] and method == "GET":
            return 200, {"server_id": self.app.config.server_id, "system": system_info()}, {}
        if endpoint == ["services"] and method == "GET":
            return 200, {
                "server_id": self.app.config.server_id,
                "services": discover_services(),
            }, {}
        if endpoint == ["xui", "status"] and method == "GET":
            return 200, {"server_id": self.app.config.server_id, **self.app.xui.status()}, {}
        if endpoint == ["xui", "connections"] and method == "GET":
            try:
                rows = self.app.xui.connections()
            except XUIError as exc:
                return 503, {"detail": str(exc), "error_kind": exc.kind}, {}
            return 200, {"server_id": self.app.config.server_id, "connections": rows}, {}
        if endpoint == ["xui", "capabilities"] and method == "GET":
            return 200, {"server_id": self.app.config.server_id, **self.app.xui.connection_capabilities()}, {}
        if endpoint == ["xui", "inbounds"] and method == "GET":
            try:
                rows = self.app.xui.inbounds()
            except XUIError as exc:
                return 503, {"detail": str(exc), "error_kind": exc.kind}, {}
            return 200, {"server_id": self.app.config.server_id, "inbounds": rows}, {}
        if endpoint == ["xui", "clients"] and method == "GET":
            try:
                rows = self.app.xui.clients()
            except XUIError as exc:
                return 503, {"detail": str(exc), "error_kind": exc.kind}, {}
            return 200, {"server_id": self.app.config.server_id, "clients": rows}, {}
        if endpoint == ["autopicker", "status"] and method == "GET":
            return 200, {"server_id": self.app.config.server_id, **self.app.autopicker.status()}, {}
        if endpoint == ["autopicker", "devices"] and method == "GET":
            try:
                rows = self.app.autopicker.devices()
            except AutoPickerError as exc:
                return 503, {"detail": str(exc), "error_kind": exc.kind}, {}
            return 200, {"server_id": self.app.config.server_id, "devices": rows}, {}
        if endpoint == ["autopicker", "pools"] and method == "GET":
            try:
                pools = self.app.autopicker.pools()
            except AutoPickerError as exc:
                return 503, {"detail": str(exc), "error_kind": exc.kind}, {}
            return 200, {"server_id": self.app.config.server_id, "pools": pools}, {}
        if endpoint == ["autopicker", "history"] and method == "GET":
            try:
                rows = self.app.autopicker.history()
            except AutoPickerError as exc:
                return 503, {"detail": str(exc), "error_kind": exc.kind}, {}
            return 200, {"server_id": self.app.config.server_id, "history": rows}, {}
        if endpoint == ["autopicker", "snapshot"] and method == "GET":
            return 200, {"server_id": self.app.config.server_id, **self.app.autopicker.snapshot()}, {}
        if endpoint == ["backups"] and method == "GET":
            return 200, {"server_id": self.app.config.server_id, "backups": self.app.backups.list()}, {}
        if endpoint == ["backups"] and method == "POST":
            body = self._body()
            if body is None:
                return None
            scopes = body.get("scopes")
            if scopes is not None and (
                not isinstance(scopes, list) or not all(isinstance(x, str) for x in scopes)
            ):
                return 400, {"detail": "scopes must be a list of strings"}, {}
            try:
                manifest = self.app.backups.create(scopes)
            except BackupError as exc:
                return 400, {"detail": str(exc), "error_kind": exc.kind}, {}
            self.app.operations.append("backup", "succeeded", manifest["backup_id"])
            return 201, manifest, {}
        if len(endpoint) == 3 and endpoint[0] == "backups" and endpoint[2] == "restore" and method == "POST":
            body = self._body()
            if body is None:
                return None
            try:
                result = self.app.backups.restore(
                    endpoint[1], confirm=body.get("confirm") is True
                )
            except BackupError as exc:
                status = 404 if exc.kind == "not_found" else 400
                return status, {"detail": str(exc), "error_kind": exc.kind}, {}
            self.app.operations.append("restore", "succeeded", endpoint[1])
            return 200, result, {}
        if endpoint == ["operations"] and method == "GET":
            return 200, {"operations": self.app.operations.list()}, {}
        if len(endpoint) == 2 and endpoint[0] == "operations" and method == "GET":
            item = self.app.operations.get(endpoint[1])
            if item is None:
                return 404, {"detail": "operation not found"}, {}
            return 200, item, {}
        if endpoint == ["auth", "rotate"] and method == "POST":
            token = self.app.auth.rotate()
            return 200, {"status": "rotated", "token": token, "warning": "shown once"}, {}
        if endpoint == ["auth", "revoke"] and method == "POST":
            self.app.auth.revoke()
            return 200, {"status": "revoked"}, {}
        if endpoint and endpoint[0] in {"system", "services", "xui", "autopicker", "backups", "operations", "auth"}:
            return 405, {"detail": "method not allowed"}, {"Allow": "GET, POST"}
        return 404, {"detail": "not found"}, {}

    def _handle(self, method: str) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        try:
            result = self._route(method, path)
        except Exception as exc:  # noqa: BLE001 - never leak a traceback/token
            self._json(500, {"detail": "internal error", "error": type(exc).__name__})
            return
        if result is None:
            return
        status, payload, headers = result
        self._json(status, payload, headers)

    def do_GET(self) -> None:  # noqa: N802
        self._handle("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._handle("POST")

    def do_PUT(self) -> None:  # noqa: N802
        self._json(405, {"detail": "method not allowed"}, {"Allow": "GET, POST"})

    def do_DELETE(self) -> None:  # noqa: N802
        self._json(405, {"detail": "method not allowed"}, {"Allow": "GET, POST"})


def create_server(config: AgentConfig) -> AgentServer:
    config.data_dir.mkdir(parents=True, exist_ok=True)
    config.backup_root.mkdir(parents=True, exist_ok=True)
    config.config_path.parent.mkdir(parents=True, exist_ok=True)
    return AgentServer(config)


__all__ = ["AgentHandler", "AgentServer", "create_server"]
