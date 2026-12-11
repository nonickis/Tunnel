"""Read-only Cloudflare Auto-Picker integration.

The adapter consumes the existing admin API (overview/users/nodes/scans) and
never mutates users, clients, pools or subscriptions.  Subscription URLs and
tokens are deliberately excluded from every normalised response.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any


class AutoPickerError(RuntimeError):
    def __init__(self, message: str, kind: str = "api") -> None:
        super().__init__(message)
        self.kind = kind


def _read_token(path: Path | None) -> str:
    if path is None:
        return ""
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise AutoPickerError("cannot read Auto-Picker token file", "token") from exc


#: the two admin contracts this adapter understands
#:
#: ``legacy``  — the original Auto-Picker build: ``/admin/api/overview``,
#:               ``/admin/api/users``, ``/admin/api/nodes``, ``/admin/api/scans``.
#: ``package`` — ``cf-auto-picker-server``: ``/api/admin/version``,
#:               ``/api/admin/devices``, ``.../{id}/pool``, ``.../{id}/history``.
CONTRACT_LEGACY = "legacy"
CONTRACT_PACKAGE = "package"

#: how many devices are described individually when a contract has no
#: aggregate pool/history route; each one is a separate bounded request
MAX_DETAIL_DEVICES = 50


class AutoPickerAdapter:
    def __init__(
        self,
        base_url: str,
        token_file: Path | None = None,
        *,
        token: str = "",
        timeout: float = 6.0,
        fetcher: Any = None,
    ) -> None:
        parsed = urllib.parse.urlparse(base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise AutoPickerError("invalid Auto-Picker base URL", "config")
        if parsed.scheme == "http" and parsed.hostname not in {"127.0.0.1", "::1", "localhost"}:
            raise AutoPickerError("plain HTTP Auto-Picker endpoint must be loopback", "config")
        self.base_url = base_url.rstrip("/")
        self.token_file = token_file
        self._token = token
        self.timeout = timeout
        self.fetcher = fetcher
        self._contract: str | None = None

    def _get(self, path: str, *, auth: bool = True) -> Any:
        if self.fetcher is not None:
            return self.fetcher(path, auth)
        headers = {"Accept": "application/json", "User-Agent": "cloudflare-picker-agent/1.1"}
        if auth:
            token = self._token or _read_token(self.token_file)
            if not token:
                raise AutoPickerError("Auto-Picker admin token is not configured", "token")
            headers["X-Admin-Token"] = token
        request = urllib.request.Request(self.base_url + path, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                data = response.read(4 * 1024 * 1024 + 1)
                if len(data) > 4 * 1024 * 1024:
                    raise AutoPickerError("Auto-Picker response is too large", "format")
                return json.loads(data.decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code in {401, 403}:
                raise AutoPickerError("Auto-Picker rejected the token", "auth") from None
            if exc.code == 404:
                raise AutoPickerError("Auto-Picker endpoint is unavailable", "not_found") from None
            raise AutoPickerError(f"Auto-Picker HTTP {exc.code}", "http") from None
        except (urllib.error.URLError, TimeoutError) as exc:
            raise AutoPickerError(
                f"Auto-Picker unavailable: {type(exc).__name__}", "network"
            ) from None
        except ValueError:
            raise AutoPickerError("Auto-Picker returned non-JSON", "format") from None

    def contract(self) -> str:
        """Which admin contract the server speaks.

        Probed once and cached.  Only a ``404`` on ``/api/admin/version`` means
        the older build; a ``401``/``403``/``429``/``503``/``5xx`` from that path
        proves the route exists, so it is a package build (possibly with the
        admin API disabled or the token rejected).

        A transport failure (no answer, unreadable token, non-JSON body) proves
        *nothing* about the protocol and is raised instead of being cached: an
        unreachable VPS must never be recorded as "legacy", or the next request
        would be sent to the wrong routes.
        """
        if self._contract is not None:
            return self._contract
        try:
            self._get("/api/admin/version")
        except AutoPickerError as exc:
            if exc.kind == "not_found":
                self._contract = CONTRACT_LEGACY
            elif exc.kind in {"auth", "http"}:
                self._contract = CONTRACT_PACKAGE
            else:
                raise
        else:
            self._contract = CONTRACT_PACKAGE
        return self._contract

    def version(self) -> dict[str, Any]:
        """Read the admin API version when the build exposes it.

        Older Auto-Picker builds have no version route; that is reported as
        ``compatible=None`` (unknown) rather than assumed supported.
        """
        path = "/api/admin/version" if self.contract() == CONTRACT_PACKAGE else "/admin/api/version"
        try:
            payload = self._get(path, auth=True)
        except AutoPickerError as exc:
            if exc.kind == "not_found":
                return {"version": "", "compatible": None, "error_kind": "not_found"}
            return {"version": "", "compatible": None, "error_kind": exc.kind}
        version = ""
        if isinstance(payload, dict):
            version = str(
                payload.get("server_version")
                or payload.get("version")
                or payload.get("api_version")
                or ""
            )
        return {"version": version, "compatible": None if not version else True, "error_kind": ""}

    def _package_overview(self) -> dict[str, Any]:
        """The package has no aggregate overview route; build the same shape."""
        listing = self._get("/api/admin/devices")
        devices = listing.get("devices", []) if isinstance(listing, dict) else []
        try:
            version_payload = self._get("/api/admin/version")
        except AutoPickerError:
            version_payload = {}
        if not isinstance(version_payload, dict):
            version_payload = {}
        return {
            "device_count": len(devices),
            "active_devices": sum(
                1 for item in devices if isinstance(item, dict) and item.get("active")
            ),
            "transports": version_payload.get("transports", []),
            "pool_size": version_payload.get("pool_size"),
            "environment": version_payload.get("environment"),
            "contract": CONTRACT_PACKAGE,
        }

    def status(self) -> dict[str, Any]:
        try:
            health = self._get("/health", auth=False)
            if self.contract() == CONTRACT_PACKAGE:
                overview = self._package_overview()
            else:
                overview = self._get("/admin/api/overview")
            api = self.version()
            return {
                "available": True,
                "health": health if isinstance(health, dict) else {},
                "overview": overview if isinstance(overview, dict) else {},
                "api_version": api.get("version") or "",
                "api_compatible": api.get("compatible"),
                "error": "",
            }
        except AutoPickerError as exc:
            return {
                "available": False,
                "health": {},
                "overview": {},
                "error": str(exc),
                "error_kind": exc.kind,
            }

    def _package_devices(self) -> list[dict[str, Any]]:
        """Device list of the package, in the adapter's normalised shape."""
        listing = self._get("/api/admin/devices")
        rows = listing.get("devices", []) if isinstance(listing, dict) else []
        result: list[dict[str, Any]] = []
        for row in rows[:MAX_DETAIL_DEVICES]:
            if not isinstance(row, dict):
                continue
            device_id = str(row.get("device_id") or "")
            counts = {"xhttp": 0, "ws": 0}
            detail: dict[str, Any] = {}
            if device_id:
                try:
                    detail = self._get(f"/api/admin/devices/{urllib.parse.quote(device_id)}")
                except AutoPickerError:
                    detail = {}
            if isinstance(detail, dict) and isinstance(detail.get("node_counts"), dict):
                for transport, value in detail["node_counts"].items():
                    counts[str(transport)] = int(value or 0)
            result.append(
                {
                    "device_id": device_id,
                    "label": str(row.get("label") or device_id),
                    "active": bool(row.get("active")),
                    "created_at": row.get("created_at") or "",
                    "last_seen_at": row.get("last_scan_at") or "",
                    "xhttp_nodes": counts.get("xhttp", 0),
                    "ws_nodes": counts.get("ws", 0),
                    "scan_count": int(row.get("node_count") or 0),
                }
            )
        return result

    def devices(self) -> list[dict[str, Any]]:
        if self.contract() == CONTRACT_PACKAGE:
            return self._package_devices()
        users_payload = self._get("/admin/api/users?limit=200")
        nodes_payload = self._get("/admin/api/nodes?limit=500")
        users = users_payload.get("users", []) if isinstance(users_payload, dict) else []
        nodes = nodes_payload.get("nodes", []) if isinstance(nodes_payload, dict) else []
        result = []
        for user in users:
            if not isinstance(user, dict):
                continue
            user_id = str(user.get("id") or "")
            owned = [node for node in nodes if isinstance(node, dict) and node.get("user_id") == user_id]
            active = [node for node in owned if node.get("status") == "active"]
            result.append(
                {
                    "device_id": user_id,
                    "label": str(user.get("display_name") or user_id),
                    "active": user.get("status") == "active",
                    "created_at": user.get("created_at") or "",
                    "last_seen_at": user.get("last_seen_at") or "",
                    "xhttp_nodes": sum(1 for node in active if node.get("transport") == "xhttp"),
                    "ws_nodes": sum(1 for node in active if node.get("transport") == "ws"),
                    "scan_count": int(user.get("scan_count") or 0),
                }
            )
        return result

    def _package_pools(self) -> dict[str, list[dict[str, Any]]]:
        """Per-device pools aggregated into the adapter's transport buckets."""
        pools: dict[str, list[dict[str, Any]]] = {"xhttp": [], "ws": []}
        listing = self._get("/api/admin/devices")
        rows = listing.get("devices", []) if isinstance(listing, dict) else []
        for row in rows[:MAX_DETAIL_DEVICES]:
            if not isinstance(row, dict) or not row.get("device_id"):
                continue
            device_id = str(row["device_id"])
            try:
                payload = self._get(
                    f"/api/admin/devices/{urllib.parse.quote(device_id)}/pool"
                )
            except AutoPickerError:
                continue
            group = payload.get("pool", {}) if isinstance(payload, dict) else {}
            if not isinstance(group, dict):
                continue
            for transport, nodes in group.items():
                if transport not in pools or not isinstance(nodes, list):
                    continue
                for node in nodes:
                    if not isinstance(node, dict):
                        continue
                    pools[transport].append(
                        {
                            "ip": str(node.get("ip") or ""),
                            "port": None,
                            "latency_ms": node.get("latency_ms"),
                            "colo": None,
                            "status": "active",
                            "last_checked_at": node.get("updated_at") or "",
                            "device_id": device_id,
                            "slot": node.get("slot"),
                        }
                    )
        return pools

    def pools(self) -> dict[str, list[dict[str, Any]]]:
        if self.contract() == CONTRACT_PACKAGE:
            return self._package_pools()
        payload = self._get("/admin/api/nodes?limit=500")
        nodes = payload.get("nodes", []) if isinstance(payload, dict) else []
        pools: dict[str, list[dict[str, Any]]] = {"xhttp": [], "ws": []}
        for node in nodes:
            if not isinstance(node, dict):
                continue
            transport = str(node.get("transport") or "")
            if transport not in pools:
                continue
            pools[transport].append(
                {
                    "ip": str(node.get("ip") or ""),
                    "port": node.get("port"),
                    "latency_ms": node.get("latency_ms"),
                    "colo": node.get("colo"),
                    "status": node.get("status") or "",
                    "last_checked_at": node.get("last_checked_at") or "",
                }
            )
        return pools

    def _package_history(self, limit: int = 100) -> list[dict[str, Any]]:
        """Scan history gathered per device, newest first overall."""
        result: list[dict[str, Any]] = []
        listing = self._get("/api/admin/devices")
        rows = listing.get("devices", []) if isinstance(listing, dict) else []
        for row in rows[:MAX_DETAIL_DEVICES]:
            if not isinstance(row, dict) or not row.get("device_id"):
                continue
            device_id = str(row["device_id"])
            try:
                payload = self._get(
                    f"/api/admin/devices/{urllib.parse.quote(device_id)}/history"
                    f"?limit={int(limit)}"
                )
            except AutoPickerError:
                continue
            entries = payload.get("entries", []) if isinstance(payload, dict) else []
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                result.append(
                    {
                        "scan_id": entry.get("id"),
                        "user_id": device_id,
                        "started_at": entry.get("scanned_at") or "",
                        "finished_at": entry.get("scanned_at") or "",
                        "tested": 1,
                        "found": int(entry.get("e2e_ok") or 0),
                        "uploaded": 1,
                        "transport": entry.get("transport") or "",
                        "ip": entry.get("ip") or "",
                    }
                )
        result.sort(key=lambda item: str(item.get("scan_id") or ""), reverse=True)
        return result[:limit]

    def history(self) -> list[dict[str, Any]]:
        if self.contract() == CONTRACT_PACKAGE:
            return self._package_history()
        payload = self._get("/admin/api/scans?limit=100")
        rows = payload.get("scans", []) if isinstance(payload, dict) else []
        result = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            result.append(
                {
                    "scan_id": row.get("id"),
                    "user_id": row.get("user_id"),
                    "started_at": row.get("started_at") or "",
                    "finished_at": row.get("finished_at") or "",
                    "tested": row.get("tested") or 0,
                    "found": row.get("found") or 0,
                    "uploaded": row.get("uploaded") or 0,
                }
            )
        return result

    def snapshot(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "available": True,
            "contract": self._contract,
            "status": self.status(),
            "devices": [],
            "pools": {"xhttp": [], "ws": []},
            "history": [],
            "error": "",
        }
        try:
            result["devices"] = self.devices()
            result["pools"] = self.pools()
        except AutoPickerError as exc:
            result.update(available=False, error=str(exc), error_kind=exc.kind)
        try:
            result["history"] = self.history()
        except AutoPickerError as exc:
            # Older Auto-Picker builds may not expose the read-only scans route.
            result["history_error"] = str(exc)
            result["history_error_kind"] = exc.kind
        return result


__all__ = ["AutoPickerAdapter", "AutoPickerError"]
