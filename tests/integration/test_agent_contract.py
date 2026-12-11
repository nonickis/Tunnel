"""REAL agent HTTP contract, including over a REAL SSH tunnel.

The agent is the actual ``agent.app.create_server`` implementation started on
loopback.  3x-ui and Auto-Picker are **SIMULATED** HTTP fixtures
(``tests.integration.upstreams``); nothing here contacts production services and
no public port is opened.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

paramiko = pytest.importorskip("paramiko")

from agent.app import create_server
from agent.backups import BackupManager
from agent.config import AgentConfig
from agent.security import new_token
from cfpicker.servers.agent_client import (
    AgentAPIError,
    AgentClient,
    HTTPAgentTransport,
    client_for_connection,
)
from cfpicker.servers.credentials import SSHCredentials
from cfpicker.servers.ssh import (
    KnownHostsStore,
    ParamikoSSHTransport,
    SSHConfig,
    SSHConnection,
    SSHOptions,
)

from .ssh_server import SSHTestServer, free_port, generate_host_key
from .upstreams import SimulatedUpstream, autopicker_routes, xui_inbound_payload

XUI_TOKEN = "xui-test-token"
AP_TOKEN = "autopicker-test-token"


@pytest.fixture(scope="module")
def host_key():
    return generate_host_key()


@pytest.fixture
def xui_panel(tmp_path):
    fixture = SimulatedUpstream(
        {"/panel/api/inbounds/list": (200, xui_inbound_payload())},
        required_header=("Authorization", f"Bearer {XUI_TOKEN}"),
    ).start()
    try:
        yield fixture
    finally:
        fixture.close()


@pytest.fixture
def autopicker(tmp_path):
    fixture = SimulatedUpstream(
        autopicker_routes(), required_header=("X-Admin-Token", AP_TOKEN)
    ).start()
    try:
        yield fixture
    finally:
        fixture.close()


class AgentRuntime:
    def __init__(
        self,
        tmp_path: Path,
        *,
        xui_url: str,
        autopicker_url: str,
        server_id: str = "b" * 32,
    ) -> None:
        self.token = new_token()
        xui_token = tmp_path / "xui.token"
        xui_token.write_text(XUI_TOKEN + "\n")
        ap_token = tmp_path / "autopicker.token"
        ap_token.write_text(AP_TOKEN + "\n")
        self.config = AgentConfig(
            server_id=server_id,
            port=free_port(),
            data_dir=tmp_path / "data",
            backup_dir=tmp_path / "backups",
            config_path=tmp_path / "config" / "config.json",
            xui_base_url=xui_url,
            xui_token_file=xui_token,
            xui_timeout=2.0,
            autopicker_base_url=autopicker_url,
            autopicker_token_file=ap_token,
            autopicker_timeout=2.0,
        )
        self.config.set_token(self.token)
        self.server = create_server(self.config)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.config.port}"

    def start(self) -> "AgentRuntime":
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        deadline = time.time() + 5
        while time.time() < deadline:
            try:
                urllib.request.urlopen(self.url + "/health", timeout=0.3).read()
                return self
            except OSError:
                time.sleep(0.05)
        raise AssertionError("agent did not start")

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(3)

    def client(self, *, token: str | None = None, timeout: float = 3.0) -> AgentClient:
        return AgentClient(
            HTTPAgentTransport(self.url, token or self.token), timeout=timeout
        )


@pytest.fixture
def runtime(tmp_path, xui_panel, autopicker):
    item = AgentRuntime(
        tmp_path, xui_url=xui_panel.url, autopicker_url=autopicker.url
    ).start()
    try:
        yield item
    finally:
        item.close()


def raw_request(url: str, *, method: str = "GET", token: str | None = None):
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=3) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def test_bearer_token_is_required_and_a_wrong_token_is_refused(runtime):
    assert raw_request(runtime.url + "/health")[0] == 200
    status, body = raw_request(runtime.url + "/api/v1/system")
    assert status == 401 and "system" not in body
    status, _ = raw_request(runtime.url + "/api/v1/system", token="wrong-token")
    assert status == 401
    status, body = raw_request(runtime.url + "/api/v1/system", token=runtime.token)
    assert status == 200 and body["server_id"] == runtime.config.server_id

    with pytest.raises(AgentAPIError) as captured:
        runtime.client(token="wrong-token").system()
    assert captured.value.status == 401
    assert runtime.token not in str(captured.value)


def test_system_services_xui_and_autopicker_contract(runtime):
    client = runtime.client()
    started = time.monotonic()
    assert client.health()["status"] == "ok"
    system = client.system()
    assert system["system"]["hostname"]
    assert client.services()["services"] is not None

    status = client.xui_status()
    assert status["available"] is True
    assert status["version"].startswith("3.11")
    assert status["capabilities"]["supported"] is True
    inbounds = client.xui_inbounds()["inbounds"]
    assert inbounds[0]["network"] == "xhttp"
    clients = client.xui_clients()["clients"]
    assert clients[0]["uuid"].startswith("11111111")
    assert clients[1]["enabled"] is False

    ap_status = client.autopicker_status()
    assert ap_status["available"] is True
    assert ap_status["api_version"] == "1.4.0"
    snapshot = client.snapshot()
    assert snapshot["devices"][0]["xhttp_nodes"] == 1
    assert snapshot["pools"]["xhttp"][0]["ip"] == "198.51.100.10"
    assert snapshot["history"][0]["found"] == 3
    assert time.monotonic() - started < 10


def test_http_methods_are_limited_and_there_is_no_shell_endpoint(runtime):
    for path in ("/api/v1/system", "/api/v1/xui/status"):
        assert raw_request(runtime.url + path, method="PUT")[0] == 405
        assert raw_request(
            runtime.url + path, method="POST", token=runtime.token
        )[0] == 405
    for path in ("/api/v1/exec", "/api/v1/shell"):
        assert raw_request(runtime.url + path, token=runtime.token)[0] == 404
        assert raw_request(
            runtime.url + path, method="POST", token=runtime.token
        )[0] == 404
    # A sub-path of a known route family exists but is not executable.
    assert raw_request(
        runtime.url + "/api/v1/system/run", token=runtime.token
    )[0] == 405
    assert raw_request(
        runtime.url + "/api/v1/system/run", method="POST", token=runtime.token
    )[0] == 405


def test_oversized_request_body_is_rejected(runtime):
    request = urllib.request.Request(
        runtime.url + "/api/v1/backups",
        data=b'{"q":"' + b"x" * 200_000 + b'"}',
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {runtime.token}",
        },
        method="POST",
    )
    with pytest.raises(urllib.error.HTTPError) as captured:
        urllib.request.urlopen(request, timeout=3)
    assert captured.value.code == 413


def test_backup_manifest_checksum_and_restore_into_a_separate_directory(runtime, tmp_path):
    (runtime.config.data_dir / "state.json").write_text('{"clients": 2}\n')
    created = runtime.client().create_backup(["agent_data"])
    assert created["backup_id"].startswith("bkp_")
    archive = runtime.config.backup_root / f"{created['backup_id']}.tar.gz"
    assert archive.is_file()
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == created["sha256"]
    assert all(file["sha256"] for file in created["files"])

    # Restore into a separate, otherwise empty directory.
    (tmp_path / "restored-data").mkdir()
    (tmp_path / "restored-data" / "pre-restore.marker").write_text("keep\n")
    target = AgentConfig(
        server_id=runtime.config.server_id,
        data_dir=tmp_path / "restored-data",
        backup_dir=runtime.config.backup_root,
        config_path=tmp_path / "restored-config" / "config.json",
        token=runtime.config.token,
    )
    manager = BackupManager(target)
    manifest = manager.verify(created["backup_id"])
    assert manifest["sha256"] == created["sha256"]
    result = manager.restore(created["backup_id"], confirm=True)
    assert result["status"] == "restored"
    assert (tmp_path / "restored-data" / "state.json").read_text() == '{"clients": 2}\n'

    listing = runtime.client().backups()["backups"]
    assert any(item["backup_id"] == created["backup_id"] for item in listing)


def test_operation_log_records_backup_and_reports_status(runtime):
    (runtime.config.data_dir / "state.json").write_text("{}\n")
    runtime.client().create_backup(["agent_data"])
    operations = runtime.client().operations()["operations"]
    assert operations and operations[0]["operation_type"] == "backup"
    assert operations[0]["status"] == "succeeded"


def test_agent_surfaces_never_expose_the_bearer_token(runtime):
    client = runtime.client()
    payloads = [
        client.health(),
        client.system(),
        client.services(),
        client.xui_status(),
        client.xui_inbounds(),
        client.xui_clients(),
        client.autopicker_status(),
        client.snapshot(),
        client.backups(),
        client.operations(),
    ]
    blob = json.dumps(payloads, default=str)
    assert runtime.token not in blob
    assert XUI_TOKEN not in blob and AP_TOKEN not in blob
    assert "Traceback" not in blob


@pytest.fixture
def ssh_server(tmp_path, host_key):
    item = SSHTestServer(host_key, fs_root=tmp_path / "fs").start()
    try:
        yield item
    finally:
        item.stop()


def real_ssh_connection(server, tmp_path) -> SSHConnection:
    known = tmp_path / "known.json"
    connection = SSHConnection(
        SSHConfig(host="127.0.0.1", port=server.port, username="root", auth_method="password"),
        SSHCredentials(password="secret-password"),
        options=SSHOptions(known_hosts_path=known, connect_timeout=3.0),
        known_hosts=KnownHostsStore(known),
        transport=ParamikoSSHTransport(),
    )
    connection.connect(trust_new=True)
    return connection


def test_real_agent_contract_over_a_real_ssh_tunnel(runtime, ssh_server, tmp_path):
    connection = real_ssh_connection(ssh_server, tmp_path)
    client = client_for_connection(
        connection, runtime.token, port=runtime.config.port, timeout=4.0
    )
    try:
        started = time.monotonic()
        assert client.health()["status"] == "ok"
        assert client.system()["server_id"] == runtime.config.server_id
        assert client.xui_clients()["clients"][0]["uuid"]
        assert client.snapshot()["pools"]["ws"][0]["ip"] == "198.51.100.11"
        # The tunnel is reusable: each request opens and closes its own channel.
        for _ in range(3):
            assert client.services()["services"] is not None
        assert time.monotonic() - started < 15
        assert ssh_server.connections == 1
    finally:
        connection.disconnect()
    with pytest.raises(AgentAPIError):
        client.health()
