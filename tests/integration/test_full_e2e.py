"""Full acceptance scenario (№21.11.0) on a local Linux integration host.

REAL: ServerRegistry, SSH engine + host-key verification, installer, virtualenv,
agent process, agent HTTP API, dashboard refresh, backup/verify/restore.
SIMULATED: 3x-ui and Auto-Picker HTTP panels (``tests.integration.upstreams``).
STUBBED: systemctl/user/group/chown in the installer sandbox.

No production VPS, credentials or panel is contacted.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

paramiko = pytest.importorskip("paramiko")

from agent.backups import BackupManager
from agent.config import AgentConfig
from cfpicker.servers.agent_client import save_agent_token
from cfpicker.servers.agent_package import build_agent_archive
from cfpicker.servers.credentials import SSHCredentials
from cfpicker.servers.registry import ServerRegistry
from cfpicker.servers.service import ServerService
from cfpicker.servers.ssh import ParamikoSSHTransport, sha256_fingerprint

from .installer_sandbox import REQUIRES_LINUX, InstallerSandbox, isolated_ssh
from .ssh_server import generate_host_key
from .upstreams import SimulatedUpstream, autopicker_routes, xui_inbound_payload

pytestmark = REQUIRES_LINUX

TOKEN = "e2e-agent-token"
XUI_TOKEN = "e2e-xui-token"
AP_TOKEN = "e2e-autopicker-token"


@pytest.fixture(scope="module")
def host_key():
    return generate_host_key()


@pytest.fixture
def e2e(tmp_path, host_key):
    sandbox = InstallerSandbox(tmp_path / "sandbox").prepare()
    xui = SimulatedUpstream(
        {"/panel/api/inbounds/list": (200, xui_inbound_payload())},
        required_header=("Authorization", f"Bearer {XUI_TOKEN}"),
    ).start()
    ap = SimulatedUpstream(
        autopicker_routes(), required_header=("X-Admin-Token", AP_TOKEN)
    ).start()
    ssh = isolated_ssh(host_key, tmp_path / "fs", sandbox)
    (sandbox.config_dir).mkdir(parents=True, exist_ok=True)
    (sandbox.config_dir / "xui.token").write_text(XUI_TOKEN + "\n")
    (sandbox.config_dir / "autopicker.token").write_text(AP_TOKEN + "\n")
    try:
        yield {"sandbox": sandbox, "xui": xui, "ap": ap, "ssh": ssh, "tmp": tmp_path}
    finally:
        sandbox.close()
        xui.close()
        ap.close()
        ssh.stop()


def test_full_acceptance_scenario(e2e):
    sandbox: InstallerSandbox = e2e["sandbox"]
    ssh = e2e["ssh"]
    tmp_path: Path = e2e["tmp"]
    server_id = "d" * 32

    # A. Registry record for the test server.
    service = ServerService(
        ServerRegistry(tmp_path / "servers"),
        transport_factory=ParamikoSSHTransport,
    )
    record = service.add(
        "integration-vps",
        "127.0.0.1",
        ssh.port,
        "root",
        "password",
        SSHCredentials(password="secret-password"),
    )
    server_id = record.server_id

    # B + C. Real SSH connect with explicit host-key confirmation.
    info = service.connect(server_id, trust_new=True)
    assert info["connected"] is True
    assert service.fingerprint(server_id) == sha256_fingerprint(
        ssh.host_key.asbytes()
    )
    assert service.get(server_id).status == "online"

    # D + E. Real install over SSH; the stubbed service manager starts the agent.
    conn = service.connection(server_id)
    installer = sandbox.installer(
        conn, server_id=server_id, token=TOKEN, archive=build_agent_archive()
    )
    state = installer.install()
    assert state["status"] == "running"

    # F. Health through the real agent (via its real port), then point the
    # agent at the SIMULATED panels as a config change and restart it.
    def wire(doc: dict) -> None:
        doc["xui_base_url"] = e2e["xui"].url
        doc["autopicker_base_url"] = e2e["ap"].url
        doc["xui_timeout"] = 2
        doc["autopicker_timeout"] = 2

    sandbox.rewrite_config(wire)
    assert sandbox.config()["server_id"] == server_id

    save_agent_token(
        service.registry.server_dir(server_id),
        TOKEN,
        endpoint=f"127.0.0.1:{sandbox.port}",
    )
    assert service.agent_client(server_id).health()["status"] == "ok"

    # G-J. Dashboard: SSH + every component ONLINE, independently refreshed.
    dashboard = service.refresh_dashboard(server_id)
    states = {name: item["status"] for name, item in dashboard["components"].items()}
    assert states == {
        "agent": "ONLINE",
        "system": "ONLINE",
        "services": "ONLINE",
        "xui": "ONLINE",
        "autopicker": "ONLINE",
        "pools": "ONLINE",
        "history": "ONLINE",
    }
    assert dashboard["ssh"]["status"] == "ONLINE"
    assert dashboard["xui_clients"]["clients"][0]["uuid"].startswith("1111")
    assert dashboard["autopicker_pools"]["xhttp"][0]["ip"] == "198.51.100.10"
    old_clients = service.clients(server_id)
    assert old_clients

    # K. Pools and history persisted per server.
    repo = service.repository(server_id)
    assert repo.get_document("autopicker_history.json", [])[0]["found"] == 3

    # L + M. Backup through the agent, manifest and checksum verified on disk.
    (sandbox.data_dir / "state.json").write_text('{"clients": 2}\n')
    manifest = service.agent_backup(server_id, ["agent_data"])
    archive = sandbox.data_dir / "backups" / f"{manifest['backup_id']}.tar.gz"
    assert archive.is_file()
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == manifest["sha256"]

    # N. Restore into a separate test directory.
    restore_root = tmp_path / "restored"
    restore_root.mkdir()
    (restore_root / "marker.txt").write_text("keep\n")
    target = AgentConfig(
        server_id=server_id,
        data_dir=restore_root,
        backup_dir=sandbox.data_dir / "backups",
        config_path=tmp_path / "restored-config" / "config.json",
        token=sandbox.config()["token"],
    )
    restored = BackupManager(target).restore(manifest["backup_id"], confirm=True)
    assert restored["status"] == "restored"
    assert (restore_root / "state.json").read_text() == '{"clients": 2}\n'

    # O + P. One component disappears: it becomes STALE, old data is kept.
    xui_port = e2e["xui"].port
    e2e["xui"].close()
    stale = service.refresh_dashboard(server_id)
    assert stale["components"]["xui"]["status"] == "STALE"
    assert stale["components"]["xui"]["last_success_at"]
    assert stale["components"]["agent"]["status"] == "ONLINE"
    assert stale["components"]["system"]["status"] == "ONLINE"
    assert stale["components"]["pools"]["status"] == "ONLINE"
    assert service.clients(server_id) == old_clients

    # Q. Bring the component back on the same port: ONLINE again.
    e2e["xui"] = SimulatedUpstream(
        {"/panel/api/inbounds/list": (200, xui_inbound_payload())},
        required_header=("Authorization", f"Bearer {XUI_TOKEN}"),
        port=xui_port,
    ).start()
    recovered = service.refresh_dashboard(server_id)
    assert recovered["components"]["xui"]["status"] == "ONLINE"
    assert recovered["components"]["xui"]["safe_error_message"] == ""

    # R. Remove the test server and its local resources.
    e2e["xui"].close()
    assert service.registry.list_trash() == []
    service.disconnect(server_id)
    service.remove(server_id, allow_active=True)
    assert service.registry.list() == []
    assert not service.registry.server_dir(server_id).exists()
