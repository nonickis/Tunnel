"""Agent ownership: one physical host, one agent installation, one owner card."""

from __future__ import annotations

import hashlib
import json

import pytest

from cfpicker.servers.agent_client import agent_token_path, load_agent_token, save_agent_token
from cfpicker.servers.agent_package import build_agent_archive
from cfpicker.servers.credentials import SSHCredentials
from cfpicker.servers.errors import AgentOwnershipError
from cfpicker.servers.installer import CONFIG_PATH, AgentInstaller
from cfpicker.servers.onboarding_profiles import AGENT_COMPONENT
from cfpicker.servers.ownership import OWNER_PATH, AgentOwnership, parse_ownership
from cfpicker.servers.registry import ServerRegistry
from cfpicker.servers.service import ServerService
from cfpicker.servers.ssh import (
    KnownHostsStore,
    MockSSHTransport,
    SSHConfig,
    SSHConnection,
    SSHOptions,
)

OWNER_CMD = f"cat {OWNER_PATH}"


def archive() -> bytes:
    return build_agent_archive()


def transport(owner: dict | None = None) -> MockSSHTransport:
    data = archive()
    digest = hashlib.sha256(data).hexdigest()
    commands = {
        "cat /etc/os-release": (
            'ID=debian\nID_LIKE=debian\nVERSION_ID="12"\n'
            'VERSION_CODENAME=bookworm\nPRETTY_NAME="Debian 12"\n'
        ),
        "systemctl is-active cloudflare-picker-agent": "active\n",
        "systemctl --version": "systemd 252\n",
        "python3 --version": "Python 3.11.2\n",
        "uname -m": "aarch64\n",
        "df -Pk /": "900000\n",
        "sha256sum": f"{digest}  /tmp/archive\n",
        "curl -fsS --max-time 15 http://127.0.0.1:8765/health": '{"status":"ok","agent_version":"1.1.0"}\n',
        "curl -sS --max-time 30": '{"status":"ok"}\n200\n',
    }
    if owner is not None:
        commands[OWNER_CMD] = json.dumps(owner, indent=2) + "\n"
    return MockSSHTransport(
        commands=commands,
        exit_codes={"test -e /etc/cloudflare-picker-agent/config.json": 1},
    )


def connection(mock: MockSSHTransport, tmp_path) -> SSHConnection:
    conn = SSHConnection(
        SSHConfig(host="test.example", username="root", auth_method="password"),
        credentials=SSHCredentials(password="secret"),
        options=SSHOptions(known_hosts_path=tmp_path / "known.json"),
        known_hosts=KnownHostsStore(tmp_path / "known.json"),
        transport=mock,
    )
    conn.connect(trust_new=True)
    return conn


def installer(mock: MockSSHTransport, tmp_path, server_id: str, *, takeover: bool = False):
    return AgentInstaller(
        connection(mock, tmp_path),
        server_id=server_id,
        token="token-" + server_id[:4],
        archive=archive(),
        server_name="card-" + server_id[:4],
        takeover=takeover,
    )


def test_install_claims_host_and_records_owner(tmp_path):
    mock = transport()
    inst = installer(mock, tmp_path, "a" * 32)
    state = inst.install()
    assert state["ownership"]["server_id"] == "a" * 32
    written = json.loads(mock.uploads[OWNER_PATH].decode())
    assert written["server_id"] == "a" * 32
    assert written["service_name"] == "cloudflare-picker-agent"
    config = json.loads(mock.uploads[CONFIG_PATH].decode())
    assert config["server_id"] == "a" * 32
    assert "token" in config and "pbkdf2_sha256" in json.dumps(config)


def test_foreign_owner_is_refused_before_any_write(tmp_path):
    owner = AgentOwnership(server_id="a" * 32, server_name="VPS-A")
    mock = transport(owner.to_dict())
    inst = installer(mock, tmp_path, "b" * 32)
    with pytest.raises(AgentOwnershipError) as error:
        inst.install()
    assert error.value.owner.server_id == "a" * 32
    assert "VPS-A" in str(error.value)
    # No config, unit, archive or service command touched the host.
    assert CONFIG_PATH not in mock.uploads
    assert OWNER_PATH not in mock.uploads
    assert not any("systemctl restart" in command for command in mock.commands_run)
    assert not any("/tmp/cfp-agent-" in command for command in mock.commands_run)


def test_explicit_takeover_moves_ownership(tmp_path):
    owner = AgentOwnership(server_id="a" * 32, server_name="VPS-A")
    mock = transport(owner.to_dict())
    inst = installer(mock, tmp_path, "b" * 32, takeover=True)
    state = inst.install()
    assert state["ownership"]["server_id"] == "b" * 32
    assert json.loads(mock.uploads[OWNER_PATH].decode())["server_id"] == "b" * 32


def test_owner_can_reinstall_with_a_new_token(tmp_path):
    mock = transport()
    first = installer(mock, tmp_path, "a" * 32)
    first.install()
    owner = json.loads(mock.uploads[OWNER_PATH].decode())
    mock.commands[OWNER_CMD] = json.dumps(owner)
    config_before = mock.uploads[CONFIG_PATH]

    again = AgentInstaller(
        first.connection,
        server_id="a" * 32,
        token="rotated-token",
        archive=archive(),
    )
    state = again.install(force=True)
    assert state["ownership"]["server_id"] == "a" * 32
    assert mock.uploads[CONFIG_PATH] != config_before
    assert json.loads(mock.uploads[OWNER_PATH].decode())["server_id"] == "a" * 32


def test_uninstall_releases_the_host(tmp_path):
    mock = transport()
    inst = installer(mock, tmp_path, "a" * 32)
    inst.install()
    inst.uninstall(remove_data=True)
    assert any(OWNER_PATH in command for command in mock.commands_run)


def test_parse_ownership_is_tolerant_and_never_invents_an_owner():
    assert parse_ownership("") is None
    assert parse_ownership("broken") is None
    assert parse_ownership("[]") is None
    assert parse_ownership('{"server_id": ""}') is None
    owner = parse_ownership('{"server_id": "abc123", "port": "not-a-port"}')
    assert owner is not None and owner.port == 8765


def _two_cards(tmp_path):
    mock = transport()
    service = ServerService(
        ServerRegistry(tmp_path / "servers"), transport_factory=lambda: mock
    )
    card_a = service.add(
        "VPS-A",
        "203.0.113.10",
        22,
        "root",
        "private_key",
        SSHCredentials(private_key="key"),
    )
    card_b = service.add(
        "VPS-B",
        "203.0.113.10",
        22,
        "root",
        "private_key",
        SSHCredentials(private_key="key"),
        allow_duplicate=True,
    )
    service.connect(card_a.server_id, trust_new=True)
    service.connect(card_b.server_id, trust_new=True)
    return service, mock, card_a, card_b


def test_duplicate_profile_cannot_take_the_agent_and_keeps_no_token(tmp_path):
    service, mock, card_a, card_b = _two_cards(tmp_path)
    service.install_real_agent(card_a.server_id)
    owner = json.loads(mock.uploads[OWNER_PATH].decode())
    mock.commands[OWNER_CMD] = json.dumps(owner)
    config_for_a = mock.uploads[CONFIG_PATH]
    token_a = load_agent_token(service.registry.server_dir(card_a.server_id))["token"]

    with pytest.raises(AgentOwnershipError):
        service.install_real_agent(card_b.server_id)

    assert mock.uploads[CONFIG_PATH] == config_for_a
    assert load_agent_token(service.registry.server_dir(card_a.server_id))["token"] == token_a
    # A refused profile does not even get a local agent credential.
    assert not agent_token_path(service.registry.server_dir(card_b.server_id)).exists()
    ownership = service.agent_ownership(card_a.server_id)
    assert ownership and ownership["server_id"] == card_a.server_id
    assert service.agent_ownership(card_b.server_id)["server_id"] == card_a.server_id


def test_repair_of_owner_card_still_works(tmp_path):
    service, mock, card_a, card_b = _two_cards(tmp_path)
    service.install_real_agent(card_a.server_id)
    owner = json.loads(mock.uploads[OWNER_PATH].decode())
    mock.commands[OWNER_CMD] = json.dumps(owner)
    state = service.install_real_agent(card_a.server_id, force=True)
    assert state["ownership"]["server_id"] == card_a.server_id
    with pytest.raises(AgentOwnershipError):
        service.install_real_agent(card_b.server_id)


def test_token_rotation_does_not_change_ownership(tmp_path):
    service, mock, card_a, card_b = _two_cards(tmp_path)
    service.install_real_agent(card_a.server_id)
    owner = json.loads(mock.uploads[OWNER_PATH].decode())
    mock.commands[OWNER_CMD] = json.dumps(owner)
    save_agent_token(service.registry.server_dir(card_a.server_id), "rotated-owner-token")
    state = service.install_real_agent(card_a.server_id)
    assert state["ownership"]["server_id"] == card_a.server_id
    assert json.loads(mock.uploads[OWNER_PATH].decode())["server_id"] == card_a.server_id


def test_retry_of_second_profile_fails_without_touching_owner(tmp_path):
    service, mock, card_a, card_b = _two_cards(tmp_path)
    service.install_real_agent(card_a.server_id)
    owner = json.loads(mock.uploads[OWNER_PATH].decode())
    mock.commands[OWNER_CMD] = json.dumps(owner)
    config_for_a = mock.uploads[CONFIG_PATH]
    token_a = load_agent_token(service.registry.server_dir(card_a.server_id))["token"]

    orchestrator = service.onboarding_orchestrator(card_b.server_id)
    state = orchestrator.load()
    state.decisions[AGENT_COMPONENT] = "install"
    from cfpicker.servers.onboarding import STEP_IDS

    for step in state.steps:
        if STEP_IDS.index(step.step_id) < STEP_IDS.index("agent_install"):
            step.status = "success"
    state.status = "failed"
    orchestrator.save(state)

    service.retry_onboarding_step(card_b.server_id, "agent_install")

    retried = service.onboarding_state(card_b.server_id)
    step = next(item for item in retried["steps"] if item["step_id"] == "agent_install")
    assert step["status"] == "failed"
    assert "owned by another server card" in (step.get("message") or "")
    assert mock.uploads[CONFIG_PATH] == config_for_a
    assert load_agent_token(service.registry.server_dir(card_a.server_id))["token"] == token_a
    assert service.agent_ownership(card_a.server_id)["server_id"] == card_a.server_id


def test_ownership_survives_registry_reopen(tmp_path):
    service, mock, card_a, card_b = _two_cards(tmp_path)
    service.install_real_agent(card_a.server_id)
    owner = json.loads(mock.uploads[OWNER_PATH].decode())
    mock.commands[OWNER_CMD] = json.dumps(owner)
    root = service.registry.root
    service.close()

    reopened = ServerService(ServerRegistry(root), transport_factory=lambda: mock)
    reopened.connect(card_a.server_id, trust_new=True)
    reopened.connect(card_b.server_id, trust_new=True)
    assert reopened.agent_ownership(card_a.server_id)["server_id"] == card_a.server_id
    with pytest.raises(AgentOwnershipError):
        reopened.install_real_agent(card_b.server_id)


def test_two_different_hosts_have_independent_owners(tmp_path):
    mock_a = transport()
    mock_b = transport()
    service = ServerService(
        ServerRegistry(tmp_path / "servers"),
        transport_factory=lambda: mock_a,
    )
    a = service.add(
        "VPS-A", "203.0.113.10", 22, "root", "private_key", SSHCredentials(private_key="k")
    )
    b = service.add(
        "VPS-B", "203.0.113.11", 22, "root", "private_key", SSHCredentials(private_key="k")
    )
    service.connect(a.server_id, trust_new=True)
    service.install_real_agent(a.server_id)
    service.close()

    other = ServerService(
        ServerRegistry(tmp_path / "servers"),
        transport_factory=lambda: mock_b,
    )
    other.connect(b.server_id, trust_new=True)
    other.install_real_agent(b.server_id)
    assert json.loads(mock_a.uploads[OWNER_PATH].decode())["server_id"] == a.server_id
    assert json.loads(mock_b.uploads[OWNER_PATH].decode())["server_id"] == b.server_id
