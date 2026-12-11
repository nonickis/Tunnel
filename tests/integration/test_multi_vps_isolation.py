"""Multi-VPS isolation: two server cards must stay completely independent.

These are isolated unit/integration tests over the real registry, repository,
credential store and onboarding orchestrator; the SSH system itself is faked.
The real two-node Linux run is documented in docs/LINUX_COMPATIBILITY.md.
"""

from __future__ import annotations

import json
import sys
import threading
from pathlib import Path

import pytest

from cfpicker.servers.agent_client import (
    AgentAPIError,
    agent_token_path,
    load_agent_token,
    save_agent_token,
)
from cfpicker.servers.credentials import SSHCredentials
from cfpicker.servers.errors import (
    DuplicateServerEndpoint,
    HostKeyChanged,
    ServerRegistryError,
)
from cfpicker.servers.models import endpoint_key, normalize_host
from cfpicker.servers.onboarding import OnboardingOrchestrator
from cfpicker.servers.onboarding_profiles import PROFILE_FULL
from cfpicker.servers.registry import ServerRegistry
from cfpicker.servers.service import ServerService
from cfpicker.servers.ssh import KnownHostsStore, MockSSHTransport, SSHFingerprint

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from test_server_onboarding import FakePorts  # noqa: E402

ID_A = "a" * 32
ID_B = "b" * 32


def make_service(tmp_path: Path) -> ServerService:
    return ServerService(ServerRegistry(tmp_path / "servers"))


def add_card(
    service: ServerService,
    name: str,
    host: str,
    port: int,
    password: str,
) -> object:
    return service.add(
        name, host, port, "root", "password", SSHCredentials(password=password)
    )


@pytest.fixture
def two_cards(tmp_path: Path):
    service = make_service(tmp_path)
    card_a = add_card(service, "VPS-A", "203.0.113.10", 22, "password-a")
    card_b = add_card(service, "VPS-B", "203.0.113.20", 22, "password-b")
    return service, card_a, card_b


def test_two_cards_have_distinct_identity_and_credentials(two_cards):
    service, card_a, card_b = two_cards
    assert card_a.server_id != card_b.server_id
    assert {record["server_id"] for record in service.list()} == {
        card_a.server_id,
        card_b.server_id,
    }
    credentials_a = service.registry.credentials.load(card_a.credential_ref)
    credentials_b = service.registry.credentials.load(card_b.credential_ref)
    assert credentials_a.password == "password-a"
    assert credentials_b.password == "password-b"
    # Editing one card never rewrites the other.
    service.update(card_a.server_id, {"name": "VPS-A renamed"}, SSHCredentials(password="rotated-a"))
    assert service.registry.credentials.load(card_b.credential_ref).password == "password-b"
    assert service.get(card_b.server_id).name == "VPS-B"


def test_agent_tokens_and_endpoints_are_per_server(two_cards):
    service, card_a, card_b = two_cards
    dir_a = service.registry.server_dir(card_a.server_id)
    dir_b = service.registry.server_dir(card_b.server_id)
    save_agent_token(dir_a, "cfa_token_a", endpoint="127.0.0.1:8765")
    save_agent_token(dir_b, "cfa_token_b", endpoint="127.0.0.1:9765")
    assert load_agent_token(dir_a)["token"] == "cfa_token_a"
    assert load_agent_token(dir_b)["token"] == "cfa_token_b"
    assert load_agent_token(dir_a)["endpoint"] != load_agent_token(dir_b)["endpoint"]


def test_rotating_b_token_leaves_a_untouched(two_cards):
    service, card_a, card_b = two_cards
    dir_a = service.registry.server_dir(card_a.server_id)
    dir_b = service.registry.server_dir(card_b.server_id)
    save_agent_token(dir_a, "cfa_token_a")
    save_agent_token(dir_b, "cfa_token_b")
    save_agent_token(dir_b, "cfa_token_b_rotated")
    assert load_agent_token(dir_a)["token"] == "cfa_token_a"
    assert load_agent_token(dir_b)["token"] == "cfa_token_b_rotated"


def test_repository_refuses_cross_server_data(two_cards):
    service, card_a, card_b = two_cards
    repo_a = service.repository(card_a.server_id)
    repo_a.put_document("agent_snapshot.json", {"server_id": card_a.server_id, "value": 1})
    with pytest.raises(ServerRegistryError):
        repo_a.put_document("agent_snapshot.json", {"server_id": card_b.server_id, "value": 2})
    assert repo_a.get_document("agent_snapshot.json", {})["value"] == 1
    assert service.repository(card_b.server_id).get_document("agent_snapshot.json", {}) == {}


def test_dashboard_documents_and_timestamps_do_not_mix(two_cards):
    service, card_a, card_b = two_cards
    repo_a = service.repository(card_a.server_id)
    repo_b = service.repository(card_b.server_id)
    repo_a.put_document(
        "agent_snapshot.json",
        {
            "server_id": card_a.server_id,
            "updated_at": "2026-12-05T10:00:00+00:00",
            "components": {"xui": {"status": "ok", "available": True}},
        },
    )
    repo_b.put_document(
        "agent_snapshot.json",
        {
            "server_id": card_b.server_id,
            "updated_at": "2026-12-05T11:00:00+00:00",
            "components": {"xui": {"status": "failed", "available": False}},
        },
    )
    snapshot_a = repo_a.get_document("agent_snapshot.json", {})
    snapshot_b = repo_b.get_document("agent_snapshot.json", {})
    assert snapshot_a["updated_at"] != snapshot_b["updated_at"]
    assert snapshot_a["components"]["xui"]["status"] == "ok"
    assert snapshot_b["components"]["xui"]["status"] == "failed"
    # Refreshing B's snapshot must not overwrite A's.
    repo_b.put_document(
        "agent_snapshot.json",
        {"server_id": card_b.server_id, "updated_at": "2026-12-05T12:00:00+00:00"},
    )
    assert repo_a.get_document("agent_snapshot.json", {})["updated_at"] == "2026-12-05T10:00:00+00:00"


def test_onboarding_history_is_per_server(two_cards):
    service, card_a, card_b = two_cards
    repo_a = service.repository(card_a.server_id)
    repo_b = service.repository(card_b.server_id)
    repo_a.put_document(
        "onboarding.json",
        {"server_id": card_a.server_id, "status": "success", "steps": [{"step_id": "auth", "status": "success"}]},
    )
    repo_b.put_document(
        "onboarding.json",
        {"server_id": card_b.server_id, "status": "failed", "steps": [{"step_id": "auth", "status": "failed"}]},
    )
    report_a = repo_a.get_document("onboarding.json", {})
    report_b = repo_b.get_document("onboarding.json", {})
    assert report_a["status"] == "success"
    assert report_b["status"] == "failed"
    assert repo_a.get_document("onboarding.json", {})["steps"][0]["status"] == "success"


def test_host_key_pins_are_per_server(two_cards):
    service, card_a, card_b = two_cards
    store_a = KnownHostsStore(service.registry.server_dir(card_a.server_id) / "known_hosts.json")
    store_b = KnownHostsStore(service.registry.server_dir(card_b.server_id) / "known_hosts.json")
    store_a.trust(
        SSHFingerprint(
            host="203.0.113.10", port=22, key_type="ssh-ed25519", fingerprint="SHA256:pinned-a"
        )
    )
    assert store_a.get("203.0.113.10", 22).fingerprint == "SHA256:pinned-a"
    assert store_b.get("203.0.113.10", 22) is None
    store_b.trust(
        SSHFingerprint(
            host="203.0.113.20", port=22, key_type="ssh-ed25519", fingerprint="SHA256:pinned-b"
        )
    )
    assert store_a.get("203.0.113.10", 22).fingerprint == "SHA256:pinned-a"
    assert store_b.get("203.0.113.20", 22).fingerprint == "SHA256:pinned-b"
    assert store_b.get("203.0.113.10", 22) is None


def test_active_pointer_switch_is_unambiguous_and_isolated(two_cards):
    service, card_a, card_b = two_cards
    service.set_active(card_a.server_id)
    assert service.active().server_id == card_a.server_id
    service.set_active(card_b.server_id)
    assert service.active().server_id == card_b.server_id
    assert service.get(card_a.server_id).name == "VPS-A"
    # The stored active pointer survives a new service instance.
    reopened = ServerService(ServerRegistry(service.registry.root))
    assert reopened.active().server_id == card_b.server_id
    assert {record["server_id"] for record in reopened.list()} == {
        card_a.server_id,
        card_b.server_id,
    }


def test_persistence_restores_cards_credentials_and_tokens(two_cards, tmp_path):
    service, card_a, card_b = two_cards
    dir_a = service.registry.server_dir(card_a.server_id)
    dir_b = service.registry.server_dir(card_b.server_id)
    save_agent_token(dir_a, "cfa_token_a", endpoint="127.0.0.1:8765")
    save_agent_token(dir_b, "cfa_token_b", endpoint="127.0.0.1:9765")
    service.set_active(card_a.server_id)
    ids_before = {record["server_id"] for record in service.list()}
    service.close()

    reopened = ServerService(ServerRegistry(tmp_path / "servers"))
    assert {record["server_id"] for record in reopened.list()} == ids_before
    assert reopened.active().server_id == card_a.server_id
    assert reopened.registry.credentials.load(card_a.credential_ref).password == "password-a"
    assert reopened.registry.credentials.load(card_b.credential_ref).password == "password-b"
    assert load_agent_token(reopened.registry.server_dir(card_a.server_id))["token"] == "cfa_token_a"
    assert load_agent_token(reopened.registry.server_dir(card_b.server_id))["token"] == "cfa_token_b"


def test_missing_token_on_b_does_not_affect_a(tmp_path):
    from cfpicker.servers.ssh import MockSSHTransport

    service = ServerService(
        ServerRegistry(tmp_path / "servers"), transport_factory=MockSSHTransport
    )
    card_a = add_card(service, "VPS-A", "203.0.113.10", 22, "secret")
    card_b = add_card(service, "VPS-B", "203.0.113.20", 22, "secret")
    save_agent_token(service.registry.server_dir(card_a.server_id), "cfa_token_a")
    service.connect(card_b.server_id, trust_new=True)
    with pytest.raises(AgentAPIError) as error:
        service.agent_client(card_b.server_id)
    assert error.value.kind == "credential"
    assert load_agent_token(service.registry.server_dir(card_a.server_id))["token"] == "cfa_token_a"


def test_listing_never_exposes_secrets(two_cards):
    service, card_a, card_b = two_cards
    save_agent_token(service.registry.server_dir(card_a.server_id), "cfa_secret_token_a")
    payload = json.dumps(service.list(), ensure_ascii=False)
    assert "password-a" not in payload
    assert "password-b" not in payload
    assert "cfa_secret_token_a" not in payload


def test_duplicate_endpoint_is_refused_and_writes_nothing(two_cards):
    service, card_a, card_b = two_cards
    repo_a = service.repository(card_a.server_id)
    repo_a.put_document("marker.json", {"keep": True})
    credentials_file = service.registry.credentials._path(card_a.credential_ref)
    before_credentials = credentials_file.read_bytes()
    record_file = service.registry.server_dir(card_a.server_id) / "server.json"
    before_record = record_file.read_bytes()
    index_before = (service.registry.root / "index.json").read_text(encoding="utf-8")

    with pytest.raises(DuplicateServerEndpoint) as error:
        add_card(service, "VPS-A again", "203.0.113.10", 22, "different-password")

    assert error.value.existing.server_id == card_a.server_id
    assert error.value.as_dict()["existing_server_id"] == card_a.server_id
    assert credentials_file.read_bytes() == before_credentials
    assert record_file.read_bytes() == before_record
    assert (service.registry.root / "index.json").read_text(encoding="utf-8") == index_before
    assert service.get(card_a.server_id).name == "VPS-A"
    assert len(service.list()) == 2
    marker = repo_a.get_document("marker.json", {})
    assert marker.get("keep") is True
    assert marker.get("server_id") == card_a.server_id
    assert service.registry.credentials.load(card_a.credential_ref).password == "password-a"


def test_duplicate_does_not_create_agent_token_or_overwrite_existing(two_cards):
    service, card_a, _card_b = two_cards
    token_a = agent_token_path(service.registry.server_dir(card_a.server_id))
    save_agent_token(service.registry.server_dir(card_a.server_id), "cfa_existing_token")
    before = token_a.read_bytes()
    with pytest.raises(DuplicateServerEndpoint):
        add_card(service, "dup", "203.0.113.10", 22, "other")
    assert token_a.read_bytes() == before
    assert load_agent_token(service.registry.server_dir(card_a.server_id))["token"] == "cfa_existing_token"


def test_explicit_separate_profile_is_independent(two_cards):
    service, card_a, _card_b = two_cards
    save_agent_token(service.registry.server_dir(card_a.server_id), "cfa_token_a")
    profile = service.add(
        "VPS-A profile 2",
        "203.0.113.10",
        22,
        "root",
        "password",
        SSHCredentials(password="password-profile-2"),
        allow_duplicate=True,
    )
    assert profile.server_id != card_a.server_id
    assert profile.credential_ref != card_a.credential_ref
    assert profile.metadata.get("duplicate_endpoint_profile") is True
    assert profile.metadata.get("endpoint_shared_with") == card_a.server_id
    assert service.registry.credentials.load(profile.credential_ref).password == "password-profile-2"
    assert service.registry.credentials.load(card_a.credential_ref).password == "password-a"
    assert load_agent_token(service.registry.server_dir(card_a.server_id))["token"] == "cfa_token_a"
    assert not agent_token_path(service.registry.server_dir(profile.server_id)).exists()
    assert len(service.list()) == 3


def test_different_port_is_a_different_endpoint(tmp_path):
    service = make_service(tmp_path)
    first = add_card(service, "A", "203.0.113.10", 22, "one")
    second = add_card(service, "A-alt", "203.0.113.10", 2222, "two")
    assert first.server_id != second.server_id
    assert len(service.list()) == 2


def test_different_hostname_is_a_different_endpoint(tmp_path):
    service = make_service(tmp_path)
    add_card(service, "A", "203.0.113.10", 22, "one")
    add_card(service, "B", "203.0.113.11", 22, "two")
    assert len(service.list()) == 2


@pytest.mark.parametrize(
    "first,second",
    [
        ("203.0.113.10", " 203.0.113.10 "),
        ("VPS.Example.COM.", "vps.example.com"),
        ("[::1]", "::1"),
        ("::ffff:203.0.113.10", "203.0.113.10"),
    ],
)
def test_endpoint_normalization(tmp_path, first, second):
    service = make_service(tmp_path)
    add_card(service, "first", first, 22, "one")
    with pytest.raises(DuplicateServerEndpoint):
        add_card(service, "second", second, 22, "two")
    assert len(service.list()) == 1


def test_normalization_helpers_are_pure_comparisons():
    assert normalize_host("Example.COM.") == "example.com"
    assert normalize_host("[2001:DB8::1]") == "2001:db8::1"
    assert normalize_host("::ffff:198.51.100.7") == "198.51.100.7"
    assert endpoint_key("[::1]", 22) == ("::1", 22)
    assert endpoint_key("host.example", 2222) != endpoint_key("host.example", 22)


def test_concurrent_add_of_one_endpoint_creates_exactly_one_card(tmp_path):
    service = make_service(tmp_path)
    barrier = threading.Barrier(6)
    results: list[object] = []
    errors: list[BaseException] = []
    lock = threading.Lock()

    def worker(index: int) -> None:
        barrier.wait()
        try:
            record = add_card(service, f"VPS-{index}", "203.0.113.10", 22, "pass")
        except BaseException as exc:  # noqa: BLE001 - collected for the assertion
            with lock:
                errors.append(exc)
        else:
            with lock:
                results.append(record)

    threads = [threading.Thread(target=worker, args=(index,)) for index in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)

    assert len(results) == 1
    assert len(errors) == 5
    assert all(isinstance(exc, DuplicateServerEndpoint) for exc in errors)
    assert len(service.list()) == 1
    assert service.registry.active_id() == results[0].server_id


def test_duplicate_detection_survives_service_restart(tmp_path):
    service = make_service(tmp_path)
    record = add_card(service, "VPS-A", "203.0.113.10", 22, "one")
    service.close()
    reopened = ServerService(ServerRegistry(tmp_path / "servers"))
    with pytest.raises(DuplicateServerEndpoint) as error:
        add_card(reopened, "VPS-A again", "203.0.113.10", 22, "two")
    assert error.value.existing.server_id == record.server_id
    assert len(reopened.list()) == 1


def test_shared_host_key_warns_but_never_merges(tmp_path):
    events: list[dict[str, object]] = []
    service = ServerService(
        ServerRegistry(tmp_path / "servers"),
        transport_factory=lambda: MockSSHTransport(host_key=b"same-machine-key"),
        emit=events.append,
    )
    card_a = add_card(service, "VPS-A", "203.0.113.10", 22, "secret")
    card_b = add_card(service, "VPS-B", "vps-b.example", 2222, "secret")
    save_agent_token(service.registry.server_dir(card_a.server_id), "cfa_token_a")
    save_agent_token(service.registry.server_dir(card_b.server_id), "cfa_token_b")
    service.connect(card_a.server_id, trust_new=True)
    service.connect(card_b.server_id, trust_new=True)

    peers = service.fingerprint_peers(card_b.server_id)
    assert [peer["server_id"] for peer in peers] == [card_a.server_id]
    shared = [event for event in events if event.get("event") == "server_fingerprint_shared"]
    assert shared and shared[-1]["server_id"] == card_b.server_id
    assert "same SSH host key" in str(shared[-1]["detail"])
    # Both cards and both tokens still exist untouched.
    assert len(service.list()) == 2
    assert load_agent_token(service.registry.server_dir(card_a.server_id))["token"] == "cfa_token_a"
    assert load_agent_token(service.registry.server_dir(card_b.server_id))["token"] == "cfa_token_b"


def test_changed_host_key_still_requires_confirmation(tmp_path):
    service = ServerService(
        ServerRegistry(tmp_path / "servers"),
        transport_factory=lambda: MockSSHTransport(host_key=b"key-one"),
    )
    card = add_card(service, "VPS-A", "203.0.113.10", 22, "secret")
    service.connect(card.server_id, trust_new=True)
    pinned = service.fingerprint(card.server_id)
    assert pinned

    rotated = ServerService(
        ServerRegistry(tmp_path / "servers"),
        transport_factory=lambda: MockSSHTransport(host_key=b"key-two"),
    )
    with pytest.raises(HostKeyChanged) as error:
        rotated.connect(card.server_id)
    assert error.value.expected == pinned
    assert error.value.actual != pinned
    # The old pin is unchanged after the refusal.
    pin_file = KnownHostsStore(rotated.registry.server_dir(card.server_id) / "known_hosts.json")
    assert pin_file.get("203.0.113.10", 22).fingerprint == pinned
    assert rotated.get(card.server_id).status == "host_key_changed"


def test_duplicate_error_contains_no_secret(two_cards):
    service, _card_a, _card_b = two_cards
    with pytest.raises(DuplicateServerEndpoint) as error:
        add_card(service, "dup", "203.0.113.10", 22, "super-secret-password")
    assert "super-secret-password" not in str(error.value)
    assert "password-a" not in str(error.value)
    assert "super-secret-password" not in json.dumps(service.list(), ensure_ascii=False)


def test_retry_on_b_does_not_touch_a(tmp_path):
    ports_a = FakePorts(server_id=ID_A, name="VPS-A", components={})
    ports_b = FakePorts(server_id=ID_B, name="VPS-B", components={})
    orchestrator_a = OnboardingOrchestrator(
        ID_A, ports=ports_a, state_path=tmp_path / "a.onboarding.json"
    )
    state_a = orchestrator_a.run(profile_id=PROFILE_FULL)
    assert state_a.status in {"success", "warning"}
    calls_a = dict(ports_a.calls)
    installs_a = dict(ports_a.installs)
    state_a_before = (tmp_path / "a.onboarding.json").read_bytes()

    orchestrator_b = OnboardingOrchestrator(
        ID_B, ports=ports_b, state_path=tmp_path / "b.onboarding.json"
    )
    orchestrator_b.run(profile_id=PROFILE_FULL)
    orchestrator_b.retry("agent_install")

    assert ports_a.calls == calls_a
    assert ports_a.installs == installs_a
    assert (tmp_path / "a.onboarding.json").read_bytes() == state_a_before
    state_b = json.loads((tmp_path / "b.onboarding.json").read_text(encoding="utf-8"))
    assert state_b["server_id"] == ID_B


def test_second_agent_install_on_same_server_is_refused(tmp_path, monkeypatch):
    import time as _time

    import cfpicker.servers.installer as installer_module
    from cfpicker.servers.errors import ServerBusy

    calls: list[str] = []

    def slow_install(self, *, force=False):  # noqa: ANN001
        calls.append(self.server_id)
        _time.sleep(0.6)
        return {
            "status": "running",
            "version": "1.1.0",
            "install_dir": "/opt/cloudflare-picker-agent",
            "service_name": "cloudflare-picker-agent",
            "health": {"status": "ok"},
        }

    monkeypatch.setattr(installer_module.AgentInstaller, "install", slow_install)
    service = ServerService(
        ServerRegistry(tmp_path / "servers"), transport_factory=MockSSHTransport
    )
    card = add_card(service, "VPS-A", "203.0.113.10", 22, "secret")
    service.connect(card.server_id, trust_new=True)

    results: dict[str, object] = {}

    def first() -> None:
        results["first"] = service.install_real_agent(card.server_id)

    thread = threading.Thread(target=first)
    thread.start()
    deadline = _time.time() + 5
    while not calls and _time.time() < deadline:
        _time.sleep(0.02)
    with pytest.raises(ServerBusy):
        service.install_real_agent(card.server_id)
    thread.join(10)
    assert results["first"]["status"] == "running"
    assert calls == [card.server_id]
    # The lock is released again for a later legitimate install.
    service.install_real_agent(card.server_id)
    assert len(calls) == 2
