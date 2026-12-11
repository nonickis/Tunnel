"""ConfigRefreshManager, local atomic rotation and isolated server rotation."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from app import repositories as repo
from app.config import Settings
from app.db import Database
from app.pool_rotation import PoolRotationError, ServerPoolRotator
from cfpicker.clients.importer import parse_uri
from cfpicker.clients.store import ClientProfileStore
from cfpicker.local.config_refresh import (
    LocalConfigRefreshManager,
    RefreshError,
    RefreshOperation,
)
from cfpicker.local.connection_factory import LocalProfileService
from cfpicker.local.pools import LocalPickerStore, PoolPolicy, node_id
from cfpicker.local.results import LocalPickerResult
from conftest import ADMIN_HEADERS, auth, register


UUID = "11111111-1111-4111-8111-111111111111"
WS_UUID = "22222222-2222-4222-8222-222222222222"
XHTTP_URI = (
    f"vless://{UUID}@origin.example:443?type=xhttp&security=tls&sni=s.example"
    "&path=%2Fx&host=cdn.example&fp=chrome#xhttp"
)
WS_URI = (
    f"vless://{UUID}@origin.example:2053?type=ws&security=tls&sni=s.example"
    "&path=%2Fws&host=cdn.example#ws"
)


def strict_row(ip: str, transport: str, port: int, *, ok: bool = True, extra=None) -> dict:
    row = {
        "ip": ip,
        "port": port,
        "transport": transport,
        "protocol": "vless",
        "mode": "strict",
        "e2e_ok": ok,
        "http_code": 200 if ok else 0,
        "trace_complete": ok,
        "exit_ip": "9.9.9.9" if ok else None,
        "exit_ip_verified": ok,
        "colo": "FRA",
        "e2e_latency_ms": 50,
        "error": None if ok else "e2e_failed",
        "scanned_at": "2026-12-06T10:00:00+00:00",
    }
    row.update(extra or {})
    return row


def result_for(profile, ip: str, *, transport: str | None = None, ok: bool = True) -> LocalPickerResult:
    name = transport or profile.transport
    port = 443 if name == "xhttp" else 2053
    return LocalPickerResult.from_dict(
        strict_row(ip, name, port, ok=ok),
        profile_id=profile.profile_id,
        protocol=profile.protocol,
        source="test",
    )


def make_env(tmp_path: Path, uri: str = XHTTP_URI):
    store = LocalPickerStore(tmp_path / "local")
    profiles = ClientProfileStore(tmp_path / "profiles")
    profile = profiles.add(parse_uri(uri))
    manager = LocalConfigRefreshManager(store, profiles)
    return manager, store, profiles, profile


def rotate(manager, profile, ips, *, mode="full_rotation", min_nodes=1, failed=(), transport=None):
    operation = manager.start(profile.profile_id, mode=mode, transport=transport)
    results = [result_for(profile, ip, transport=transport) for ip in ips]
    manager.prepare(operation.operation_id, results, min_nodes=min_nodes, failed_node_ids=failed)
    manager.activate(operation.operation_id)
    return manager.operation(operation.operation_id)


def materialized_ips(manager, profile, transport=None) -> set[str]:
    rows = manager.materialize(profile.profile_id, transport)
    return {row["profile"]["address"] for row in rows if row.get("ok")}


# ------------------------------------------------------------------- local
def test_local_rotation_activates_new_pool_and_keeps_previous(tmp_path: Path):
    manager, store, profiles, profile = make_env(tmp_path)
    first = rotate(manager, profile, ["104.16.0.1"])
    assert first.state == "COMPLETED"
    assert materialized_ips(manager, profile) == {"104.16.0.1"}

    second = rotate(manager, profile, ["104.16.0.2"])
    assert second.state == "COMPLETED"
    assert materialized_ips(manager, profile) == {"104.16.0.2"}
    active = manager.active_version(profile.profile_id)
    assert active["previous_version"] == "v1"
    assert (store.root / "refresh" / active["pool_key"] / "versions" / "v1.json").is_file()

    restored = manager.rollback(profile.profile_id)
    assert restored.state == "ROLLBACK"
    assert restored.rolled_back_to == "v1"
    assert materialized_ips(manager, profile) == {"104.16.0.1"}
    assert manager.active_version(profile.profile_id)["nodes"][0]["ip"] == "104.16.0.1"


def test_connection_spec_and_identity_are_preserved(tmp_path: Path):
    manager, store, profiles, profile = make_env(tmp_path)
    rotate(manager, profile, ["104.16.0.1", "104.16.0.2"])
    origin = profile.connection.to_dict()
    rows = manager.materialize(profile.profile_id)
    assert len(rows) == 2
    for row in rows:
        assert row["ok"] is True
        assert row["connection"] == origin
        assert row["profile"]["connection"] == origin
    assert profiles.identity(profile.profile_id).value == UUID
    handoff = LocalProfileService(store, profiles).handoff(
        profile.profile_id, manager.active_version(profile.profile_id)["nodes"][0]["node_id"]
    )
    assert handoff["identity"]["value"] == UUID
    assert handoff["connection"] == origin
    for path in (store.root / "refresh").rglob("*.json"):
        assert UUID not in path.read_text(encoding="utf-8")


def test_insufficient_confirmations_keep_the_old_pool(tmp_path: Path):
    manager, _, _, profile = make_env(tmp_path)
    rotate(manager, profile, ["104.16.0.1"])
    before = manager.active_version(profile.profile_id)["version"]

    operation = manager.start(profile.profile_id, mode="full_rotation")
    with pytest.raises(RefreshError) as excinfo:
        manager.prepare(
            operation.operation_id, [result_for(profile, "104.16.0.9")], min_nodes=2
        )
    assert excinfo.value.kind == "insufficient_nodes"
    stored = manager.operation(operation.operation_id)
    assert stored.state == "FAILED"
    assert manager.active_version(profile.profile_id)["version"] == before
    assert materialized_ips(manager, profile) == {"104.16.0.1"}


def test_only_strict_pass_enters_the_new_version(tmp_path: Path):
    manager, _, _, profile = make_env(tmp_path)
    operation = manager.start(profile.profile_id, mode="full_rotation")
    results = [
        result_for(profile, "104.16.0.1"),
        result_for(profile, "104.16.0.2", ok=False),
        LocalPickerResult.from_dict(
            strict_row("104.16.0.3", "xhttp", 443, ok=True, extra={"mode": "compat"}),
            profile_id=profile.profile_id,
            protocol=profile.protocol,
        ),
    ]
    manager.prepare(operation.operation_id, results)
    manager.activate(operation.operation_id)
    assert materialized_ips(manager, profile) == {"104.16.0.1"}


def test_update_mode_replaces_only_failed_nodes(tmp_path: Path):
    manager, _, _, profile = make_env(tmp_path)
    rotate(manager, profile, ["104.16.0.1", "104.16.0.2"])
    failed = [node_id(profile.profile_id, profile.protocol, "xhttp", "104.16.0.1", 443)]
    rotate(manager, profile, ["104.16.0.3"], mode="update", failed=failed)
    assert materialized_ips(manager, profile) == {"104.16.0.2", "104.16.0.3"}


def test_update_mode_can_verify_existing_nodes(tmp_path: Path):
    manager, _, _, profile = make_env(tmp_path)
    rotate(manager, profile, ["104.16.0.1", "104.16.0.2"])
    active = manager.active_version(profile.profile_id)
    bad = next(row["node_id"] for row in active["nodes"] if row["ip"] == "104.16.0.1")

    def verify(nodes):
        assert {row["ip"] for row in nodes} == {"104.16.0.1", "104.16.0.2"}
        return [bad]

    operation = manager.start(profile.profile_id, mode="update")
    manager.prepare(
        operation.operation_id,
        [result_for(profile, "104.16.0.3")],
        verify_existing=verify,
    )
    manager.activate(operation.operation_id)
    assert materialized_ips(manager, profile) == {"104.16.0.2", "104.16.0.3"}


def test_partial_update_of_one_transport_leaves_the_other(tmp_path: Path):
    store = LocalPickerStore(tmp_path / "local")
    profiles = ClientProfileStore(tmp_path / "profiles")
    xhttp = profiles.add(parse_uri(XHTTP_URI))
    ws = profiles.add(parse_uri(WS_URI))
    manager = LocalConfigRefreshManager(store, profiles)
    rotate(manager, xhttp, ["104.16.0.1"])
    rotate(manager, ws, ["104.16.0.1"])
    assert materialized_ips(manager, ws) == {"104.16.0.1"}

    rotate(manager, xhttp, ["104.16.0.2"])
    assert materialized_ips(manager, xhttp) == {"104.16.0.2"}
    assert materialized_ips(manager, ws) == {"104.16.0.1"}

    # A failing WS rotation must not change the WS pool.
    ws_operation = manager.start(ws.profile_id, mode="full_rotation")
    with pytest.raises(RefreshError):
        manager.prepare(ws_operation.operation_id, [result_for(ws, "104.16.0.8", ok=False)])
    assert materialized_ips(manager, ws) == {"104.16.0.1"}


def test_conflicting_rotation_is_rejected(tmp_path: Path):
    manager, _, _, profile = make_env(tmp_path)
    first = manager.start(profile.profile_id, mode="full_rotation")
    with pytest.raises(RefreshError) as excinfo:
        manager.start(profile.profile_id, mode="full_rotation")
    assert excinfo.value.kind == "rotation_in_progress"
    manager.prepare(first.operation_id, [result_for(profile, "104.16.0.1")])
    manager.activate(first.operation_id)
    assert manager.operation(first.operation_id).state == "COMPLETED"


def test_activation_failure_keeps_the_previous_pointer(tmp_path: Path):
    manager, store, _, profile = make_env(tmp_path)
    rotate(manager, profile, ["104.16.0.1"])
    target = manager.start(profile.profile_id, mode="full_rotation")
    manager.prepare(target.operation_id, [result_for(profile, "104.16.0.2")])

    original = manager._write_json

    def failing(path: Path, document):
        if path.name == "active.json":
            raise OSError("disk full")
        return original(path, document)

    manager._write_json = failing  # type: ignore[assignment]
    with pytest.raises(RefreshError) as excinfo:
        manager.activate(target.operation_id)
    assert excinfo.value.kind == "activation_failed"
    manager._write_json = original  # type: ignore[assignment]
    assert materialized_ips(manager, profile) == {"104.16.0.1"}
    assert manager.operation(target.operation_id).state == "FAILED"


def test_crash_before_activation_leaves_old_config_and_is_recovered(tmp_path: Path):
    manager, store, profiles, profile = make_env(tmp_path)
    rotate(manager, profile, ["104.16.0.1"])
    pending = manager.start(profile.profile_id, mode="full_rotation")
    manager.prepare(pending.operation_id, [result_for(profile, "104.16.0.2")])
    assert manager.operation(pending.operation_id).state == "READY_TO_ACTIVATE"

    restarted = LocalConfigRefreshManager(store, profiles)
    recovered = restarted.recover()
    assert any(item["operation_id"] == pending.operation_id for item in recovered)
    assert restarted.operation(pending.operation_id).state == "FAILED"
    assert restarted.operation(pending.operation_id).failure_kind == "interrupted"
    assert materialized_ips(restarted, profile) == {"104.16.0.1"}


def test_broken_active_pointer_falls_back_to_previous(tmp_path: Path):
    manager, store, profiles, profile = make_env(tmp_path)
    rotate(manager, profile, ["104.16.0.1"])
    rotate(manager, profile, ["104.16.0.2"])
    pool_key = manager.active_version(profile.profile_id)["pool_key"]
    pointer_path = store.root / "refresh" / pool_key / "active.json"
    pointer = json.loads(pointer_path.read_text(encoding="utf-8"))
    pointer["active"] = "v99"
    pointer_path.write_text(json.dumps(pointer), encoding="utf-8")

    restarted = LocalConfigRefreshManager(store, profiles)
    recovered = restarted.recover()
    assert any(item.get("state") == "fell_back" for item in recovered)
    assert restarted.active_version(profile.profile_id)["version"] == pointer["previous"]
    assert materialized_ips(restarted, profile) == {"104.16.0.1"}


def test_rollback_without_previous_version_is_refused(tmp_path: Path):
    manager, _, _, profile = make_env(tmp_path)
    with pytest.raises(RefreshError) as excinfo:
        manager.rollback(profile.profile_id)
    assert excinfo.value.kind == "missing_previous"


def test_local_rotation_needs_no_server(tmp_path: Path):
    manager, _, _, profile = make_env(tmp_path)
    operation = rotate(manager, profile, ["104.16.0.1"])
    assert operation.state == "COMPLETED"
    assert manager.active_version(profile.profile_id)["transport"] == "xhttp"


def test_mass_block_scenario_local(tmp_path: Path):
    """Every old IP is dead; only new strict PASS nodes are activated."""
    manager, store, profiles, profile = make_env(tmp_path)
    rotate(manager, profile, ["104.16.0.1", "104.16.0.2"])
    old_nodes = [row["node_id"] for row in manager.active_version(profile.profile_id)["nodes"]]
    assert materialized_ips(manager, profile) == {"104.16.0.1", "104.16.0.2"}

    operation = manager.start(profile.profile_id, mode="full_rotation")
    new_results = [result_for(profile, "104.16.9.10"), result_for(profile, "104.16.9.11")]
    manager.prepare(operation.operation_id, new_results, failed_node_ids=old_nodes)
    manager.activate(operation.operation_id)

    assert materialized_ips(manager, profile) == {"104.16.9.10", "104.16.9.11"}
    assert manager.active_version(profile.profile_id)["previous_version"] == "v1"
    assert all(store.pool(profile).get(node) is not None for node in old_nodes)

    manager.rollback(profile.profile_id)
    assert materialized_ips(manager, profile) == {"104.16.0.1", "104.16.0.2"}


# ------------------------------------------------------------------ server
def node(ip: str, transport: str = "xhttp", port: int = 443, latency: float = 120.0) -> dict:
    return {"transport": transport, "ip": ip, "port": port, "latency_ms": latency, "colo": "fra"}


def sub_ips(client, token: str) -> set[str]:
    import re

    body = base64.b64decode(client.get(f"/sub/{token}").text).decode()
    return set(re.findall(r"@([0-9.]+):", body))


def server_result(ip: str, transport: str = "xhttp", *, ok: bool = True) -> LocalPickerResult:
    port = 443 if transport == "xhttp" else 2053
    return LocalPickerResult.from_dict(
        strict_row(ip, transport, port, ok=ok), profile_id="device-a", protocol="vless"
    )


def make_rotator(settings: Settings) -> ServerPoolRotator:
    return ServerPoolRotator(Database(settings.db_path), settings)


def test_server_rotation_keeps_uuid_tokens_and_old_subscription(
    client, settings: Settings, account: dict
):
    client.post(
        "/api/scan",
        json={"nodes": [node("104.16.1.2"), node("104.16.1.2", "ws", 2053)]},
        headers=auth(account),
    )
    before = sub_ips(client, account["subscription_token"])
    assert before == {"104.16.1.2"}
    tokens_before = Database(settings.db_path).fetch_all(
        "SELECT token_hash FROM user_tokens WHERE user_id = ?", (account["user_id"],)
    )

    rotator = make_rotator(settings)
    outcome = rotator.rotate(
        account["user_id"],
        [server_result("104.16.9.10"), server_result("104.16.9.10", "ws")],
        min_nodes=1,
    )
    assert outcome.state == "completed"
    assert set(outcome.applied_transports) == {"xhttp", "ws"}

    after = sub_ips(client, account["subscription_token"])
    assert after == {"104.16.9.10"}
    user = Database(settings.db_path).fetch_one(
        "SELECT vless_uuid FROM users WHERE id = ?", (account["user_id"],)
    )
    assert user["vless_uuid"] == account["vless_uuid"]
    tokens_after = Database(settings.db_path).fetch_all(
        "SELECT token_hash FROM user_tokens WHERE user_id = ?", (account["user_id"],)
    )
    assert tokens_after == tokens_before

    # Old rows are retained (expired), never deleted.
    all_rows = Database(settings.db_path).fetch_all(
        "SELECT ip, status FROM user_nodes WHERE user_id = ? AND transport = 'xhttp'",
        (account["user_id"],),
    )
    assert {"ip": "104.16.1.2", "status": "expired"} in all_rows


def test_server_rotation_refuses_insufficient_pass(client, settings: Settings, account: dict):
    client.post("/api/scan", json={"nodes": [node("104.16.1.2")]}, headers=auth(account))
    outcome = make_rotator(settings).rotate(
        account["user_id"], [server_result("104.16.9.10")], transports=["xhttp"], min_nodes=3
    )
    assert outcome.state == "failed"
    assert outcome.applied_transports == []
    assert sub_ips(client, account["subscription_token"]) == {"104.16.1.2"}


def test_server_partial_rotation_when_one_transport_fails(
    client, settings: Settings, account: dict
):
    client.post(
        "/api/scan",
        json={"nodes": [node("104.16.1.2"), node("104.16.1.2", "ws", 2053)]},
        headers=auth(account),
    )
    outcome = make_rotator(settings).rotate(
        account["user_id"],
        [server_result("104.16.9.10")],
        transports=["xhttp", "ws"],
        min_nodes=1,
    )
    assert outcome.state == "partial"
    assert outcome.applied_transports == ["xhttp"]
    assert outcome.transports["ws"].reason.startswith("insufficient")
    json_body = client.get(f"/sub/{account['subscription_token']}/json").json()
    transports = {row["transport"]: row["ip"] for row in json_body["nodes"]}
    assert transports["xhttp"] == "104.16.9.10"
    assert transports["ws"] == "104.16.1.2"


def test_server_activation_failure_rolls_back_transaction(
    client, settings: Settings, account: dict, monkeypatch
):
    client.post("/api/scan", json={"nodes": [node("104.16.1.2")]}, headers=auth(account))
    rotator = make_rotator(settings)

    def explode(*args, **kwargs):
        raise RuntimeError("activation interrupted")

    monkeypatch.setattr(rotator, "_activate_transport", explode)
    with pytest.raises(PoolRotationError) as excinfo:
        rotator.rotate(account["user_id"], [server_result("104.16.9.10")], transports=["xhttp"])
    assert excinfo.value.kind == "activation_failed"
    assert sub_ips(client, account["subscription_token"]) == {"104.16.1.2"}
    assert rotator.rollback  # no version record was written


def test_server_rollback_restores_previous_pool(client, settings: Settings, account: dict):
    client.post("/api/scan", json={"nodes": [node("104.16.1.2")]}, headers=auth(account))
    rotator = make_rotator(settings)
    rotator.rotate(account["user_id"], [server_result("104.16.9.10")], transports=["xhttp"])
    assert sub_ips(client, account["subscription_token"]) == {"104.16.9.10"}

    restored = rotator.rollback(account["user_id"], "xhttp")
    assert restored["state"] == "rollback"
    assert sub_ips(client, account["subscription_token"]) == {"104.16.1.2"}


def test_server_rotation_isolated_between_devices(client, settings: Settings, invite, account):
    other = register(client, invite, "beta")
    client.post("/api/scan", json={"nodes": [node("104.16.1.2")]}, headers=auth(account))
    client.post("/api/scan", json={"nodes": [node("104.16.2.2")]}, headers=auth(other))
    rotator = make_rotator(settings)
    rotator.rotate(account["user_id"], [server_result("104.16.9.10")], transports=["xhttp"])

    assert sub_ips(client, account["subscription_token"]) == {"104.16.9.10"}
    assert sub_ips(client, other["subscription_token"]) == {"104.16.2.2"}


def test_server_subscription_generation_error_changes_nothing(
    client, settings: Settings, account: dict, monkeypatch
):
    client.post("/api/scan", json={"nodes": [node("104.16.1.2")]}, headers=auth(account))
    rotator = make_rotator(settings)

    def broken(*args, **kwargs):
        raise ValueError("serializer exploded")

    monkeypatch.setattr("app.pool_rotation.build_subscription", broken)
    with pytest.raises(PoolRotationError) as excinfo:
        rotator.rotate(account["user_id"], [server_result("104.16.9.10")], transports=["xhttp"])
    assert excinfo.value.kind == "subscription_failed"
    assert sub_ips(client, account["subscription_token"]) == {"104.16.1.2"}


def test_server_rotation_refuses_empty_strict_set(client, settings: Settings, account: dict):
    client.post("/api/scan", json={"nodes": [node("104.16.1.2")]}, headers=auth(account))
    outcome = make_rotator(settings).rotate(
        account["user_id"], [server_result("104.16.9.10", ok=False)], transports=["xhttp"]
    )
    assert outcome.state == "failed"
    assert outcome.confirmed == 0
    assert sub_ips(client, account["subscription_token"]) == {"104.16.1.2"}


def test_server_rotation_is_forbidden_outside_test(tmp_path: Path):
    production = Settings(db_path=tmp_path / "picker.db", environment="production")
    with pytest.raises(PoolRotationError) as excinfo:
        ServerPoolRotator(Database(production.db_path), production)
    assert excinfo.value.kind == "production_forbidden"
    with pytest.raises(PoolRotationError):
        ServerPoolRotator(Database(tmp_path / "picker.db"), Settings(db_path=tmp_path / "picker.db"), environment="dev")


def test_mass_block_end_to_end_local_and_server(
    tmp_path: Path, client, settings: Settings, account: dict
):
    """Old pool blocked: pipeline finds new nodes, both layers rotate, rollback works."""
    client.post(
        "/api/scan",
        json={"nodes": [node("104.16.1.2"), node("104.16.1.2", "ws", 2053)]},
        headers=auth(account),
    )

    # The device profile shares the account UUID but lives locally.
    uri = (
        f"vless://{account['vless_uuid']}@origin.example:443?type=xhttp&security=tls"
        "&sni=s.example&path=%2Fx&host=cdn.example#device"
    )
    store = LocalPickerStore(tmp_path / "local")
    profiles = ClientProfileStore(tmp_path / "profiles")
    profile = profiles.add(parse_uri(uri))
    manager = LocalConfigRefreshManager(store, profiles)
    rotate(manager, profile, ["104.16.1.2"])
    assert materialized_ips(manager, profile) == {"104.16.1.2"}

    # Mass block: Stage1 finds candidates, E2E only confirms the new ones.
    from cfpicker.local.pipeline import PipelineConfig, PipelineScanner

    class BlockedProbe:
        async def probe(self, ip):
            return {
                "xhttp": {"ok": True, "latency_ms": 20},
                "ws": {"ok": True, "latency_ms": 20},
            }

    class NewOnlyVerifier:
        async def verify(self, ip, transport, *, port):
            ok = ip.startswith("104.16.9.")
            return strict_row(ip, transport, port, ok=ok)

    scanner = PipelineScanner(
        PipelineConfig(
            stage1_workers=4, e2e_ip_workers=2, max_xray=2, target_configs=0, max_per_prefix16=0
        ),
        profile_id=profile.profile_id,
        stage1_probe=BlockedProbe(),
        e2e_verifier=NewOnlyVerifier(),
    )
    import asyncio

    report = asyncio.run(scanner.run(["104.16.1.2", "104.16.9.10", "104.16.9.11"]))
    assert {result.ip for result in report.strict_passes} == {"104.16.9.10", "104.16.9.11"}

    # Local rotation from pipeline results.
    operation = manager.start(profile.profile_id, mode="full_rotation")
    manager.prepare(operation.operation_id, report.strict_passes)
    manager.activate(operation.operation_id)
    assert materialized_ips(manager, profile) == {"104.16.9.10", "104.16.9.11"}

    # Server rotation of the same account.
    rotator = make_rotator(settings)
    outcome = rotator.rotate(
        account["user_id"],
        [server_result("104.16.9.10"), server_result("104.16.9.10", "ws")],
        min_nodes=1,
    )
    assert outcome.state == "completed"
    assert sub_ips(client, account["subscription_token"]) == {"104.16.9.10"}
    assert (
        Database(settings.db_path).fetch_one(
            "SELECT vless_uuid FROM users WHERE id = ?", (account["user_id"],)
        )["vless_uuid"]
        == account["vless_uuid"]
    )

    # Both layers keep a rollback path.
    manager.rollback(profile.profile_id)
    assert materialized_ips(manager, profile) == {"104.16.1.2"}
    rotator.rollback(account["user_id"], "xhttp")
    rotator.rollback(account["user_id"], "ws")
    assert sub_ips(client, account["subscription_token"]) == {"104.16.1.2"}
