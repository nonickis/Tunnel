"""Local-first picker: results, pools, import, profiles, outbox, runner status."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from cfpicker.clients.connection import parse_inbound
from cfpicker.clients.importer import parse_uri
from cfpicker.clients.models import ClientProfile
from cfpicker.clients.store import ClientProfileStore
from cfpicker.local.connection_factory import LocalProfileError, LocalProfileService
from cfpicker.local.import_service import LocalPickerImportService, export_results
from cfpicker.local.outbox import OutboxQueue
from cfpicker.local.pools import LocalNodePool, LocalPickerStore, PoolError, PoolPolicy
from cfpicker.local.results import LocalPickerResult, ResultError
from cfpicker.local.runner import RunnerRequest, RunnerUnavailable, platform_audit, runner_for_platform

UUID = "11111111-1111-4111-8111-111111111111"
XHTTP_URI = (
    f"vless://{UUID}@origin.example:443?type=xhttp&security=tls&sni=s.example"
    "&path=%2Fx&host=cdn.example&fp=chrome#xhttp"
)
WS_URI = (
    f"vless://{UUID}@origin.example:2053?type=ws&security=tls&sni=s.example"
    "&path=%2Fws&host=cdn.example#ws"
)


def make_profile(root: Path, uri: str = XHTTP_URI):
    profiles = ClientProfileStore(root / "profiles")
    item = parse_uri(uri)
    return profiles.add(item), profiles


def perfect(ip: str = "104.16.1.2", transport: str = "xhttp", port: int = 443, **extra):
    row = {
        "ip": ip,
        "port": port,
        "transport": transport,
        "protocol": "vless",
        "e2e_ok": True,
        "mode": "strict",
        "http_code": 200,
        "trace_complete": True,
        "exit_ip": "9.9.9.9",
        "exit_ip_verified": True,
        "e2e_latency_ms": 120,
        "tls_latency_ms": 30,
        "colo": "FRA",
        "scanned_at": "2026-12-06T10:00:00+00:00",
    }
    row.update(extra)
    return row


def make_service(root: Path, uri: str = XHTTP_URI):
    profile, profiles = make_profile(root, uri)
    store = LocalPickerStore(root / "local")
    return profile, profiles, store, LocalPickerImportService(store, profiles)


def test_strict_pass_requires_actual_verdict(tmp_path: Path):
    profile, profiles, store, service = make_service(tmp_path)
    rows = [
        perfect("104.16.1.1"),
        perfect("104.16.1.2", e2e_ok=False),
        {k: v for k, v in perfect("104.16.1.3").items() if k != "e2e_ok"},
        perfect("104.16.1.4", mode="compat"),
        perfect("104.16.1.5", trace_complete=False),
        perfect("104.16.1.6", exit_ip_verified=False, exit_ip=None),
    ]
    report = service.import_json(rows, profile_id=profile.profile_id)
    assert report.counts.get("added") == 1
    assert report.counts.get("diagnostic") == 5
    assert [node.ip for node in store.pool(profile).nodes()] == ["104.16.1.1"]
    history = store.pool(profile).history()
    assert sum(1 for item in history if item["action"] == "result" and item["status"] == "failed") == 5


def test_result_e2e_ok_is_never_trusted():
    result = LocalPickerResult.from_dict(perfect(), profile_id="p", protocol="vless")
    assert result.e2e_ok is True
    claimed = LocalPickerResult.from_dict(
        perfect(mode="compat"), profile_id="p", protocol="vless"
    )
    assert claimed.e2e_ok is False
    assert any(item["kind"] == "e2e_claim_rejected" for item in claimed.diagnostics)


def test_missing_fields_and_bad_ip_are_typed_errors():
    with pytest.raises(ResultError) as missing:
        LocalPickerResult.from_dict({"ip": "1.2.3.4"}, profile_id="p")
    assert missing.value.kind == "missing_transport"
    with pytest.raises(ResultError) as bad:
        LocalPickerResult.from_dict(perfect(ip="999.1.1.1"), profile_id="p")
    assert bad.value.kind == "invalid_ip"


def test_pools_are_separated_by_transport_and_profile(tmp_path: Path):
    profile, profiles, store, service = make_service(tmp_path)
    ws_profile = profiles.add(parse_uri(WS_URI))
    service.import_json([perfect()], profile_id=profile.profile_id)
    service.import_json([perfect("104.16.1.2", "ws", 2053)], profile_id=ws_profile.profile_id)
    assert len(store.pool(profile).nodes()) == 1
    assert len(store.pool(ws_profile).nodes()) == 1
    assert len(store.pool_metadata()) == 2
    # The same IP on WS is a distinct node, not merged with XHTTP.
    assert store.pool(profile).nodes()[0].node_id != store.pool(ws_profile).nodes()[0].node_id


def test_import_rejects_other_profile_and_transport(tmp_path: Path):
    profile, profiles, store, service = make_service(tmp_path)
    ws_profile = profiles.add(parse_uri(WS_URI))
    report = service.import_json([perfect()], profile_id=ws_profile.profile_id)
    assert report.counts.get("rejected") == 1
    assert not store.pool(ws_profile).nodes()
    second = profiles.add(parse_uri(XHTTP_URI.replace("origin.example", "other.example")))
    report = service.import_json([perfect()], profile_id=profile.profile_id, profile=second)
    assert report.failures
    assert not store.pool(profile).nodes()


def test_result_from_another_profile_is_rejected(tmp_path: Path):
    profile, _, store, service = make_service(tmp_path)
    foreign = perfect(profile_id="another-profile-id")
    report = service.import_json([foreign], profile_id=profile.profile_id)
    assert report.counts.get("invalid") == 1
    assert report.failures[0]["kind"] == "profile_mismatch"
    assert not store.pool(profile).nodes()


def test_duplicate_import_updates_latency_and_keeps_one_node(tmp_path: Path):
    profile, profiles, store, service = make_service(tmp_path)
    service.import_json([perfect()], profile_id=profile.profile_id)
    first = store.pool(profile).nodes()[0]
    again = service.import_json([perfect(e2e_latency_ms=80)], profile_id=profile.profile_id)
    pool = store.pool(profile)
    assert len(pool.nodes()) == 1
    assert again.counts.get("duplicate") == 1
    assert pool.nodes()[0].e2e_latency_ms == 80
    assert pool.nodes()[0].node_id == first.node_id
    assert pool.nodes()[0].successes == 2


def test_quarantine_after_failures_and_recovery(tmp_path: Path):
    profile, profiles, store, service = make_service(tmp_path)
    service.import_json([perfect()], profile_id=profile.profile_id)
    pool = store.pool(profile)
    node = pool.nodes()[0]
    for _ in range(3):
        pool.record_failure(node.node_id, "timeout")
    assert pool.get(node.node_id).state == "quarantined"
    assert pool.best() is None
    assert pool.usable_nodes() == []
    report = service.import_json([perfect(e2e_latency_ms=90)], profile_id=profile.profile_id)
    assert report.counts.get("recovered") == 1
    pool = store.pool(profile)
    recovered = pool.get(node.node_id)
    assert recovered.state == "active"
    assert recovered.consecutive_failures == 0
    assert recovered.successes == 2
    assert recovered.last_success_at
    assert recovered.rating > 0
    actions = [item["action"] for item in pool.history()]
    assert "quarantined" in actions and "recovered" in actions


def test_exclude_is_sticky_until_manual_restore(tmp_path: Path):
    profile, _, store, service = make_service(tmp_path)
    service.import_json([perfect()], profile_id=profile.profile_id)
    pool = store.pool(profile)
    node = pool.nodes()[0]
    pool.exclude(node.node_id, "manual")
    assert pool.get(node.node_id).state == "excluded"
    pool.restore(node.node_id)
    assert pool.get(node.node_id).state == "active"


def test_ttl_expires_node_and_cleanup_removes_old_data(tmp_path: Path):
    profile, profiles, store, service = make_service(tmp_path)
    service.import_json([perfect()], profile_id=profile.profile_id)
    pool = store.pool(profile)
    node = pool.nodes()[0]
    future = datetime.now(timezone.utc) + timedelta(days=10)
    stats = store.prune(now=future)
    assert stats["expired_nodes"] == 1
    reopened = LocalNodePool(
        store=store, profile_id=profile.profile_id, protocol="vless", transport="xhttp", port=443
    )
    assert reopened.nodes() == []
    assert reopened.get(node.node_id).state == "expired"
    assert store.prune(now=future + timedelta(days=60))["removed_nodes"] >= 1


def test_corrupt_pool_and_partial_import(tmp_path: Path):
    profile, profiles, store, service = make_service(tmp_path)
    report = service.import_json(
        [perfect(), {"ip": "104.16.1.9"}, "not-an-object"], profile_id=profile.profile_id
    )
    assert report.counts.get("added") == 1
    assert report.counts.get("invalid") == 2
    path = store.pool(profile).path
    path.write_text("{broken", encoding="utf-8")
    with pytest.raises(PoolError):
        LocalNodePool(
            store=store,
            profile_id=profile.profile_id,
            protocol="vless",
            transport="xhttp",
            port=443,
        )


def test_unknown_fields_survive_import_and_pool(tmp_path: Path):
    profile, _, store, service = make_service(tmp_path)
    service.import_json(
        [perfect(vendor={"x": 1}, attempt_history=[{"n": 1}])], profile_id=profile.profile_id
    )
    node = store.pool(profile).nodes()[0]
    assert node.extra["vendor"] == {"x": 1}


def test_supported_import_formats(tmp_path: Path):
    profile, profiles, store, service = make_service(tmp_path)
    report = service.import_json({"e2e": [perfect()]}, profile_id=profile.profile_id)
    assert report.counts.get("added") == 1
    workdir = tmp_path / "scan"
    workdir.mkdir()
    (workdir / "stage2.json").write_text(json.dumps([perfect("104.16.1.3")]), encoding="utf-8")
    report = service.import_scan_directory(workdir, profile_id=profile.profile_id)
    assert report.counts.get("added") == 1
    workdir2 = tmp_path / "scan2"
    workdir2.mkdir()
    (workdir2 / "report.json").write_text(
        json.dumps({"stage1": [], "tls": [], "e2e": [perfect("104.16.1.4")]}), encoding="utf-8"
    )
    assert service.import_scan_directory(workdir2, profile_id=profile.profile_id).counts.get("added") == 1
    assert service.import_json({"transports": {"xhttp": []}}, profile_id=profile.profile_id).failures[0]["kind"] == "insufficient_evidence"


def test_export_envelope_can_be_imported_on_another_device(tmp_path: Path):
    source_profile, source_profiles, _, source = make_service(tmp_path / "a")
    assert source.import_json([perfect()], profile_id=source_profile.profile_id).imported == 1
    result = LocalPickerResult.from_dict(perfect(), profile_id=source_profile.profile_id, protocol="vless")
    envelope = export_results([result], source_profile.profile_id)

    target_profiles = ClientProfileStore(tmp_path / "b" / "profiles")
    target_profile = target_profiles.save(
        ClientProfile.from_dict(source_profile.to_dict()),
        source_profiles.identity(source_profile.profile_id),
    )
    target_store = LocalPickerStore(tmp_path / "b" / "local")
    target = LocalPickerImportService(target_store, target_profiles)
    report = target.import_json(envelope, profile_id=target_profile.profile_id)
    assert report.counts.get("added") == 1


def test_local_pool_survives_profile_store_and_restart(tmp_path: Path):
    profile, profiles, store, service = make_service(tmp_path)
    service.import_json([perfect()], profile_id=profile.profile_id)
    profiles.delete(profile.profile_id)
    reopened = LocalPickerStore(tmp_path / "local")
    pool = LocalNodePool(
        store=reopened,
        profile_id=profile.profile_id,
        protocol="vless",
        transport="xhttp",
        port=443,
    )
    assert len(pool.nodes()) == 1
    assert reopened.pool_metadata()[0]["profile_id"] == profile.profile_id


def test_manifest_migration_from_old_schema(tmp_path: Path):
    root = tmp_path / "legacy"
    root.mkdir()
    (root / "manifest.json").write_text(
        json.dumps({"schema_version": 0, "note": "old"}), encoding="utf-8"
    )
    store = LocalPickerStore(root)
    document = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    assert document["schema_version"] >= 1
    assert document["note"] == "old"
    assert document["migrated_at"]
    assert (root / "pools").is_dir() and (root / "outbox").is_dir()


def test_backup_and_restore_local_data(tmp_path: Path):
    profile, _, store, service = make_service(tmp_path)
    service.import_json([perfect()], profile_id=profile.profile_id)
    backup = store.backup()
    restored_root = tmp_path / "restored"
    restored = LocalPickerStore(restored_root)
    assert restored.restore(backup) == 1
    pool = LocalNodePool(
        store=restored,
        profile_id=profile.profile_id,
        protocol="vless",
        transport="xhttp",
        port=443,
    )
    assert len(pool.nodes()) == 1
    assert pool.history()


def test_factory_preserves_connection_and_keeps_identity_separate(tmp_path: Path):
    profile, profiles, store, service = make_service(tmp_path)
    service.import_json([perfect()], profile_id=profile.profile_id)
    pool = store.pool(profile)
    node = pool.best()
    factory = LocalProfileService(store, profiles)
    local, identity = factory.build(profile.profile_id, node.node_id)
    assert identity.value == UUID
    assert UUID not in json.dumps(local.to_dict())
    assert local.address == "104.16.1.2"
    assert local.connection.params["path"] == profile.connection.params["path"]
    assert local.connection.params["sni"] == profile.connection.params["sni"]
    assert local.connection.transport == "xhttp"
    uri = factory.build_uri(profile.profile_id, node.node_id)
    assert "104.16.1.2" in uri and "sni=s.example" in uri
    handoff = factory.handoff(profile.profile_id, node.node_id)
    assert handoff["identity"]["value"] == UUID
    link = factory.chain_link(profile.profile_id, node.node_id, order=1)
    assert link["order"] == 1 and "identity" not in link


def test_factory_rejects_unsupported_connection(tmp_path: Path):
    profile, profiles, store, service = make_service(tmp_path)
    service.import_json([perfect()], profile_id=profile.profile_id)
    node = store.pool(profile).best()
    unsupported = profile.__class__.from_dict(profile.to_dict())
    unsupported.profile_id = profile.profile_id
    unsupported.connection = parse_inbound(
        {
            "protocol": "vless",
            "port": 443,
            "settings": json.dumps({"clients": [{"id": UUID}]}),
            "streamSettings": json.dumps(
                {
                    "network": "xhttp",
                    "security": "tls",
                    "xhttpSettings": {"path": "/x", "downloadSettings": {"address": "x"}},
                }
            ),
        }
    )
    profiles.save(unsupported, None)
    factory = LocalProfileService(store, profiles)
    with pytest.raises(LocalProfileError) as exc:
        factory.build_uri(unsupported.profile_id, node.node_id)
    assert exc.value.kind == "unsupported_connection"


def test_outbox_is_durable_idempotent_and_per_server(tmp_path: Path):
    _, _, store, _ = make_service(tmp_path)
    result = LocalPickerResult.from_dict(perfect(), profile_id="p", protocol="vless")
    queue = OutboxQueue(store, "server-a")
    entry = queue.enqueue(result)
    assert entry.state == "LOCAL_ONLY"
    assert queue.enqueue(result).entry_id == entry.entry_id
    other = OutboxQueue(store, "server-b")
    other_entry = other.enqueue(result, enabled=True)
    assert other_entry.state == "PENDING"
    assert queue.stats()["LOCAL_ONLY"] == 1
    reopened = OutboxQueue(store, "server-a")
    assert reopened.get(entry.entry_id).state == "LOCAL_ONLY"
    enabled = reopened.enable(entry.entry_id)
    assert enabled.state == "PENDING"
    reopened.mark_synced(entry.entry_id, {"accepted": 1})
    assert reopened.get(entry.entry_id).state == "SYNCED"
    failed = reopened.mark_failed(entry.entry_id, "HTTP 500", retryable=False)
    assert failed.state == "FAILED"
    assert failed.last_error == "HTTP 500"


def test_outbox_retry_backoff_and_exhaustion(tmp_path: Path):
    _, _, store, _ = make_service(tmp_path)
    result = LocalPickerResult.from_dict(perfect(), profile_id="p", protocol="vless")
    queue = OutboxQueue(store, "s")
    entry = queue.enqueue(result, enabled=True)
    first = queue.mark_failed(entry.entry_id, "timeout", retryable=True)
    assert first.state == "PENDING"
    assert first.attempts == 1
    assert first.next_attempt_at
    exhausted = queue.mark_failed(entry.entry_id, "timeout", retryable=True)
    while exhausted.state == "PENDING":
        exhausted = queue.mark_failed(entry.entry_id, "timeout", retryable=True)
    assert exhausted.state == "FAILED"
    assert queue.retry(entry.entry_id).state == "PENDING"


def test_factory_preserves_reality_parameters(tmp_path: Path):
    reality = (
        f"vless://{UUID}@origin.example:2053?type=ws&security=reality&sni=r.example"
        "&pbk=reality-public&sid=0123&spx=%2F&fp=chrome&spx=%2F&path=%2Fr&host=cdn.example#r"
    )
    profiles = ClientProfileStore(tmp_path / "profiles")
    profile = profiles.add(parse_uri(reality))
    store = LocalPickerStore(tmp_path / "local")
    service = LocalPickerImportService(store, profiles)
    service.import_json([perfect("104.16.2.2", "ws", 2053)], profile_id=profile.profile_id)
    node = store.pool(profile).best()
    local, identity = LocalProfileService(store, profiles).build(profile.profile_id, node.node_id)
    assert local.connection.security == "reality"
    assert local.connection.params["publicKey"] == "reality-public"
    assert local.connection.params["shortId"] == "0123"
    assert local.connection.params["sni"] == "r.example"
    assert local.connection.params["path"] == "/r"
    assert identity.value == UUID
    uri = LocalProfileService(store, profiles).build_uri(profile.profile_id, node.node_id)
    assert "security=reality" in uri and "pbk=reality-public" in uri


def test_trojan_profile_uses_its_own_identity(tmp_path: Path):
    trojan = (
        "trojan://secret-pass@origin.example:2053?type=ws&security=tls"
        "&sni=s.example&path=%2Ft#t"
    )
    profiles = ClientProfileStore(tmp_path / "profiles")
    profile = profiles.add(parse_uri(trojan))
    store = LocalPickerStore(tmp_path / "local")
    service = LocalPickerImportService(store, profiles)
    report = service.import_json(
        [perfect("104.16.3.3", "ws", 2053, protocol="trojan")],
        profile_id=profile.profile_id,
    )
    assert report.counts.get("added") == 1
    node = store.pool(profile).best()
    local, identity = LocalProfileService(store, profiles).build(profile.profile_id, node.node_id)
    assert local.protocol == "trojan"
    assert identity.kind == "password" and identity.value == "secret-pass"
    assert local.to_dict()["connection"]["protocol"] == "trojan"


def test_failed_outbox_results_can_be_imported(tmp_path: Path):
    profile, profiles, store, service = make_service(tmp_path)
    result = LocalPickerResult.from_dict(perfect(), profile_id=profile.profile_id, protocol="vless")
    queue = OutboxQueue(store, "server-x")
    entry = queue.enqueue(result, enabled=True)
    queue.mark_failed(entry.entry_id, "HTTP 500", retryable=False)
    report = service.import_outbox(queue, profile_id=profile.profile_id)
    assert report.counts.get("added") == 1
    assert len(store.pool(profile).nodes()) == 1


def test_runner_statuses_are_honest():
    audit = platform_audit()
    assert audit["android"]["foreground_service"] is False
    assert audit["android"]["xray_bundled"] is False
    windows = runner_for_platform("win32", xray_path="definitely-not-installed")
    status = windows.status()
    assert status.status in {"not_configured", "unsupported"}
    assert status.status != "available"
    android = runner_for_platform("android").status()
    assert android.status == "unsupported"
    unsupported = runner_for_platform("plan9").status()
    assert unsupported.status == "unsupported"
    with pytest.raises(RunnerUnavailable):
        windows.run(RunnerRequest(profile_id="p"))
