"""Client profiles: model, serialisation, import, local storage, sync, server."""

from __future__ import annotations

import base64
import io
import json
import tarfile
import zipfile
from pathlib import Path

from conftest import auth

import pytest

from cfpicker.clients.connection import ConnectionSpec, UnsupportedConnection, parse_inbound
from cfpicker.clients.importer import (
    ProfileImporter,
    parse_json_document,
    parse_manual,
    parse_uri,
)
from cfpicker.clients.models import ClientIdentity, ProfileSource, profile_fingerprint
from cfpicker.clients.serializer import ProfileSerializer
from cfpicker.clients.store import ClientProfileStore
from cfpicker.clients.sync import apply_sync, mark_sync_state
from cfpicker.servers.agent_package import build_agent_archive, canonical_connection_module

UUID = "11111111-1111-4111-8111-111111111111"
UUID2 = "22222222-2222-4222-8222-222222222222"

VLESS_REALITY_XHTTP = (
    f"vless://{UUID}@1.2.3.4:443?type=xhttp&security=reality&sni=example.com"
    "&pbk=public-key&sid=0123&fp=chrome&spx=%2F&path=%2Fx&mode=auto"
    "&xPaddingBytes=100-1000&flow=xtls-rprx-vision#node"
)


def _connect(uri: str) -> ConnectionSpec:
    return parse_uri(uri).profile.connection


@pytest.mark.parametrize(
    "uri, protocol, transport, security, expected",
    [
        (
            f"vless://{UUID}@h:443?type=tcp&security=tls&sni=s.example&fp=chrome&alpn=h2#t",
            "vless", "tcp", "tls", {"sni": "s.example", "fingerprint": "chrome"},
        ),
        (
            f"vless://{UUID}@h:443?type=ws&security=tls&sni=s.example&host=cdn.example"
            "&path=%2Fws&fp=chrome#t",
            "vless", "ws", "tls", {"path": "/ws", "host": "cdn.example"},
        ),
        (
            VLESS_REALITY_XHTTP,
            "vless", "xhttp", "reality",
            {"path": "/x", "mode": "auto", "xPaddingBytes": "100-1000", "publicKey": "public-key"},
        ),
        (
            f"vless://{UUID}@h:443?type=grpc&security=reality&sni=s.example&pbk=k&sid=01"
            "&serviceName=grpcsvc&mode=multi&fp=chrome#t",
            "vless", "grpc", "reality", {"serviceName": "grpcsvc", "multiMode": True},
        ),
        (
            f"vless://{UUID}@h:443?type=httpupgrade&security=tls&sni=s.example"
            "&host=u.example&path=%2Fup#t",
            "vless", "httpupgrade", "tls", {"path": "/up", "host": "u.example"},
        ),
        (
            f"vless://{UUID}@h:443?type=mkcp&security=none&headerType=wechat&seed=123#t",
            "vless", "mkcp", "none", {"headerType": "wechat", "seed": "123"},
        ),
        (
            f"vless://{UUID}@h:443?type=quic&security=tls&sni=s.example"
            "&quicSecurity=aes-128-gcm&key=abc#t",
            "vless", "quic", "tls", {"quicSecurity": "aes-128-gcm", "key": "abc"},
        ),
        (
            "trojan://secret@h:443?type=grpc&security=tls&sni=s.example&serviceName=svc#t",
            "trojan", "grpc", "tls", {"serviceName": "svc"},
        ),
        (
            f"ss://{base64.b64encode(b'aes-128-gcm:pw').decode()}@h:8388#ss",
            "shadowsocks", "tcp", "none", {},
        ),
    ],
)
def test_uri_import_keeps_connection(uri, protocol, transport, security, expected):
    item = parse_uri(uri)
    profile = item.profile
    assert profile.protocol == protocol
    assert profile.transport == transport
    assert profile.security == security
    assert profile.validation.supported
    for key, value in expected.items():
        assert profile.connection.params[key] == value, key
    # Supported combinations can produce a URI again.
    again = ProfileSerializer.uri(profile, item.identity)
    scheme = "ss" if protocol == "shadowsocks" else protocol
    assert again.startswith(f"{scheme}://")


def test_xhttp_uri_keeps_padding_from_extra_blob_and_snake_case_key():
    """The XHTTP knobs of a real share link must reach xhttpSettings verbatim.

    Hiddify/v2rayN write ``mode`` and ``xPaddingBytes`` twice: as flat query
    parameters (one of them snake_case) and inside an ``extra`` JSON blob.  A
    client that drops them still connects but no longer looks like the profile
    the user was given, and the padding the server expects disappears.
    """
    uri = (
        f"vless://{UUID}@1.2.3.4:443?type=xhttp&security=tls&sni=example.com&host="
        "&path=%2Fx&mode=auto&x_padding_bytes=100-1000"
        "&extra=%7B%22mode%22%3A%22auto%22%2C%22xPaddingBytes%22%3A%22100-1000%22%7D"
        "#node"
    )
    item = parse_uri(uri)
    settings = item.profile.connection.transport_settings
    assert settings["path"] == "/x"
    assert settings["mode"] == "auto"
    assert settings["xPaddingBytes"] == "100-1000"
    assert item.profile.validation.supported
    # The same value must survive the native outbound the engine runs.
    outbound = ProfileSerializer.native_outbound(item.profile, item.identity)
    assert outbound["streamSettings"]["xhttpSettings"]["xPaddingBytes"] == "100-1000"


def test_vmess_uri_and_native_json_round_trip():
    payload = {
        "v": "2",
        "ps": "vm",
        "add": "v.example",
        "port": "443",
        "id": UUID,
        "net": "ws",
        "host": "cdn.example",
        "path": "/vm",
        "tls": "tls",
        "sni": "s.example",
        "fp": "chrome",
    }
    uri = "vmess://" + base64.b64encode(json.dumps(payload).encode()).decode()
    item = parse_uri(uri)
    assert (item.profile.protocol, item.profile.transport, item.profile.security) == (
        "vmess", "ws", "tls",
    )
    outbound = ProfileSerializer.native_outbound(item.profile, item.identity)
    imported = parse_json_document({"outbounds": [outbound]})[0]
    left = {k: v for k, v in imported.profile.connection.to_dict().items() if k != "remark"}
    right = {k: v for k, v in item.profile.connection.to_dict().items() if k != "remark"}
    assert left == right
    assert imported.profile.address == "v.example"
    assert imported.identity.value == UUID


@pytest.mark.parametrize(
    "uri",
    [
        VLESS_REALITY_XHTTP,
        "trojan://pw@t.example:443?type=grpc&security=tls&sni=t.example&serviceName=svc&path=%2Ft#t",
        "ss://YWVzLTEyOC1nY206cHc=@s.example:8388#ss",
    ],
)
def test_native_json_round_trip(uri):
    item = parse_uri(uri)
    outbound = ProfileSerializer.native_outbound(item.profile, item.identity)
    imported = parse_json_document({"outbounds": [outbound]})[0]
    assert imported.profile.protocol == item.profile.protocol
    assert imported.profile.address == item.profile.address
    assert imported.profile.port == item.profile.port
    assert imported.identity.kind == item.identity.kind
    assert imported.identity.value == item.identity.value
    assert imported.profile.connection.params.get("sni") == item.profile.connection.params.get("sni")


def test_unknown_protocol_is_reported_per_item():
    result = ProfileImporter().import_uris([VLESS_REALITY_XHTTP, "wireguard://key@h:51820"])
    assert len(result.items) == 1
    assert result.failures[0].kind == "unsupported"
    json_result = ProfileImporter().import_json({"outbounds": [{"protocol": "hysteria2"}]})
    assert json_result.failures[0].kind == "unsupported"


def test_same_identity_on_two_servers_stays_separate(tmp_path: Path):
    first = parse_uri(VLESS_REALITY_XHTTP)
    second = parse_uri(VLESS_REALITY_XHTTP.replace("1.2.3.4", "5.6.7.8"))
    store = ClientProfileStore(tmp_path)
    store.add(first)
    store.add(second)
    assert len(store.list()) == 2
    assert {row["address"] for row in store.list()} == {"1.2.3.4", "5.6.7.8"}


def test_flow_id_and_unknown_uri_params_survive():
    uri = VLESS_REALITY_XHTTP.replace("#node", "&custom_field=keep#node")
    item = parse_uri(uri)
    assert item.profile.flow == "xtls-rprx-vision"
    assert item.profile.metadata["uri_params"] == {"custom_field": "keep"}
    again = parse_uri(ProfileSerializer.uri(item.profile, item.identity))
    assert again.profile.flow == "xtls-rprx-vision"
    assert again.profile.validation.status == "ok"


def test_incomplete_and_unsupported_are_not_dressed_as_valid():
    inbound = {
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
    item = parse_uri(VLESS_REALITY_XHTTP)
    incomplete = ProfileSerializer.from_connection(
        parse_inbound(inbound),
        item.identity,
        address="h",
        port=443,
    )
    assert incomplete.validation.status == "incomplete"
    assert incomplete.validation.complete is False
    assert incomplete.validation.issues
    # URI is produced, but flagged incomplete, and native JSON keeps the option.
    uri = ProfileSerializer.uri(incomplete, item.identity)
    assert uri.startswith("vless://")
    assert "downloadSettings" in json.dumps(
        ProfileSerializer.native_outbound(incomplete, item.identity)
    )

    unknown_transport = {
        "protocol": "vless",
        "port": 443,
        "settings": json.dumps({"clients": [{"id": UUID}]}),
        "streamSettings": json.dumps({"network": "carrier-pigeon"}),
    }
    unsupported = ProfileSerializer.from_connection(
        parse_inbound(unknown_transport),
        item.identity,
        address="h",
        port=443,
    )
    assert unsupported.validation.status == "unsupported"
    with pytest.raises(UnsupportedConnection):
        ProfileSerializer.uri(unsupported, item.identity)


def test_identity_is_separate_and_never_leaked():
    item = parse_uri(VLESS_REALITY_XHTTP)
    profile = item.profile
    assert UUID not in json.dumps(profile.to_dict())
    exported = ProfileSerializer.export(profile)
    assert UUID not in json.dumps(exported)
    assert exported["identity"] == {"kind": "", "present": False}
    assert ProfileSerializer.export(profile, item.identity)["identity"] == {
        "kind": "uuid",
        "present": True,
    }
    with_secret = ProfileSerializer.export(
        profile, item.identity, include_identity=True, include_uri=True
    )
    assert with_secret["identity_secret"]["value"] == UUID
    assert UUID in with_secret["uri"]


def test_two_identities_on_one_connection_are_independent():
    item = parse_uri(VLESS_REALITY_XHTTP)
    other = ClientIdentity(kind="uuid", value=UUID2)
    first_uri = ProfileSerializer.uri(item.profile, item.identity)
    second_uri = ProfileSerializer.uri(item.profile, other)
    assert first_uri != second_uri
    assert UUID2 in second_uri
    assert profile_fingerprint(
        item.profile.connection, item.identity, "1.2.3.4", 443, item.profile.flow
    ) != profile_fingerprint(
        item.profile.connection, other, "1.2.3.4", 443, item.profile.flow
    )


def test_store_crud_groups_search_backup_and_migration(tmp_path: Path):
    store = ClientProfileStore(tmp_path / "profiles")
    item = parse_uri(VLESS_REALITY_XHTTP)
    saved = store.add(item)
    assert store.list()[0]["profile_id"] == saved.profile_id
    assert UUID not in (tmp_path / "profiles" / "index.json").read_text()
    assert store.identity(saved.profile_id).value == UUID

    store.add_to_group(saved.profile_id, "Work")
    assert store.list(group="Work")
    assert store.list(search="example.com")
    assert not store.list(search="missing")

    clone = store.duplicate(saved.profile_id)
    assert clone.profile_id != saved.profile_id
    assert store.identity(clone.profile_id).value == UUID
    assert len(store.list()) == 2

    store.update(saved.profile_id, tags=["fast"])
    assert store.list(tag="fast")
    assert store.delete(clone.profile_id)
    assert len(store.list()) == 1

    backup = store.backup()
    with zipfile.ZipFile(backup) as archive:
        assert any(name.startswith("secrets/") for name in archive.namelist())
        assert "index.json" in archive.namelist()

    restored_root = tmp_path / "restored"
    restored = ClientProfileStore(restored_root)
    assert restored.restore(backup) == 1
    assert restored.identity(saved.profile_id).value == UUID

    legacy = tmp_path / "legacy"
    legacy.mkdir()
    (legacy / "index.json").write_text(
        json.dumps({"profiles": [item.profile.to_dict()]}), encoding="utf-8"
    )
    migrated = ClientProfileStore(legacy)
    assert migrated.list()[0]["sync_state"] == "LOCAL_ONLY"
    assert json.loads((legacy / "index.json").read_text())["schema_version"] >= 1


def test_import_batches_partial_failure_and_duplicates(tmp_path: Path):
    good = VLESS_REALITY_XHTTP
    another = "trojan://secret@t.example:443?type=ws&security=tls&sni=t.example&path=%2Ft#t"
    text = base64.b64encode(f"{good}\nbroken://nope\n{another}".encode()).decode()
    first = ProfileImporter().import_subscription_text(text)
    assert len(first.items) == 2
    assert len(first.failures) == 1
    assert first.partial

    store = ClientProfileStore(tmp_path)
    store.import_result(first)
    second = ProfileImporter(known_fingerprints=store.fingerprints().values()).import_subscription_text(text)
    assert not second.items
    assert len(second.duplicates) == 2
    assert len(store.list()) == 2


def test_reimport_same_subscription_does_not_duplicate(tmp_path: Path):
    store = ClientProfileStore(tmp_path)
    url = "https://example.invalid/sub"
    text = base64.b64encode(VLESS_REALITY_XHTTP.encode()).decode()

    class Source:
        source_id = "sub-1"

        def fetch(self):
            return ProfileImporter().import_subscription_text(
                text, source=ProfileSource(kind="subscription", subscription_id="sub-1")
            )

    first = apply_sync(store, Source())
    second = apply_sync(store, Source())
    assert first.added and second.unchanged
    assert len(store.list()) == 1
    assert store.list()[0]["sync_state"] == "SYNCED"
    mark_sync_state(store, [store.list()[0]["profile_id"]], "PENDING")
    assert store.list()[0]["sync_state"] == "PENDING"


def test_manual_input_and_json_unknown_fields():
    item = parse_manual(
        {
            "name": "manual",
            "address": "m.example",
            "port": 443,
            "protocol": "trojan",
            "password": "pw",
            "params": {"type": "ws", "security": "tls", "sni": "m.example", "path": "/m"},
        }
    )
    assert item.profile.name == "manual"
    assert item.profile.validation.status == "ok"

    outbound = ProfileSerializer.native_outbound(item.profile, item.identity)
    outbound["customTopLevel"] = {"kept": True}
    imported = parse_json_document({"outbounds": [outbound]})[0]
    assert imported.profile.metadata["outbound_extra"]["customTopLevel"] == {"kept": True}


def test_agent_archive_ships_canonical_connection_module():
    archive = build_agent_archive()
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        member = tar.extractfile("agent/connections.py")
        assert member is not None
        shipped = member.read()
    assert shipped == canonical_connection_module().read_bytes()


def test_server_subscription_uses_profile_serializer(client, account):
    node = {
        "ip": "104.16.7.7",
        "transport": "xhttp",
        "port": 443,
        "latency_ms": 10,
        "colo": "AMS",
    }
    assert client.post("/api/scan", json={"nodes": [node]}, headers=auth(account)).status_code == 200
    body = base64.b64decode(
        client.get(f"/sub/{account['subscription_token']}").text
    ).decode()
    uri = body.splitlines()[0]
    item = parse_uri(uri)
    assert item.profile.protocol == "vless"
    assert item.profile.transport == "xhttp"
    assert item.profile.security == "tls"
    assert item.profile.address == "104.16.7.7"
    assert item.identity.value == account["vless_uuid"]
    assert item.profile.connection.params["path"]
