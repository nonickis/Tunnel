"""Normalised 3x-ui/Xray connection model: lossless parse, round-trip, URIs."""

from __future__ import annotations

import json
from urllib.parse import parse_qs, unquote, urlparse

import pytest

from agent.connections import (
    Issue,
    UnsupportedConnection,
    capabilities_from_inbounds,
    parse_inbound,
    round_trip,
    share_uri,
)


def inbound(
    *,
    protocol: str = "vless",
    network: str = "tcp",
    security: str | None = "tls",
    transport: dict | None = None,
    security_settings: dict | None = None,
    stream_extra: dict | None = None,
    settings: dict | None = None,
    include_network: bool = True,
    include_security: bool = True,
    inbound_extra: dict | None = None,
) -> dict:
    stream: dict = {}
    if include_network:
        stream["network"] = network
    if include_security and security is not None:
        stream["security"] = security
    if transport:
        stream[f"{'kcp' if network == 'mkcp' else network}Settings"] = transport
    if security_settings:
        stream[f"{security}Settings"] = security_settings
    stream.update(stream_extra or {})
    item = {
        "id": 1,
        "remark": "edge",
        "port": 443,
        "protocol": protocol,
        "enable": True,
        "settings": json.dumps(settings or {"clients": [{"id": "uuid-1", "email": "alice", "flow": "xtls-rprx-vision"}]}),
        "streamSettings": json.dumps(stream),
        "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
    }
    item.update(inbound_extra or {})
    return item


TLS = {
    "serverName": "cdn.example.com",
    "alpn": ["h2", "http/1.1"],
    "minVersion": "1.2",
    "maxVersion": "1.3",
    "settings": {"fingerprint": "chrome"},
    "certificates": [{"certificateFile": "/etc/x-ui/cert.pem"}],
}

REALITY = {
    "show": False,
    "xver": 0,
    "dest": "cdn.example.com:443",
    "serverNames": ["cdn.example.com"],
    "privateKey": "PRIVATE-SERVER-KEY",
    "shortIds": ["ab12", ""],
    "settings": {
        "publicKey": "PUBLIC-KEY",
        "fingerprint": "chrome",
        "serverName": "cdn.example.com",
        "spiderX": "/",
    },
}


def vless_tcp_tls():
    return inbound(transport={"header": {"type": "none"}}, security_settings=TLS)


def vless_tcp_reality():
    return inbound(security="reality", security_settings=REALITY)


def vless_ws_tls():
    return inbound(network="ws", transport={"path": "/stream/media", "host": "cdn.example.com"}, security_settings=TLS)


def vless_xhttp_tls():
    return inbound(
        network="xhttp",
        transport={
            "path": "/stream-data/media",
            "host": "cdn.example.com",
            "mode": "auto",
            "xPaddingBytes": "100-1000",
            "scMaxEachPostBytes": "1000000",
            "scMinPostsIntervalMs": "30",
        },
        security_settings=TLS,
        stream_extra={"sockopt": {"tcpNoDelay": True}},
    )


def vless_grpc_tls():
    return inbound(network="grpc", transport={"serviceName": "grpcsvc", "authority": "cdn.example.com"}, security_settings=TLS)


def vless_httpupgrade_tls():
    return inbound(network="httpupgrade", transport={"path": "/upgrade", "host": "cdn.example.com"}, security_settings=TLS)


def vless_mkcp():
    return inbound(
        network="mkcp",
        security="none",
        transport={"headerType": "srtp", "seed": "seed-value", "mtu": 1350},
    )


def vless_quic():
    return inbound(
        network="quic",
        security="none",
        transport={"quicSecurity": "aes-128-gcm", "key": "quic-key", "headerType": "none"},
    )


CASES = {
    "vless-tcp-tls": vless_tcp_tls,
    "vless-tcp-reality": vless_tcp_reality,
    "vless-ws-tls": vless_ws_tls,
    "vless-xhttp-tls": vless_xhttp_tls,
    "vless-grpc-tls": vless_grpc_tls,
    "vless-httpupgrade-tls": vless_httpupgrade_tls,
    "vless-mkcp": vless_mkcp,
    "vless-quic": vless_quic,
}


@pytest.mark.parametrize("name", sorted(CASES))
def test_round_trip_preserves_every_kept_value(name):
    spec = parse_inbound(CASES[name]())
    assert spec.protocol == "vless"
    assert spec.supported, [issue.to_dict() for issue in spec.issues]
    again = round_trip(spec)
    assert again.to_dict()["params"] == spec.to_dict()["params"]
    assert again.to_dict()["transport_settings"] == spec.to_dict()["transport_settings"]
    assert again.to_dict()["security_settings"] == spec.to_dict()["security_settings"]
    assert again.to_dict()["stream_extra"] == spec.to_dict()["stream_extra"]
    assert again.supported and spec.supported


def test_transport_parameters_and_security_are_extracted():
    xhttp = parse_inbound(vless_xhttp_tls())
    assert xhttp.transport == "xhttp"
    assert xhttp.get("path") == "/stream-data/media"
    assert xhttp.get("host") == "cdn.example.com"
    assert xhttp.get("mode") == "auto"
    assert xhttp.get("xPaddingBytes") == "100-1000"
    assert xhttp.get("sni") == "cdn.example.com"
    assert xhttp.get("alpn") == ["h2", "http/1.1"]
    assert xhttp.get("fingerprint") == "chrome"
    # Server-side-only options are not treated as connection parameters.
    assert "scMaxEachPostBytes" not in xhttp.params
    assert "certificates" not in xhttp.params

    reality = parse_inbound(vless_tcp_reality())
    assert reality.security == "reality"
    assert reality.get("publicKey") == "PUBLIC-KEY"
    assert reality.get("shortId") == "ab12"
    assert reality.get("spiderX") == "/"
    assert reality.get("fingerprint") == "chrome"

    grpc = parse_inbound(vless_grpc_tls())
    assert grpc.get("serviceName") == "grpcsvc"
    assert grpc.get("authority") == "cdn.example.com"


def test_absent_is_not_the_same_as_explicitly_empty():
    empty = parse_inbound(vless_ws_tls() | {
        "streamSettings": json.dumps({"network": "ws", "wsSettings": {"path": ""}}),
    })
    absent = parse_inbound(vless_ws_tls() | {
        "streamSettings": json.dumps({"network": "ws", "wsSettings": {"host": "h"}}),
    })
    assert empty.has("path") and empty.get("path") == ""
    assert not absent.has("path")
    assert absent.get("path") is None


def test_unknown_transport_is_never_downgraded_to_tcp_or_ws():
    raw = inbound(network="splithttp")  # alias, supported
    spec = parse_inbound(raw)
    assert spec.transport == "xhttp"
    assert spec.supported

    unknown = inbound(network="quantum-tunnel")
    spec = parse_inbound(unknown)
    assert spec.transport == ""
    assert not spec.supported
    assert any(issue.code == "unsupported_transport" for issue in spec.issues)
    with pytest.raises(UnsupportedConnection) as caught:
        share_uri(spec, "uuid-1", "203.0.113.5")
    assert "quantum-tunnel" in str(caught.value)
    assert caught.value.as_dict()["kind"] == "unsupported"


def test_missing_network_is_not_assumed_to_be_tcp():
    spec = parse_inbound(inbound(include_network=False))
    assert spec.transport == ""
    assert not spec.supported
    assert [issue.code for issue in spec.issues] == ["transport_missing"]


def test_detected_but_unserialisable_transports_are_refused():
    for network in ("http", "domainsocket"):
        spec = parse_inbound(inbound(network=network, security="none"))
        assert spec.transport == network
        assert not spec.supported
        assert [issue.code for issue in spec.issues] == ["unsupported_transport"]
        with pytest.raises(UnsupportedConnection):
            share_uri(spec, "uuid-1", "203.0.113.5")


def test_unknown_security_and_protocol_are_unsupported():
    spec = parse_inbound(inbound(security="shadowtls"))
    assert not spec.supported
    assert any(issue.code == "unsupported_security" for issue in spec.issues)

    spec = parse_inbound(inbound(protocol="wireguard"))
    assert spec.protocol == ""
    assert spec.protocol_raw == "wireguard"
    assert not spec.supported
    assert any(issue.code == "unsupported_protocol" for issue in spec.issues)


def test_unknown_extra_fields_survive_round_trip():
    raw = vless_tcp_tls()
    stream = json.loads(raw["streamSettings"])
    stream["customExtension"] = {"keep": [1, 2, 3]}
    stream["tcpSettings"]["header"]["request"] = {"path": ["/"]}
    raw["streamSettings"] = json.dumps(stream)
    raw["futureInboundField"] = {"x": True}
    spec = parse_inbound(raw)
    assert spec.stream_extra["customExtension"] == {"keep": [1, 2, 3]}
    assert spec.inbound_extra["futureInboundField"] == {"x": True}
    again = round_trip(spec)
    assert again.stream_extra["customExtension"] == {"keep": [1, 2, 3]}
    assert again.inbound_extra["futureInboundField"] == {"x": True}


def test_private_keys_are_dropped_and_declared_as_omissions():
    spec = parse_inbound(vless_tcp_reality())
    serialised = json.dumps(spec.to_dict())
    assert "PRIVATE-SERVER-KEY" not in serialised
    assert "mldsa65Seed" not in serialised
    assert "realitySettings.privateKey" in spec.omissions
    assert spec.complete is False
    # Server-only secrets do not block a client profile.
    uri = share_uri(spec, "uuid-1", "203.0.113.5", port=443, remark="reality")
    assert uri.startswith("vless://uuid-1@203.0.113.5:443?")


def test_unsupported_transport_options_and_xhttp_download_are_refused():
    raw = vless_ws_tls()
    stream = json.loads(raw["streamSettings"])
    stream["wsSettings"]["mysteryOption"] = True
    raw["streamSettings"] = json.dumps(stream)
    spec = parse_inbound(raw)
    assert not spec.supported
    assert any(issue.code == "unsupported_transport_option" for issue in spec.issues)
    with pytest.raises(UnsupportedConnection):
        share_uri(spec, "uuid-1", "203.0.113.5")

    raw = vless_xhttp_tls()
    stream = json.loads(raw["streamSettings"])
    stream["xhttpSettings"]["downloadSettings"] = {"network": "xhttp", "path": "/dl"}
    raw["streamSettings"] = json.dumps(stream)
    spec = parse_inbound(raw)
    assert not spec.supported
    assert any(issue.code == "unsupported_download_settings" for issue in spec.issues)


@pytest.mark.parametrize(
    "factory,expected_type,expected_params",
    [
        (vless_tcp_tls, "tcp", {"security": "tls", "sni": "cdn.example.com", "fp": "chrome"}),
        (vless_tcp_reality, "tcp", {"security": "reality", "pbk": "PUBLIC-KEY", "sid": "ab12", "spx": "/"}),
        (vless_ws_tls, "ws", {"path": "/stream/media", "host": "cdn.example.com"}),
        (vless_xhttp_tls, "xhttp", {"mode": "auto", "xPaddingBytes": "100-1000"}),
        (vless_grpc_tls, "grpc", {"serviceName": "grpcsvc", "authority": "cdn.example.com"}),
        (vless_httpupgrade_tls, "httpupgrade", {"path": "/upgrade"}),
        (vless_mkcp, "kcp", {"headerType": "srtp", "seed": "seed-value"}),
        (vless_quic, "quic", {"quicSecurity": "aes-128-gcm", "key": "quic-key"}),
    ],
)
def test_vless_uri_carries_transport_and_security(factory, expected_type, expected_params):
    spec = parse_inbound(factory())
    uri = share_uri(spec, "uuid-1", "203.0.113.5", remark="node")
    parsed = urlparse(uri)
    assert parsed.scheme == "vless"
    assert parsed.username == "uuid-1"
    assert f"{parsed.hostname}:{parsed.port}" == "203.0.113.5:443"
    query = {key: values[0] for key, values in parse_qs(parsed.query).items()}
    assert query["type"] == expected_type
    for key, value in expected_params.items():
        assert query[key] == value
    assert unquote(parsed.fragment) == "node"


def test_trojan_vmess_and_shadowsocks_serialisation():
    trojan = parse_inbound(
        inbound(protocol="trojan", network="ws", transport={"path": "/ws", "host": "cdn.example.com"}, security_settings=TLS)
    )
    uri = share_uri(trojan, "password-1", "203.0.113.5", remark="t")
    query = parse_qs(urlparse(uri).query)
    assert uri.startswith("trojan://password-1@203.0.113.5:443?")
    assert query["type"] == ["ws"] and query["path"] == ["/ws"]

    vmess = parse_inbound(
        inbound(protocol="vmess", network="grpc", transport={"serviceName": "svc"}, security_settings=TLS)
    )
    import base64

    payload = json.loads(base64.b64decode(share_uri(vmess, "uuid-v", "203.0.113.5").split("://", 1)[1]))
    assert payload["net"] == "grpc" and payload["path"] == "svc" and payload["tls"] == "tls"

    ss = parse_inbound(
        inbound(
            protocol="shadowsocks",
            security="none",
            settings={"clients": [{"method": "aes-256-gcm", "password": "pw"}]},
        )
    )
    ss.params["method"] = "aes-256-gcm"
    uri = share_uri(ss, "pw", "203.0.113.5", remark="s")
    assert uri.startswith("ss://")


def test_capabilities_come_from_observed_configuration():
    inbounds = [
        vless_xhttp_tls(),
        vless_ws_tls()
        | {"streamSettings": json.dumps({"network": "ws", "security": "none", "wsSettings": {"path": "/"}})},
        inbound(network="quantum-tunnel", security="none"),
    ]
    report = capabilities_from_inbounds(
        inbounds, xray_version="25.9.11", panel_version="3.11.0"
    )
    assert report.transports["xhttp"] == 1
    assert report.transports["ws"] == 1
    assert report.protocols["vless"] == 3
    assert report.securities["tls"] == 1
    assert "quantum-tunnel" in report.unknown_transports
    assert report.xray_version == "25.9.11" and report.panel_version == "3.11.0"
    assert report.supports("vless", "xhttp", "tls") is True
    # Absence of evidence is not evidence of absence.
    assert report.supports("vless", "grpc", "tls") is None
    assert report.supports("trojan") is None
    payload = report.to_dict()
    assert payload["known"] is True and payload["unknown"]["transports"] == ["quantum-tunnel"]


def test_agent_inbound_summary_carries_the_lossless_connection():
    from agent.xui import XUIAdapter

    class Fake:
        def __init__(self, payload):
            self.payload = payload

        def __call__(self, path):
            return self.payload if path == "/panel/api/inbounds/list" else {}

    payload = {"success": True, "obj": [vless_ws_tls()]}
    adapter = XUIAdapter("http://127.0.0.1:1", token="t", fetcher=Fake(payload))
    row = adapter.inbounds()[0]
    assert row["network"] == "ws"
    assert row["connection"]["transport"] == "ws"
    assert row["connection"]["params"]["path"] == "/stream/media"
    assert row["supported"] is True
