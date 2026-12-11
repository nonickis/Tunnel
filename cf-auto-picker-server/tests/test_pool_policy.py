"""Pool policy of the *running* production server.

These rules were read from the 5 December 2026 audit export of
``/opt/cf-auto-picker/app.py`` (SHA-256 ``992df39c…``) and are the ground truth
for compatibility.  They replace the older snapshot rule ("replace only when at
least five new nodes arrive"), which the live server no longer implements:

* every scan recomputes **each transport's** pool from the last 24 hours of
  ``scan_history`` — not from the current payload alone;
* for one address only the newest history row counts, and its ``e2e_ok`` decides
  whether the address is eligible;
* eligible addresses are ranked by latency and the fastest ``pool_size`` win;
* slots are rewritten ``1..n`` on every scan and ``updated_at`` is the scan time;
* an empty selection clears that transport's pool, so the subscription answers
  ``503`` until a verified node is reported again;
* XHTTP and WS are recomputed independently from their own histories.

The tests drive the public HTTP API; nothing is stubbed.
"""

from __future__ import annotations

import pytest
from conftest import create_invite, verify_nodes


def auth(creds: dict) -> dict[str, str]:
    return {"Authorization": f"Bearer {creds['api_token']}"}


def scan(client, creds, nodes):
    return client.post("/api/scan", json={"results": nodes}, headers=auth(creds))


def scan_envelope(client, creds, nodes):
    return client.post(
        "/api/scan",
        json={"api_version": 1, "device_name": "pixel", "nodes": nodes},
        headers=auth(creds),
    )


def pool_of(client, creds, transport: str) -> list[tuple[str, float, str]]:
    body = client.get("/api/pool", headers=auth(creds)).json()
    return [
        (node["ip"], node["latency_ms"], node["updated_at"])
        for node in body["pool"][transport]
    ]


def ips(client, creds, transport: str) -> list[str]:
    return [node[0] for node in pool_of(client, creds, transport)]


def nodes_with(transport: str, count: int, *, base: int, latency: float = 100.0):
    return verify_nodes(transport, count, base=base, latency=latency)


# --------------------------------------------------------------- empty pool
@pytest.mark.parametrize("count", [0, 1, 2, 4, 5, 8])
def test_any_verified_count_bootstraps_the_pool(client, register, count):
    creds = register()
    body = scan(client, creds, nodes_with("xhttp", count, base=10)).json()

    assert body["status"] == "ok"
    assert body["received"] == count
    assert body["updated"] == {"xhttp": min(count, 5), "ws": 0}
    assert body["preserved_previous"] == {}
    assert len(pool_of(client, creds, "xhttp")) == min(count, 5)


def test_five_fastest_win_and_keep_their_slots_in_order(client, register):
    creds = register()
    slow_to_fast = [
        {"transport": "xhttp", "ip": f"104.16.7.{i}", "latency_ms": 200.0 - i, "e2e_ok": True}
        for i in range(1, 10)
    ]
    body = scan(client, creds, slow_to_fast).json()
    assert body["updated"] == {"xhttp": 5, "ws": 0}
    assert [latency for _, latency, _ in pool_of(client, creds, "xhttp")] == [
        191.0,
        192.0,
        193.0,
        194.0,
        195.0,
    ]


def test_failed_nodes_land_in_history_but_never_in_a_pool(client, register):
    creds = register()
    failing = [dict(node, e2e_ok=False) for node in nodes_with("xhttp", 3, base=30)]
    body = scan(client, creds, failing).json()

    assert body["updated"] == {"xhttp": 0, "ws": 0}
    assert body["rejected"] == 0
    assert pool_of(client, creds, "xhttp") == []
    rows = client.app.state.db.all(
        "SELECT e2e_ok FROM scan_history WHERE transport = 'xhttp'"
    )
    assert [row["e2e_ok"] for row in rows] == [0, 0, 0]


# ---------------------------------------------------------- history ranking
def test_partial_scan_is_ranked_with_the_history_window(client, register):
    """A scan of three nodes re-ranks them together with the older verified ones."""
    creds = register()
    scan(client, creds, nodes_with("xhttp", 5, base=10, latency=100.0))
    body = scan(client, creds, nodes_with("xhttp", 3, base=99, latency=10.0)).json()

    assert body["updated"] == {"xhttp": 5, "ws": 0}
    assert ips(client, creds, "xhttp") == [
        "104.16.99.1",
        "104.16.99.2",
        "104.16.99.3",
        "104.16.10.1",
        "104.16.10.2",
    ]


def test_a_later_single_node_still_refreshes_the_pool(client, register):
    """One verified node is enough: nothing needs to reach five any more."""
    creds = register()
    scan(client, creds, nodes_with("xhttp", 2, base=10, latency=100.0))
    body = scan(client, creds, nodes_with("xhttp", 1, base=99, latency=1.0)).json()

    assert body["updated"] == {"xhttp": 3, "ws": 0}
    assert ips(client, creds, "xhttp") == ["104.16.99.1", "104.16.10.1", "104.16.10.2"]


def test_the_newest_row_of_an_address_decides(client, register):
    """A verified address reported as failing afterwards leaves the pool."""
    creds = register()
    scan(client, creds, nodes_with("xhttp", 4, base=10, latency=100.0))
    first = ips(client, creds, "xhttp")
    assert len(first) == 4

    failed = [
        {"transport": "xhttp", "ip": "104.16.10.1", "latency_ms": 5.0, "e2e_ok": False}
    ]
    body = scan(client, creds, failed).json()

    assert body["updated"] == {"xhttp": 3, "ws": 0}
    assert "104.16.10.1" not in ips(client, creds, "xhttp")
    assert ips(client, creds, "xhttp") == first[1:]


def test_a_recovered_address_returns_to_the_pool(client, register):
    creds = register()
    scan(client, creds, nodes_with("xhttp", 2, base=10, latency=100.0))
    scan(
        client,
        creds,
        [{"transport": "xhttp", "ip": "104.16.10.1", "latency_ms": 5.0, "e2e_ok": False}],
    )
    assert ips(client, creds, "xhttp") == ["104.16.10.2"]

    body = scan(
        client,
        creds,
        [{"transport": "xhttp", "ip": "104.16.10.1", "latency_ms": 7.0, "e2e_ok": True}],
    ).json()
    assert body["updated"] == {"xhttp": 2, "ws": 0}
    assert ips(client, creds, "xhttp") == ["104.16.10.1", "104.16.10.2"]


def test_addresses_older_than_the_window_are_dropped(client, register, db, settings):
    """The window is 24 hours, as in production; an older row is not eligible."""
    creds = register()
    with db.tx() as tx:
        tx.execute(
            "INSERT INTO scan_history"
            " (device_id, scanned_at, transport, ip, latency_ms, e2e_ok)"
            " VALUES (?, datetime('now', '-25 hours'), 'xhttp', '104.16.50.1', 1.0, 1)",
            (creds["device_id"],),
        )

    body = scan(client, creds, []).json()
    assert body["updated"] == {"xhttp": 0, "ws": 0}
    assert pool_of(client, creds, "xhttp") == []


def test_a_row_just_inside_the_window_is_eligible(client, register, db):
    creds = register()
    with db.tx() as tx:
        tx.execute(
            "INSERT INTO scan_history"
            " (device_id, scanned_at, transport, ip, latency_ms, e2e_ok)"
            " VALUES (?, datetime('now', '-23 hours'), 'xhttp', '104.16.50.2', 1.0, 1)",
            (creds["device_id"],),
        )

    body = scan(client, creds, []).json()
    assert body["updated"] == {"xhttp": 1, "ws": 0}
    assert ips(client, creds, "xhttp") == ["104.16.50.2"]


# ------------------------------------------------------------- duplicates
def test_duplicate_pairs_are_counted(client, register):
    creds = register()
    nodes = nodes_with("xhttp", 4, base=40) + [
        {"transport": "xhttp", "ip": "104.16.40.1", "latency_ms": 1.0, "e2e_ok": True}
    ]
    body = scan(client, creds, nodes).json()
    assert body["duplicates"] == 1
    assert body["received"] == 5
    assert body["updated"] == {"xhttp": 4, "ws": 0}


def test_latest_duplicate_row_wins_in_the_history(client, register):
    """Production's newest-row rule, including its quirk: the slower copy wins."""
    creds = register()
    scan(
        client,
        creds,
        [
            {"transport": "xhttp", "ip": "104.16.8.1", "latency_ms": 90.0, "e2e_ok": True},
            {"transport": "xhttp", "ip": "104.16.8.1", "latency_ms": 40.0, "e2e_ok": True},
        ],
    )
    assert [latency for _, latency, _ in pool_of(client, creds, "xhttp")] == [40.0]

    other = register()
    scan(
        client,
        other,
        [
            {"transport": "xhttp", "ip": "104.16.9.1", "latency_ms": 40.0, "e2e_ok": True},
            {"transport": "xhttp", "ip": "104.16.9.1", "latency_ms": 90.0, "e2e_ok": True},
        ],
    )
    assert [latency for _, latency, _ in pool_of(client, other, "xhttp")] == [90.0]


# ------------------------------------------------------- transport isolation
def test_transports_do_not_share_a_pool(client, register):
    creds = register()
    scan(client, creds, nodes_with("xhttp", 5, base=10))
    body = scan(client, creds, nodes_with("ws", 5, base=60)).json()

    assert body["updated"] == {"xhttp": 5, "ws": 5}
    assert all(ip.startswith("104.16.10.") for ip in ips(client, creds, "xhttp"))
    assert all(ip.startswith("104.16.60.") for ip in ips(client, creds, "ws"))


def test_a_ws_scan_leaves_the_xhttp_pool_identical(client, register):
    creds = register()
    scan(client, creds, nodes_with("xhttp", 5, base=10, latency=100.0))
    before = [(ip, latency) for ip, latency, _ in pool_of(client, creds, "xhttp")]

    body = scan(client, creds, nodes_with("ws", 5, base=60)).json()
    after = [(ip, latency) for ip, latency, _ in pool_of(client, creds, "xhttp")]

    assert body["updated"] == {"xhttp": 5, "ws": 5}
    assert after == before


def test_a_failed_ws_scan_does_not_damage_xhttp(client, register):
    creds = register()
    scan(client, creds, nodes_with("xhttp", 5, base=10) + nodes_with("ws", 5, base=60))
    # the same ws addresses are reported as failing, so the ws pool empties
    failing_ws = [dict(node, e2e_ok=False) for node in nodes_with("ws", 5, base=60)]

    body = scan(client, creds, failing_ws).json()

    assert body["updated"] == {"xhttp": 5, "ws": 0}
    assert len(ips(client, creds, "xhttp")) == 5
    assert ips(client, creds, "ws") == []


def test_all_failed_clears_the_subscription(client, register):
    creds = register()
    scan(client, creds, nodes_with("xhttp", 5, base=10) + nodes_with("ws", 5, base=60))
    assert client.get(f"/sub/{creds['subscription_token']}").status_code == 200

    failing = [
        dict(node, e2e_ok=False)
        for node in nodes_with("xhttp", 5, base=10) + nodes_with("ws", 5, base=60)
    ]
    scan(client, creds, failing)

    response = client.get(f"/sub/{creds['subscription_token']}")
    assert response.status_code == 503
    assert "both transports" in response.json()["detail"]


# ------------------------------------------------------------------ envelope
def test_envelope_nodes_are_verified_by_default(client, register):
    creds = register()
    nodes = [
        {"transport": "xhttp", "ip": f"104.16.5.{i}", "latency_ms": 120.0, "port": 443}
        for i in range(1, 6)
    ]
    body = scan_envelope(client, creds, nodes).json()
    assert body["updated"] == {"xhttp": 5, "ws": 0}
    assert body["rejected"] == 0


def test_envelope_node_can_explicitly_fail(client, register):
    creds = register()
    nodes = [
        {"transport": "xhttp", "ip": f"104.16.5.{i}", "latency_ms": 120.0, "e2e_ok": False}
        for i in range(1, 6)
    ]
    body = scan_envelope(client, creds, nodes).json()
    assert body["updated"] == {"xhttp": 0, "ws": 0}


def test_custom_client_port_is_not_a_rejection_reason(client, register):
    """Production ignores ``port``; a custom scanner profile must still work."""
    creds = register()
    nodes = [
        {"transport": "xhttp", "ip": f"104.16.5.{i}", "port": 8443, "latency_ms": 120.0}
        for i in range(1, 6)
    ]
    body = scan_envelope(client, creds, nodes).json()
    assert body["rejected"] == 0
    assert body["updated"] == {"xhttp": 5, "ws": 0}


def test_legacy_results_without_e2e_ok_are_never_pooled(client, register):
    """A legacy result must say ``e2e_ok: true``, exactly as production requires."""
    creds = register()
    nodes = [
        {"transport": "xhttp", "ip": f"104.16.6.{i}", "latency_ms": 100.0}
        for i in range(1, 6)
    ]
    body = scan(client, creds, nodes).json()

    assert body["updated"] == {"xhttp": 0, "ws": 0}
    assert body["accepted"] == 0
    rows = client.app.state.db.all("SELECT e2e_ok FROM scan_history")
    assert [row["e2e_ok"] for row in rows] == [0, 0, 0, 0, 0]


# ----------------------------------------------------------- pool_size = 3
def test_configured_pool_size_is_honoured(tmp_path):
    from fastapi.testclient import TestClient

    from app.config import Settings
    from app.db import Database
    from app.main import create_app
    from conftest import PEPPER

    small = Settings(
        data_dir=tmp_path,
        db_path=tmp_path / "data.sqlite3",
        token_pepper=PEPPER,
        sni="example.test",
        pool_size=3,
        environment="test",
    )
    small.validate()
    database = Database(small.db_path)
    database.migrate()
    with TestClient(create_app(small)) as client:
        code = create_invite(database)
        creds = client.post("/api/register", json={"invite_code": code}).json()
        three = scan(client, creds, nodes_with("xhttp", 4, base=10)).json()
        assert three["updated"] == {"xhttp": 3, "ws": 0}
        short = scan(client, creds, nodes_with("xhttp", 2, base=20, latency=1.0)).json()
        assert short["updated"] == {"xhttp": 3, "ws": 0}
        assert len(ips(client, creds, "xhttp")) == 3


def test_zero_ttl_configuration_is_refused():
    from app.config import ConfigError, Settings
    from conftest import PEPPER

    settings = Settings(token_pepper=PEPPER, sni="example.test", node_ttl_hours=0)
    with pytest.raises(ConfigError):
        settings.validate()
