"""The live production contract, pinned against the audit export.

Everything here comes from the 5 December 2026 export of
``/opt/cf-auto-picker/app.py`` (SHA-256 ``992df39c…``), not from the older
28 November snapshot:

* registration takes ``{invite, label, uuid}`` and answers with ``uuid``;
* invitation failures are ``403``, a duplicate UUID is ``409``;
* the scan body is ``{results: [...]}`` and every entry needs a literal
  ``e2e_ok: true`` before it may enter a pool;
* the scan answer always carries ``device_id``, both transports in ``updated``
  and an empty ``preserved_previous``;
* an inactive device is invisible: ``401`` on scan, ``404`` on the subscription;
* tokens are stored as plain SHA-256 digests, so a database copied from the VPS
  must keep working and be upgraded in place.
"""

from __future__ import annotations

import base64
import sqlite3
import uuid as uuidlib

from conftest import PEPPER, create_invite, verify_nodes

from app.db import Database
from app.security import hash_token, iso_after_hours, legacy_token_hash, new_token, utcnow

UUID_A = "11111111-2222-3333-4444-555555555555"
UUID_B = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


def auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def add_invite(db: Database, *, digest: str, hours: float = 24.0) -> str:
    code = new_token("invite")
    with db.tx() as tx:
        tx.execute(
            "INSERT INTO registration_invites (invite_hash, created_at, expires_at)"
            " VALUES (?, ?, ?)",
            (digest if digest != "auto" else hash_token(PEPPER, code), utcnow(), iso_after_hours(hours)),
        )
    return code


# --------------------------------------------------------------- registration
def test_production_registration_fields_are_accepted(client, db):
    claim = uuidlib.uuid4().hex  # a client-supplied identity, as production wants
    uuid = str(uuidlib.UUID(claim))
    code = create_invite(db)

    response = client.post(
        "/api/register", json={"invite": code, "label": "Pixel 3", "uuid": uuid}
    )
    assert response.status_code == 200, response.text
    body = response.json()

    # keys the production client reads
    assert body["status"] == "ok"
    assert body["uuid"] == uuid
    assert body["label"] == "Pixel 3"
    assert body["device_id"].startswith("dev_")
    assert body["api_token"].startswith("cfc_")
    assert body["subscription_url"].endswith("/sub/" + body["subscription_token"])


def test_client_supplied_uuid_is_used_in_the_subscription(client, db):
    code = create_invite(db)
    creds = client.post(
        "/api/register", json={"invite": code, "label": "phone", "uuid": UUID_A}
    ).json()
    client.post(
        "/api/scan",
        json={"results": verify_nodes("xhttp", 1) + verify_nodes("ws", 1, base=80)},
        headers=auth(creds["api_token"]),
    )
    decoded = base64.b64decode(
        client.get(f"/sub/{creds['subscription_token']}").text
    ).decode()
    assert all(line.startswith(f"vless://{UUID_A}@") for line in decoded.splitlines())


def test_uppercase_uuid_is_normalised(client, db):
    code = create_invite(db)
    body = client.post(
        "/api/register",
        json={"invite": code, "label": "phone", "uuid": UUID_B.upper()},
    ).json()
    assert body["uuid"] == UUID_B


def test_missing_uuid_is_minted_for_the_extended_client(client, db):
    code = create_invite(db)
    body = client.post(
        "/api/register", json={"invite_code": code, "device_name": "desktop"}
    ).json()
    assert body["vless_uuid"] == body["uuid"]
    uuidlib.UUID(body["uuid"])  # a real UUID, not a placeholder


def test_invalid_uuid_is_refused_like_production(client, db):
    code = create_invite(db)
    response = client.post(
        "/api/register", json={"invite": code, "label": "phone", "uuid": "not-a-uuid"}
    )
    assert response.status_code == 400
    assert response.json() == {"detail": "A valid existing UUID is required"}


def test_duplicate_uuid_is_refused_and_the_invite_survives(client, db):
    first = create_invite(db)
    assert (
        client.post(
            "/api/register", json={"invite": first, "label": "one", "uuid": UUID_A}
        ).status_code
        == 200
    )
    second = create_invite(db)
    duplicate = client.post(
        "/api/register", json={"invite": second, "label": "two", "uuid": UUID_A}
    )
    assert duplicate.status_code == 409
    assert duplicate.json()["detail"] == "UUID already registered"

    # the refused transaction must not have consumed the invitation
    retry = client.post(
        "/api/register",
        json={"invite": second, "label": "two", "uuid": UUID_B},
    )
    assert retry.status_code == 200, retry.text


def test_label_rules_match_production(client, db):
    for label in ("", "x", "x" * 41):
        code = create_invite(db)
        response = client.post(
            "/api/register", json={"invite": code, "label": label, "uuid": UUID_A}
        )
        assert response.status_code == 400
        assert response.json()["detail"] == "Invalid device label"


def test_short_invitation_is_a_bad_request(client):
    response = client.post(
        "/api/register", json={"invite": "short", "label": "phone", "uuid": UUID_A}
    )
    assert response.status_code == 400
    assert response.json()["detail"] == "Invalid invitation"


def test_invitation_failures_are_403(client, db):
    unknown = client.post(
        "/api/register",
        json={"invite": "x" * 40, "label": "phone", "uuid": UUID_A},
    )
    assert unknown.status_code == 403
    assert unknown.json()["detail"] == "Invitation invalid or already used"

    expired = create_invite(db, hours=-1)
    response = client.post(
        "/api/register", json={"invite": expired, "label": "phone", "uuid": UUID_A}
    )
    assert response.status_code == 403
    assert response.json()["detail"] == "Invitation expired"

    used = create_invite(db)
    client.post("/api/register", json={"invite": used, "label": "aa", "uuid": UUID_A})
    again = client.post(
        "/api/register", json={"invite": used, "label": "bb", "uuid": UUID_B}
    )
    assert again.status_code == 403


# ------------------------------------------------------------- legacy digests
def _insert_production_device(db: Database, *, uuid: str, scan: str, sub: str) -> None:
    """A row exactly as the live server wrote it: plain SHA-256 digests."""
    with db.tx() as tx:
        tx.execute(
            "INSERT INTO devices (device_id, label, uuid, scan_token_hash,"
            " sub_token_hash, active, created_at) VALUES (?, ?, ?, ?, ?, 1, ?)",
            ("pixel1", "Pixel 1", uuid, legacy_token_hash(scan), legacy_token_hash(sub), utcnow()),
        )


def test_device_with_production_digests_keeps_working(client, db):
    _insert_production_device(db, uuid=UUID_A, scan="legacy-scan-token", sub="legacy-sub-token")

    body = client.post(
        "/api/scan",
        json={"results": verify_nodes("xhttp", 2) + verify_nodes("ws", 2, base=80)},
        headers=auth("legacy-scan-token"),
    )
    assert body.status_code == 200, body.text
    assert body.json()["device_id"] == "pixel1"

    subscription = client.get("/sub/legacy-sub-token")
    assert subscription.status_code == 200
    assert subscription.headers["expires"] == "0"

    # the weak digest is replaced in place on first use, the token is unchanged
    row = db.one("SELECT scan_token_hash, sub_token_hash FROM devices WHERE device_id = ?", ("pixel1",))
    assert row["scan_token_hash"] == hash_token(PEPPER, "legacy-scan-token")
    assert row["sub_token_hash"] == hash_token(PEPPER, "legacy-sub-token")
    assert (
        client.post(
            "/api/scan", json={"results": []}, headers=auth("legacy-scan-token")
        ).status_code
        == 200
    )


def test_invitation_created_by_the_production_helper_is_usable(client, db):
    """``create_invite.py`` hashed the code with plain SHA-256."""
    code = "invite-made-on-the-vps-0123456789"
    with db.tx() as tx:
        tx.execute(
            "INSERT INTO registration_invites (invite_hash, created_at, expires_at)"
            " VALUES (?, ?, ?)",
            (legacy_token_hash(code), utcnow(), iso_after_hours(24)),
        )

    response = client.post(
        "/api/register", json={"invite": code, "label": "phone", "uuid": UUID_B}
    )
    assert response.status_code == 200, response.text
    assert response.json()["uuid"] == UUID_B


# --------------------------------------------------------------------- scan
def test_scan_answer_has_the_production_keys(client, db, register):
    creds = register()
    body = client.post(
        "/api/scan", json={"results": verify_nodes("xhttp", 3)}, headers=auth(creds["api_token"])
    ).json()

    for key in ("status", "device_id", "updated", "preserved_previous", "received"):
        assert key in body
    assert body["updated"] == {"xhttp": 3, "ws": 0}
    assert body["preserved_previous"] == {}
    assert body["received"] == 3


def test_scan_needs_a_results_array(client, db, register):
    creds = register()
    for payload in ({}, {"api_version": 1}, {"results": "nope"}):
        response = client.post(
            "/api/scan", json=payload, headers=auth(creds["api_token"])
        )
        assert response.status_code == 400
        assert response.json()["detail"] == "Expected results array (max 2000)"


def test_e2e_ok_must_be_exactly_true(client, db, register):
    creds = register()
    nodes = [
        {"transport": "xhttp", "ip": f"104.16.7.{i}", "latency_ms": 10.0, "e2e_ok": truthy}
        for i, truthy in enumerate(["true", 1, "yes", None], start=1)
    ]
    body = client.post("/api/scan", json={"results": nodes}, headers=auth(creds["api_token"])).json()
    assert body["updated"] == {"xhttp": 0, "ws": 0}
    assert body["accepted"] == 0


def test_subscription_carries_expires_zero(client, db, register):
    creds = register()
    client.post(
        "/api/scan",
        json={"results": verify_nodes("xhttp", 1) + verify_nodes("ws", 1, base=80)},
        headers=auth(creds["api_token"]),
    )
    response = client.get(f"/sub/{creds['subscription_token']}")
    assert response.headers["expires"] == "0"
    assert "no-store" in response.headers["cache-control"]
    assert "no-cache" in response.headers["pragma"]


def test_subscription_names_follow_the_stored_slot(client, db, register):
    creds = register()
    client.post(
        "/api/scan",
        json={"results": verify_nodes("xhttp", 2) + verify_nodes("ws", 1, base=80)},
        headers=auth(creds["api_token"]),
    )
    with db.tx() as tx:
        tx.execute(
            "UPDATE active_nodes SET slot = 7 WHERE device_id = ? AND transport = 'xhttp' AND slot = 2",
            (creds["device_id"],),
        )
    decoded = base64.b64decode(
        client.get(f"/sub/{creds['subscription_token']}").text
    ).decode()
    assert "#CF-XHTTP-07" in decoded


# ------------------------------------------------------- legacy database shape
LEGACY_SCHEMA = """
CREATE TABLE devices (
    device_id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    uuid TEXT NOT NULL,
    scan_token_hash TEXT NOT NULL UNIQUE,
    sub_token_hash TEXT NOT NULL UNIQUE,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
    );
CREATE TABLE registration_invites (
    invite_hash TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    used_by TEXT
    );
CREATE TABLE active_nodes (
    transport TEXT NOT NULL,
    slot INTEGER NOT NULL,
    ip TEXT NOT NULL,
    latency_ms REAL NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (transport, slot)
    );
CREATE TABLE scan_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scanned_at TEXT NOT NULL,
    transport TEXT NOT NULL,
    ip TEXT NOT NULL,
    latency_ms REAL NOT NULL,
    e2e_ok INTEGER NOT NULL
    );
"""


def _build_single_device_db(path, *, with_device: bool) -> None:
    conn = sqlite3.connect(path)
    try:
        conn.executescript(LEGACY_SCHEMA)
        if with_device:
            conn.execute(
                "INSERT INTO devices VALUES ('pixel1','Pixel 1',?, 'h1','h2',1,'2026-11-01T00:00:00+00:00')",
                (UUID_A,),
            )
        conn.execute(
            "INSERT INTO active_nodes VALUES ('xhttp', 1, '104.16.1.1', 10.0, '2026-11-30T00:00:00+00:00')"
        )
        conn.execute(
            "INSERT INTO scan_history (scanned_at, transport, ip, latency_ms, e2e_ok)"
            " VALUES ('2026-11-30T00:00:00+00:00','xhttp','104.16.1.1',10.0,1)"
        )
        conn.commit()
    finally:
        conn.close()


def test_single_device_tables_are_adopted_not_lost(tmp_path):
    path = tmp_path / "data.sqlite3"
    _build_single_device_db(path, with_device=True)

    database = Database(path)
    assert database.migrate() == 2

    pool = database.all("SELECT device_id, transport, slot, ip FROM active_nodes")
    assert pool == [
        {"device_id": "pixel1", "transport": "xhttp", "slot": 1, "ip": "104.16.1.1"}
    ]
    history = database.all("SELECT device_id, ip, e2e_ok FROM scan_history")
    assert history == [{"device_id": "pixel1", "ip": "104.16.1.1", "e2e_ok": 1}]
    # the legacy tables are gone once their rows have an owner
    names = {row["name"] for row in database.all("SELECT name FROM sqlite_master WHERE type='table'")}
    assert "active_nodes_legacy" not in names
    assert "scan_history_legacy" not in names


def test_legacy_rows_without_any_device_are_kept_as_is(tmp_path):
    path = tmp_path / "data.sqlite3"
    _build_single_device_db(path, with_device=False)

    database = Database(path)
    database.migrate()

    assert database.one("SELECT COUNT(*) AS n FROM active_nodes")["n"] == 0
    assert database.one("SELECT COUNT(*) AS n FROM active_nodes_legacy")["n"] == 1
    assert database.one("SELECT COUNT(*) AS n FROM scan_history_legacy")["n"] == 1


def test_migrating_twice_is_still_idempotent(tmp_path):
    path = tmp_path / "data.sqlite3"
    _build_single_device_db(path, with_device=True)
    database = Database(path)
    database.migrate()
    assert database.migrate() == 2
    assert database.one("SELECT COUNT(*) AS n FROM active_nodes")["n"] == 1
