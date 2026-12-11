"""Concurrency on a local server: several devices at the same time.

The scenarios mirror a real field situation — 6-7 phones uploading scans, reading
subscriptions and history while a new phone registers and pools are rebuilt.
Everything runs against the real SQLite database in the temporary data directory;
no scanner is simulated and no response is stubbed.

What is proven here: no request fails with a database error, pools stay per
device, history stays per device, a retried upload is stable, and the database
passes ``integrity_check`` afterwards.  What is *not* proven: behaviour on a
phone, or throughput on the production VPS (out of scope by the task rules).
"""

from __future__ import annotations

import concurrent.futures
import sqlite3
import threading
import time

from fastapi.testclient import TestClient
from conftest import create_invite, verify_nodes

DEVICES = 6


def device_nodes(index: int, round_index: int) -> list[dict]:
    """Nodes whose addresses are unique per device, so a leak is visible."""
    base = 10 * (index + 1) + round_index
    return verify_nodes("xhttp", 5, base=base, latency=100.0) + verify_nodes(
        "ws", 5, base=base + 100, latency=100.0
    )


def wait_for_http(test_client: TestClient, path: str) -> int:
    return test_client.get(path).status_code


def test_several_devices_scan_and_read_at_the_same_time(client, register):
    app = client.app
    admin = {"X-Admin-Token": "admin-test-token"}
    accounts = [register(f"phone-{i}") for i in range(DEVICES)]

    def work(index: int, creds: dict) -> dict:
        headers = {"Authorization": f"Bearer {creds['api_token']}"}
        rounds = 0
        with TestClient(app) as local:
            for round_index in range(3):
                response = local.post(
                    "/api/scan",
                    json={"results": device_nodes(index, round_index)},
                    headers=headers,
                )
                assert response.status_code == 200, response.text
                rounds += 1
                assert local.get("/api/pool", headers=headers).status_code == 200
                assert local.get("/api/me", headers=headers).status_code == 200
                assert local.get(f"/sub/{creds['subscription_token']}").status_code == 200
                assert local.get("/api/admin/devices", headers=admin).status_code == 200
                assert (
                    local.get(
                        f"/api/admin/devices/{creds['device_id']}/history?limit=10",
                        headers=admin,
                    ).status_code
                    == 200
                )
        return {"device_id": creds["device_id"], "rounds": rounds}

    with concurrent.futures.ThreadPoolExecutor(max_workers=DEVICES + 2) as pool:
        futures = [pool.submit(work, index, creds) for index, creds in enumerate(accounts)]
        # a new device registers while the others are working
        next_code = create_invite(client.app.state.db)
        registration = pool.submit(
            TestClient(app).post,
            "/api/register",
            json={"invite_code": next_code, "device_name": "late"},
        )
        results = [future.result(timeout=120) for future in futures]
        assert registration.result(timeout=120).status_code == 200

    assert len(results) == DEVICES
    assert all(result["rounds"] == 3 for result in results)

    db = client.app.state.db
    # every device sees only its own addresses
    for index, creds in enumerate(accounts):
        rows = db.all(
            "SELECT transport, ip FROM active_nodes WHERE device_id = ?",
            (creds["device_id"],),
        )
        assert len(rows) == 10
        prefixes = {10 * (index + 1) + round_index for round_index in range(3)}
        for row in rows:
            base = int(row["ip"].split(".")[2])
            if row["transport"] == "ws":
                base -= 100
            assert base in prefixes, (index, row)

    # history is per device: 3 rounds x 10 nodes
    for creds in accounts:
        count = db.one(
            "SELECT COUNT(*) AS n FROM scan_history WHERE device_id = ?",
            (creds["device_id"],),
        )["n"]
        assert count == 30

    conn = sqlite3.connect(db.path)
    try:
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    finally:
        conn.close()


def test_one_upload_retried_by_three_threads_is_stable(client, register):
    app = client.app
    creds = register("retrying")
    payload = {"results": device_nodes(0, 0)}
    headers = {
        "Authorization": f"Bearer {creds['api_token']}",
        "Idempotency-Key": "retry-0001",
    }

    def upload() -> dict:
        with TestClient(app) as local:
            response = local.post("/api/scan", json=payload, headers=headers)
            assert response.status_code == 200, response.text
            return response.json()

    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        answers = [future.result(timeout=60) for future in [pool.submit(upload) for _ in range(3)]]

    assert {answer["updated"]["xhttp"] for answer in answers} == {5}
    pool_after = client.get(
        "/api/pool", headers={"Authorization": f"Bearer {creds['api_token']}"}
    ).json()
    assert pool_after["counts"] == {"xhttp": 5, "ws": 5}
    # the pool is identical no matter which retry won
    assert [node["slot"] for node in pool_after["pool"]["xhttp"]] == [1, 2, 3, 4, 5]


def test_a_short_write_lock_is_waited_out(client, register, db):
    """``busy_timeout`` must absorb a competing writer instead of returning 500."""
    creds = register("blocked")
    holding = threading.Event()
    released = threading.Event()
    failure: list[str] = []

    def hold_briefly() -> None:
        # SQLite connections belong to the thread that created them
        holder = sqlite3.connect(db.path, timeout=15, isolation_level=None)
        try:
            holder.execute("BEGIN IMMEDIATE")
            holding.set()
            time.sleep(0.3)
        except sqlite3.Error as exc:  # pragma: no cover - reported below
            failure.append(str(exc))
        finally:
            try:
                holder.execute("COMMIT")
            except sqlite3.Error:
                pass
            holder.close()
            released.set()

    thread = threading.Thread(target=hold_briefly)
    thread.start()
    assert holding.wait(timeout=10)
    try:
        response = client.post(
            "/api/scan",
            json={"results": verify_nodes("xhttp", 2)},
            headers={"Authorization": f"Bearer {creds['api_token']}"},
        )
    finally:
        thread.join(timeout=30)

    assert not failure, failure
    assert released.is_set()
    assert response.status_code == 200, response.text
    assert response.json()["updated"] == {"xhttp": 2, "ws": 0}


def test_the_server_still_serves_after_a_restart(client, settings):
    """A second process on the same database sees the rows the first one wrote."""
    from app.main import create_app

    code = create_invite(client.app.state.db)
    creds = client.post("/api/register", json={"invite_code": code}).json()
    client.post(
        "/api/scan",
        json={"results": verify_nodes("xhttp", 2) + verify_nodes("ws", 2, base=80)},
        headers={"Authorization": f"Bearer {creds['api_token']}"},
    )

    with TestClient(create_app(settings)) as restarted:
        subscription = restarted.get(f"/sub/{creds['subscription_token']}")
        assert subscription.status_code == 200
        assert restarted.get("/health").json()["status"] == "ok"
