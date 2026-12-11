"""Fixtures for the standalone server tests.

The package lives in a hyphenated directory, so the package root is added to
``sys.path`` here; nothing outside ``cf-auto-picker-server/`` is imported.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
if str(PACKAGE_ROOT) in sys.path:
    sys.path.remove(str(PACKAGE_ROOT))
sys.path.insert(0, str(PACKAGE_ROOT))

# The repository also has a ``server/app`` package that the root pytest config
# puts on sys.path.  When both suites run in one session, make sure ``app``
# resolves to this standalone package.
_existing = sys.modules.get("app")
if _existing is not None and not str(getattr(_existing, "__file__", "")).startswith(
    str(PACKAGE_ROOT)
):
    for _name in [name for name in sys.modules if name == "app" or name.startswith("app.")]:
        del sys.modules[_name]

from app.config import Settings  # noqa: E402
from app.db import Database  # noqa: E402
from app.security import hash_token, iso_after_hours, new_token, utcnow  # noqa: E402

PEPPER = "test-pepper-0123456789abcdef"


def make_settings(tmp_path: Path, **overrides) -> Settings:
    settings = Settings(
        data_dir=tmp_path,
        db_path=tmp_path / "data.sqlite3",
        token_pepper=PEPPER,
        sni="example.test",
        public_base_url="https://picker.example.test",
        admin_token="admin-test-token",
        environment="test",
    )
    for key, value in overrides.items():
        setattr(settings, key, value)
    settings.validate()
    return settings


@pytest.fixture()
def settings(tmp_path):
    return make_settings(tmp_path)


@pytest.fixture()
def db(settings) -> Database:
    database = Database(settings.db_path)
    database.migrate()
    return database


@pytest.fixture()
def client(settings):
    from fastapi.testclient import TestClient

    from app.main import create_app

    with TestClient(create_app(settings)) as test_client:
        yield test_client


def create_invite(db: Database, *, hours: float = 24.0, pepper: str = PEPPER) -> str:
    code = new_token("invite")
    with db.tx() as tx:
        tx.execute(
            "INSERT INTO registration_invites (invite_hash, created_at, expires_at)"
            " VALUES (?, ?, ?)",
            (hash_token(pepper, code), utcnow(), iso_after_hours(hours)),
        )
    return code


@pytest.fixture()
def register(client, db):
    def _register(label: str = "phone") -> dict:
        code = create_invite(db)
        response = client.post(
            "/api/register", json={"invite_code": code, "device_name": label}
        )
        assert response.status_code == 200, response.text
        return response.json()

    return _register


def verify_nodes(transport: str, count: int, *, base: int = 10, latency: float = 100.0):
    return [
        {
            "transport": transport,
            "ip": f"104.16.{base}.{index + 1}",
            "latency_ms": latency + index,
            "e2e_ok": True,
        }
        for index in range(count)
    ]
