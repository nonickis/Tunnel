from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
for path in (ROOT / "engine", ROOT / "server", ROOT):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from app.config import Settings  # noqa: E402
from app.main import create_app  # noqa: E402

ADMIN_TOKEN = "test-admin-token-value"
ADMIN_HEADERS = {"X-Admin-Token": ADMIN_TOKEN}


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        db_path=tmp_path / "picker.db",
        admin_token=ADMIN_TOKEN,
        token_pepper="test-pepper",
        session_secret="test-session-secret",
        public_base_url="https://picker.example.test",
        environment="test",
        register_limit=1000,
        scan_limit=1000,
        sub_limit=1000,
        admin_login_limit=1000,
    )


@pytest.fixture
def app(settings: Settings):
    application = create_app(settings)
    return application


@pytest.fixture
def client(app):
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def invite(client) -> str:
    response = client.post(
        "/admin/api/invites",
        json={"max_uses": 10, "ttl_hours": 24, "note": "test"},
        headers=ADMIN_HEADERS,
    )
    assert response.status_code == 200, response.text
    return response.json()["code"]


def register(client, code: str, name: str = "tester") -> dict:
    response = client.post(
        "/api/register",
        json={"invite_code": code, "device_name": name},
    )
    assert response.status_code == 200, response.text
    return response.json()


@pytest.fixture
def account(client, invite) -> dict:
    return register(client, invite, "alpha")


def auth(account: dict) -> dict[str, str]:
    return {"Authorization": f"Bearer {account['api_token']}"}
