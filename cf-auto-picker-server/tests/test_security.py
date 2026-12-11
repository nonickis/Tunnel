"""Security properties of the standalone package.

These are source-level and configuration-level guarantees, not a mock of a
scanner: no production hostname, address or secret may appear in the shipped
application, and the API may not gain an execution endpoint.
"""

from __future__ import annotations

import pathlib
import re

import pytest

from app.config import ConfigError, Settings

PACKAGE = pathlib.Path(__file__).resolve().parents[1]

SHIPPED = (
    list((PACKAGE / "app").glob("*.py"))
    + list((PACKAGE / "migrations").glob("*.sql"))
    + list(PACKAGE.glob("*.sh"))
    + list((PACKAGE / "installer").glob("*"))
    + [PACKAGE / "systemd" / "cf-auto-picker.service.in", PACKAGE / ".env.example"]
)

PRODUCTION_MARKERS = [
    "dontpanicma",
    "203.0.113.10",
    "203.0.113.14",
    "203.0.113.21",
    "30626",
]

EXECUTION_MARKERS = ["subprocess", "os.system", "os.popen", "pty.spawn", "shell=True"]


def read(path: pathlib.Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def test_no_production_identifiers_in_shipped_files():
    problems = []
    for path in SHIPPED:
        if not path.is_file():
            continue
        text = read(path).lower()
        for marker in PRODUCTION_MARKERS:
            if marker.lower() in text:
                problems.append(f"{path.relative_to(PACKAGE)}: {marker}")
    assert not problems, "production identifiers leaked: " + ", ".join(problems)


def test_no_shell_execution_in_application_code():
    problems = []
    for path in (PACKAGE / "app").glob("*.py"):
        text = read(path)
        for marker in EXECUTION_MARKERS:
            if marker in text:
                problems.append(f"{path.name}: {marker}")
    assert not problems, "application can execute commands: " + ", ".join(problems)


def test_no_execution_routes():
    from app.main import create_app
    from conftest import make_settings

    settings = make_settings(pathlib.Path("/tmp/cfp-routes-test"))
    app = create_app(settings)
    paths = {route.path for route in app.routes if hasattr(route, "path")}
    forbidden = [p for p in paths if re.search(r"(exec|shell|spawn|command|/run$)", p)]
    assert not forbidden, f"unexpected endpoints: {forbidden}"
    assert paths <= {
        "/health",
        "/api/version",
        "/api/register",
        "/api/scan",
        "/api/me",
        "/api/pool",
        "/api/admin/devices",
        "/api/admin/invite",
        "/sub/{token}",
        "/openapi.json",
        "/docs",
        "/docs/oauth2-redirect",
        "/redoc",
    }


def test_default_listener_is_loopback():
    assert Settings().bind_host == "127.0.0.1"


def test_public_bind_requires_explicit_opt_in():
    settings = Settings(token_pepper="x" * 32, sni="example.test", bind_host="0.0.0.0")
    with pytest.raises(ConfigError, match="loopback"):
        settings.validate()
    settings.allow_public_bind = True
    settings.validate()


def test_pepper_is_required():
    with pytest.raises(ConfigError):
        Settings(sni="example.test").validate()
    with pytest.raises(ConfigError, match="16"):
        Settings(token_pepper="short", sni="example.test").validate()


def test_sni_is_required():
    with pytest.raises(ConfigError, match="CFP_SNI"):
        Settings(token_pepper="x" * 32).validate()


def test_environment_file_example_has_no_secrets():
    text = read(PACKAGE / ".env.example")
    values = dict(
        line.split("=", 1) for line in text.splitlines() if line and not line.startswith("#") and "=" in line
    )
    assert values["CFP_TOKEN_PEPPER"] == ""
    assert values["CFP_ADMIN_TOKEN"] == ""
    assert values["CFP_SNI"] == "example.com"


def test_tokens_are_stored_hashed(client, db, register):
    creds = register()
    row = db.one("SELECT * FROM devices")
    assert creds["api_token"] not in (row["scan_token_hash"], row["sub_token_hash"])
    assert len(row["scan_token_hash"]) == 64
    assert row["uuid"] == creds["vless_uuid"]


def test_failed_auth_does_not_log_the_token(client, caplog, register):
    creds = register()
    secret = creds["api_token"]
    with caplog.at_level("DEBUG"):
        client.post(
            "/api/scan",
            json={"results": []},
            headers={"Authorization": "Bearer " + secret[:-4] + "xxxx"},
        )
    assert secret[:-4] not in caplog.text


def test_backup_and_install_scripts_never_print_the_env_file():
    for name in ("install.sh", "backup.sh", "update.sh", "restore.sh"):
        text = read(PACKAGE / name)
        assert 'cat "$ENV_FILE"' not in text, f"{name} prints the configuration"
    backup = read(PACKAGE / "backup.sh")
    assert "sha256" in backup and "manifest" in backup


def test_systemd_template_runs_as_a_dedicated_user():
    unit = read(PACKAGE / "systemd" / "cf-auto-picker.service.in")
    assert "User=__USER__" in unit and "User=root" not in unit
    assert "NoNewPrivileges=true" in unit
    assert "ProtectSystem=strict" in unit
    assert "127.0.0.1" not in unit  # the address comes from the environment
