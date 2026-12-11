"""The diagnostics bundle must be safe to paste into a chat.

A report is only useful if it can be shared, so the collector is tested for what
it must *never* contain: UUIDs, subscription URIs, passwords, private keys and
any value registered as a secret.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import vpn_diagnostics  # noqa: E402

from cfpicker.vpn.redact import Redactor  # noqa: E402

UUID = "11111111-1111-4111-8111-111111111111"
URI = "vless://" + UUID + "@vps.example.com:443?security=reality#demo"


def test_a_uuid_inside_a_string_is_scrubbed():
    assert UUID not in vpn_diagnostics.scrub(f"client id {UUID}")


def test_a_subscription_uri_is_scrubbed():
    cleaned = vpn_diagnostics.scrub(URI)
    assert "vless://" not in cleaned
    assert UUID not in cleaned


def test_private_keys_and_passwords_are_scrubbed():
    text = "password=hunter2\n-----BEGIN PRIVATE KEY-----\nMIIEvQ\n-----END PRIVATE KEY-----"
    cleaned = vpn_diagnostics.scrub(text)
    assert "hunter2" not in cleaned
    assert "MIIEvQ" not in cleaned


def test_secret_keys_are_scrubbed_whatever_the_value_looks_like():
    cleaned = vpn_diagnostics.scrub({"token": "abc", "api_key": "xyz", "routes": 44})
    assert cleaned == {"token": "[redacted]", "api_key": "[redacted]", "routes": 44}


def test_nested_structures_are_scrubbed():
    cleaned = vpn_diagnostics.scrub({"profiles": [{"uuid": UUID, "name": "demo"}]})
    assert cleaned["profiles"][0] == {"uuid": "[redacted]", "name": "demo"}


def test_registered_secrets_never_reach_the_text_report():
    redactor = Redactor([UUID, "super-secret-value"])
    text = redactor.text(f"uuid {UUID} key super-secret-value")
    assert UUID not in text
    assert "super-secret-value" not in text
