"""E2eConfig: new Stage 2 settings, validation and profile compatibility."""

from __future__ import annotations

import pytest

from cfpicker.config import E2eConfig, Profile

NEW_FIELDS = {
    "workers": 4,
    "retries": 1,
    "backoff_s": 0.5,
    "max_pairs": 0,
    "shutdown_timeout": 1.0,
    "reuse_permanent": True,
    "checkpoint_every": 1,
}

# A profile written before the new Stage 2 settings existed: only the old keys.
OLD_PROFILE = {
    "version": "0.1.0",
    "api_base": "https://picker.example.test",
    "device_name": "old-device",
    "xray_path": "xray",
    "stage1": {"max_ips": 50, "strict": True},
    "tls": {"concurrency": 32, "timeout": 3.0, "retries": 1},
    "e2e": {
        "workers": 2,
        "top_n": 50,
        "socks_timeout": 5.0,
        "request_timeout": 18.0,
        "test_url": "https://www.cloudflare.com/cdn-cgi/trace",
        "expected_exit_ip": None,
        "strict": True,
        "keep_temp": False,
    },
    "secrets": {"api_token": "old-token", "subscription_token": "", "vless_uuid": ""},
}


def test_defaults_match_the_agreed_stage2_settings():
    cfg = E2eConfig()
    for name, value in NEW_FIELDS.items():
        assert getattr(cfg, name) == value, name
    assert cfg.top_n == 50
    assert cfg.strict is True


def test_profile_without_new_fields_loads_with_defaults():
    data = dict(OLD_PROFILE)
    data["e2e"] = {k: v for k, v in OLD_PROFILE["e2e"].items() if k not in NEW_FIELDS}
    profile = Profile.from_dict(data)
    assert profile.e2e.workers == 4
    assert profile.e2e.retries == 1
    assert profile.e2e.max_pairs == 0
    assert profile.e2e.checkpoint_every == 1
    assert profile.e2e.reuse_permanent is True
    assert profile.e2e.top_n == 50


def test_old_profile_json_still_loads():
    """An untouched old profile keeps its explicit values and gains defaults."""
    profile = Profile.from_dict(OLD_PROFILE)
    assert profile.api_base == "https://picker.example.test"
    assert profile.e2e.workers == 2  # explicit value is preserved
    assert profile.e2e.socks_timeout == 5.0
    assert profile.e2e.request_timeout == 18.0
    assert profile.e2e.strict is True
    assert profile.e2e.top_n == 50
    # New settings that the old file could not know about get their defaults.
    assert profile.e2e.retries == 1
    assert profile.e2e.max_pairs == 0
    assert profile.e2e.shutdown_timeout == 1.0
    assert profile.e2e.checkpoint_every == 1
    assert profile.e2e.backoff_s == 0.5


def test_all_new_fields_load_and_round_trip():
    payload = {
        **NEW_FIELDS,
        "workers": 8,
        "retries": 2,
        "backoff_s": 0.25,
        "max_pairs": 120,
        "shutdown_timeout": 2.0,
        "reuse_permanent": False,
        "checkpoint_every": 5,
        "top_n": 7,
    }
    cfg = E2eConfig.from_dict(payload)
    assert cfg.workers == 8
    assert cfg.retries == 2
    assert cfg.backoff_s == 0.25
    assert cfg.max_pairs == 120
    assert cfg.shutdown_timeout == 2.0
    assert cfg.reuse_permanent is False
    assert cfg.checkpoint_every == 5
    assert cfg.top_n == 7
    assert E2eConfig.from_dict(cfg.to_dict()) == cfg


def test_unknown_keys_are_ignored():
    cfg = E2eConfig.from_dict({"workers": 2, "future_setting": "x"})
    assert cfg.workers == 2


@pytest.mark.parametrize("workers", [0, -1, 33, 64])
def test_workers_out_of_range_is_rejected(workers):
    with pytest.raises(ValueError):
        E2eConfig(workers=workers)


@pytest.mark.parametrize("workers", [1, 32])
def test_workers_boundaries_are_accepted(workers):
    assert E2eConfig(workers=workers).workers == workers


@pytest.mark.parametrize("retries", [-1, 4])
def test_retries_out_of_range_is_rejected(retries):
    with pytest.raises(ValueError):
        E2eConfig(retries=retries)


@pytest.mark.parametrize("retries", [0, 3])
def test_retries_boundaries_are_accepted(retries):
    assert E2eConfig(retries=retries).retries == retries


def test_negative_max_pairs_is_rejected():
    with pytest.raises(ValueError):
        E2eConfig(max_pairs=-1)


def test_zero_max_pairs_means_no_limit():
    assert E2eConfig(max_pairs=0).max_pairs == 0


@pytest.mark.parametrize("value", [0, -3])
def test_checkpoint_every_must_be_positive(value):
    with pytest.raises(ValueError):
        E2eConfig(checkpoint_every=value)


@pytest.mark.parametrize("field", ["backoff_s", "shutdown_timeout"])
@pytest.mark.parametrize("value", [0, -0.5])
def test_backoff_and_shutdown_timeout_must_be_positive(field, value):
    with pytest.raises(ValueError):
        E2eConfig(**{field: value})


def test_legacy_top_n_is_accepted_and_kept():
    cfg = E2eConfig.from_dict({"top_n": 3})
    assert cfg.top_n == 3
    # Loading the config for a later save must not drop the legacy key.
    assert cfg.to_dict()["top_n"] == 3
