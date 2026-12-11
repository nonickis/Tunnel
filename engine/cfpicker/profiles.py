"""Profile persistence: public settings in JSON, secrets in the OS keystore."""

from __future__ import annotations

import json
import os
import uuid
from pathlib import Path

from .config import Profile
from .paths import app_data_dir, profile_path, secrets_path
from .secure_store import SecureStoreError, load_secrets, save_secrets


class ProfileStore:
    def __init__(
        self,
        config_path: Path | None = None,
        secret_path: Path | None = None,
    ) -> None:
        self.config_path = config_path or profile_path()
        self.secret_path = secret_path or secrets_path()
        self.warnings: list[str] = []

    def load(self) -> Profile:
        profile = Profile()
        if self.config_path.exists():
            try:
                data = json.loads(self.config_path.read_text(encoding="utf-8"))
                profile = Profile.from_dict(data)
            except (ValueError, KeyError, TypeError) as exc:
                self.warnings.append(f"profile.json ignored: {type(exc).__name__}")
        try:
            profile.apply_secrets(load_secrets(self.secret_path))
        except SecureStoreError as exc:
            self.warnings.append(str(exc))
        self._apply_env(profile)
        return profile

    def save(self, profile: Profile) -> None:
        if not profile.profile_id:
            # One-time assignment: separate profile files must never share the
            # per-profile provider store.  Legacy profile.json keeps using the
            # shared default store until it is saved through this method.
            profile.profile_id = uuid.uuid4().hex
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.config_path.with_suffix(".tmp")
        tmp.write_text(
            json.dumps(profile.public_dict(), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        try:
            tmp.chmod(0o600)
        except OSError:
            pass
        tmp.replace(self.config_path)
        save_secrets(self.secret_path, profile.secrets())

    def _apply_env(self, profile: Profile) -> None:
        profile.api_base = os.environ.get("CFP_API_BASE", profile.api_base)
        profile.api_token = os.environ.get("CFP_API_TOKEN", profile.api_token)
        profile.vless_uuid = os.environ.get("CFP_VLESS_UUID", profile.vless_uuid)
        profile.subscription_token = os.environ.get(
            "CFP_SUBSCRIPTION_TOKEN", profile.subscription_token
        )
        profile.xray_path = os.environ.get("CFP_XRAY", profile.xray_path)
        expected = os.environ.get("CFP_EXPECTED_EXIT_IP")
        if expected:
            profile.e2e.expected_exit_ip = expected.strip() or None
        if os.environ.get("CFP_STAGE1_STRICT") == "0":
            profile.stage1.strict = False


def default_store() -> ProfileStore:
    return ProfileStore(app_data_dir() / "profile.json", app_data_dir() / "secrets.enc")


def mask_secret(value: str) -> str:
    if not value:
        return "<not set>"
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}...{value[-4:]}"
