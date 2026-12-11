"""Encrypted per-server SSH credential storage.

Only this module touches SSH secrets.  The registry stores a ``credential_ref``
and never imports password/key material.  The secure store extension keeps the
existing profile secrets format intact.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from ..secure_store import SecureStoreError, load_payload, save_payload
from .errors import ServerRegistryError


@dataclass(frozen=True)
class SSHCredentials:
    """Secret material used for exactly one connection attempt."""

    password: str = ""
    private_key: str = ""
    passphrase: str = ""

    def __post_init__(self) -> None:
        if self.private_key and self.password:
            raise ValueError("use either a password or a private key, not both")

    def to_payload(self) -> dict[str, str]:
        return {
            "password": self.password,
            "private_key": self.private_key,
            "passphrase": self.passphrase,
        }

    @classmethod
    def from_payload(cls, payload: dict[str, str]) -> "SSHCredentials":
        return cls(
            password=str(payload.get("password") or ""),
            private_key=str(payload.get("private_key") or ""),
            passphrase=str(payload.get("passphrase") or ""),
        )

    def __repr__(self) -> str:  # never expose material through repr/logs
        return (
            "SSHCredentials(password=<set>"
            if self.password
            else "SSHCredentials(password="
            + ("<not set>" if not self.private_key else "<not used>")
        ) + (
            ", private_key=<set>, passphrase=" + ("<set>" if self.passphrase else "<not set>") + ")"
            if self.private_key
            else ")"
        )


class ServerCredentialStore:
    def __init__(self, root: Path | str) -> None:
        self.root = Path(root)

    def _path(self, credential_ref: str) -> Path:
        if (
            not credential_ref
            or "/" in credential_ref
            or "\\" in credential_ref
            or ".." in credential_ref
            or credential_ref in {".", ".."}
        ):
            raise ServerRegistryError("invalid credential reference")
        return self.root / credential_ref / "credentials.enc"

    def save(self, credential_ref: str, credentials: SSHCredentials) -> None:
        save_payload(self._path(credential_ref), credentials.to_payload())

    def load(self, credential_ref: str) -> SSHCredentials:
        try:
            return SSHCredentials.from_payload(load_payload(self._path(credential_ref)))
        except SecureStoreError as exc:
            raise ServerRegistryError(str(exc)) from None

    def has(self, credential_ref: str) -> bool:
        try:
            return self._path(credential_ref).is_file()
        except ServerRegistryError:
            return False

    def delete(self, credential_ref: str) -> None:
        path = self._path(credential_ref)
        if path.exists():
            path.unlink()


__all__ = ["SSHCredentials", "ServerCredentialStore"]
