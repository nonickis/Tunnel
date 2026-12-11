"""Secret redaction shared by the runtime, diagnostics and the config writer.

The redactor is value-driven, not pattern-driven: it is seeded with the exact
secret strings taken from :class:`ClientIdentity` (UUID, password, short id
peers) and replaces those substrings everywhere.  That way a UUID never
appears in stderr tails, diagnostics reports or log lines, even when Xray
echoes it in an error message.
"""

from __future__ import annotations

import re
from typing import Any, Iterable

MASK = "<redacted>"

#: Minimum length a value must have before it is treated as a secret to mask.
#: Shorter values (e.g. an empty method name) would corrupt unrelated text.
_MIN_SECRET_LENGTH = 4

#: Well-known secret-shaped keys, masked by name when value-based redaction is
#: not available (imported raw panel JSON, third-party error strings).
_SECRET_KEY_PATTERN = re.compile(
    r"(?i)\b(id|uuid|password|passwd|secret|private[_\-]?key|public[_\-]?key|pbk|short[_\-]?id|"
    r"sid|token|api[_\-]?key|psk|key)\b"
)

#: ``vless://uuid@host`` style URIs pasted into error text.
_URI_CREDENTIAL = re.compile(r"(?i)\b(vless|vmess|trojan|ss|socks)://[^\s/@]+@")


class Redactor:
    """Collect secrets and mask them in arbitrary text/structures."""

    def __init__(self, secrets: Iterable[str] = ()) -> None:
        self._values: list[str] = []
        self.extend(secrets)

    def extend(self, secrets: Iterable[str]) -> None:
        for value in secrets:
            text = str(value or "")
            if len(text) < _MIN_SECRET_LENGTH:
                continue
            if text in self._values:
                continue
            self._values.append(text)
        # Longest first so a UUID is replaced before any shorter prefix of it.
        self._values.sort(key=len, reverse=True)

    @property
    def values(self) -> tuple[str, ...]:
        return tuple(self._values)

    def text(self, value: Any) -> str:
        text = str(value if value is not None else "")
        for secret in self._values:
            if secret in text:
                text = text.replace(secret, MASK)
        text = _URI_CREDENTIAL.sub(lambda match: f"{match.group(1)}://{MASK}@", text)
        return text

    def structure(self, value: Any) -> Any:
        """Deep-copy a JSON-like structure with every secret masked."""
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, dict):
            return {str(k): self.structure(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [self.structure(item) for item in value]
        return value


def identity_secrets(identity: Any) -> list[str]:
    """Every value that must never be logged for one :class:`ClientIdentity`."""
    values: list[str] = []
    if identity is None:
        return values
    for attribute in ("value",):
        candidate = getattr(identity, attribute, "")
        if candidate:
            values.append(str(candidate))
    extra = getattr(identity, "extra", None)
    if isinstance(extra, dict):
        for key, item in extra.items():
            if str(key).lower() in {"method", "flow"}:
                continue
            if item:
                values.append(str(item))
    return values


def looks_secret_key(name: str) -> bool:
    return bool(_SECRET_KEY_PATTERN.search(str(name or "")))


__all__ = [
    "MASK",
    "Redactor",
    "identity_secrets",
    "looks_secret_key",
]
