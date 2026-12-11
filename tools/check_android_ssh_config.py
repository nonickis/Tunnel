#!/usr/bin/env python3
"""Fail early when Android packaging silently loses SSH support."""

from __future__ import annotations

import re
import sys
from pathlib import Path


def main() -> int:
    spec = Path("android/buildozer.spec")
    text = spec.read_text(encoding="utf-8")
    errors: list[str] = []
    for package in ("paramiko", "cryptography", "openssl", "pyopenssl"):
        if package not in text:
            errors.append(f"missing {package} requirement")
    match = re.search(r"^android\.minapi\s*=\s*(\d+)", text, re.MULTILINE)
    if not match or int(match.group(1)) < 26:
        errors.append("android.minapi must be at least 26")
    if "0.0.0.0" in text:
        errors.append("buildozer.spec must not bind a public wildcard")
    if "source.include_exts" not in text:
        errors.append("source.include_exts is missing")
    if errors:
        for error in errors:
            print(f"android SSH config: {error}", file=sys.stderr)
        return 1
    print("android SSH config: paramiko/cryptography/ABI requirements present")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
