#!/usr/bin/env python3
"""Small adb UI helper: dump on-screen texts or tap an element by its text.

Used only for manual verification of the app on the test phone.

    py -3 tools/adb_ui.py list
    py -3 tools/adb_ui.py tap "Подписки"
    py -3 tools/adb_ui.py type "vless://..."
"""

import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

ADB = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Android", "Sdk", "platform-tools", "adb.exe")


def adb(*args: str) -> str:
    result = subprocess.run(
        [ADB, *args], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=90
    )
    return result.stdout or ""


def dump() -> ET.Element:
    adb("shell", "uiautomator", "dump", "/sdcard/ui.xml")
    raw = adb("shell", "cat", "/sdcard/ui.xml")
    start = raw.find("<?xml")
    return ET.fromstring(raw[start:] if start >= 0 else raw)


def center(bounds: str) -> tuple[int, int]:
    x1, y1, x2, y2 = (int(v) for v in re.findall(r"-?\d+", bounds))
    return (x1 + x2) // 2, (y1 + y2) // 2


def nodes(root: ET.Element):
    for node in root.iter("node"):
        text = node.get("text") or node.get("content-desc") or ""
        if text.strip():
            yield text.strip(), node.get("bounds", "")


def clickable_box(root: ET.Element, target: ET.Element) -> str:
    """Nearest clickable ancestor of a label, so taps reach the real control."""
    parents = {child: parent for parent in root.iter() for child in parent}
    node: ET.Element | None = target
    while node is not None:
        if node.get("clickable") == "true":
            return node.get("bounds", "")
        node = parents.get(node)
    return target.get("bounds", "")


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    command = sys.argv[1]
    if command == "list":
        for text, bounds in nodes(dump()):
            print(f"{bounds:24} {text}")
        return 0
    if command == "tap":
        needle = sys.argv[2]
        exact = needle.startswith("=")
        if exact:
            needle = needle[1:]
        root = dump()
        for node in root.iter("node"):
            text = (node.get("text") or node.get("content-desc") or "").strip()
            match = text.lower() == needle.lower() if exact else needle.lower() in text.lower()
            if text and match:
                x, y = center(clickable_box(root, node))
                adb("shell", "input", "tap", str(x), str(y))
                print(f"tapped {text!r} at {x},{y}")
                return 0
        print(f"not found: {needle}")
        return 1
    if command == "type":
        # adb joins the arguments and hands the line to the device shell, so the
        # value has to stay quoted there: links contain & and ? .
        adb("shell", "input", "text", "'" + sys.argv[2].replace("'", "") + "'")
        print("typed")
        return 0
    print(f"unknown command {command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
