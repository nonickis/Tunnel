"""Small persisted operation journal for agent backup/restore actions."""

from __future__ import annotations

import json
import os
import threading
import time
import uuid
from pathlib import Path
from typing import Any


class AgentOperationLog:
    def __init__(self, data_dir: Path) -> None:
        self.path = Path(data_dir) / "operations.jsonl"
        self._lock = threading.Lock()

    def append(self, operation_type: str, status: str, detail: str = "") -> dict[str, Any]:
        item = {
            "operation_id": uuid.uuid4().hex,
            "operation_type": operation_type,
            "status": status,
            "detail": str(detail)[:300],
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(item) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
        return item

    def list(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            try:
                lines = self.path.read_text(encoding="utf-8").splitlines()
            except OSError:
                return []
        result = []
        for line in lines[-max(0, min(limit, 500)) :]:
            try:
                item = json.loads(line)
            except ValueError:
                continue
            if isinstance(item, dict):
                result.append(item)
        return result

    def get(self, operation_id: str) -> dict[str, Any] | None:
        return next(
            (item for item in self.list(500) if item.get("operation_id") == operation_id),
            None,
        )


__all__ = ["AgentOperationLog"]
