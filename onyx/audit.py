"""Append-only JSONL audit log.

Every action, scope decision, checkpoint approval/denial, and tool
invocation is recorded with a UTC timestamp, one JSON object per line.
The log is never rewritten — only appended to.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path


class AuditLog:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # Open in append mode once; each event is flushed immediately so a
        # crash mid-run still leaves a usable trail.
        self._fh = self.path.open("a", encoding="utf-8")

    def log(self, event: str, **fields) -> dict:
        record = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "event": event,
            **fields,
        }
        self._fh.write(json.dumps(record, default=str) + "\n")
        self._fh.flush()
        return record

    def close(self) -> None:
        if not self._fh.closed:
            self._fh.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
