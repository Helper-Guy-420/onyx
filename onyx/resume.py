"""Resume checkpoints for interrupted Onyx runs.

State is local JSON beside the run report. It stores progress and
results, never cookies, tokens, or auth-file contents.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path


def fingerprint(command: str, details: dict) -> str:
    raw = json.dumps({"command": command, "details": details},
                     sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


def save_checkpoint(path: str | Path, *, command: str, print_id: str,
                    completed: int, total: int, results: list,
                    complete: bool = False) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {
        "command": command,
        "fingerprint": print_id,
        "completed": completed,
        "total": total,
        "complete": complete,
        "results": results,
    }
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    tmp.replace(path)
    return path


def load_checkpoint(path: str | Path) -> dict | None:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def find_resume(out_dir: str | Path, command: str, print_id: str) -> dict | None:
    """Return the newest incomplete checkpoint matching this exact run."""
    root = Path(out_dir)
    if not root.is_dir():
        return None
    matches = []
    for path in root.glob("*/resume-state.json"):
        data = load_checkpoint(path)
        if not data or data.get("complete"):
            continue
        if data.get("command") == command and \
                data.get("fingerprint") == print_id:
            matches.append((path.stat().st_mtime, data))
    if not matches:
        return None
    return max(matches, key=lambda item: item[0])[1]
