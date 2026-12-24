"""Local false-alarm memory: confirmed harmless candidates stay quiet."""
from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import urlparse

_ID_SEGMENT = re.compile(
    r"^(?:\d+|[0-9a-f]{8}-[0-9a-f-]{27,}|[a-z]{2,}_[a-z0-9]{4,})$", re.I)
DEFAULT_PATH = ".onyx-false-alarms.json"


def pattern_for(method: str, url: str) -> dict:
    parsed = urlparse(url)
    segments = []
    for segment in parsed.path.split("/"):
        segments.append("{id}" if _ID_SEGMENT.match(segment) else segment)
    return {
        "method": (method or "GET").upper(),
        "host": (parsed.hostname or "").lower(),
        "path": "/".join(segments) or "/",
    }


def load_false_alarms(path: str | Path = DEFAULT_PATH) -> list[dict]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return data if isinstance(data, list) else []


def save_false_alarms(items: list[dict], path: str | Path = DEFAULT_PATH) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(items, indent=2) + "\n", encoding="utf-8")
    return path


def add_false_alarm(method: str, url: str, reason: str = "",
                    path: str | Path = DEFAULT_PATH) -> dict:
    items = load_false_alarms(path)
    item = {**pattern_for(method, url), "reason": reason.strip()}
    items = [old for old in items
             if {k: old.get(k) for k in ("method", "host", "path")} !=
             {k: item[k] for k in ("method", "host", "path")}]
    items.append(item)
    save_false_alarms(items, path)
    return item


def remove_false_alarm(method: str, url: str,
                       path: str | Path = DEFAULT_PATH) -> bool:
    items = load_false_alarms(path)
    target = pattern_for(method, url)
    kept = [old for old in items
            if {k: old.get(k) for k in ("method", "host", "path")} != target]
    save_false_alarms(kept, path)
    return len(kept) != len(items)


def is_false_alarm(method: str, url: str, items: list[dict]) -> dict | None:
    target = pattern_for(method, url)
    for item in items:
        if {k: item.get(k) for k in ("method", "host", "path")} == target:
            return item
    return None


def suppress_false_alarms(results: list[dict], items: list[dict]) -> list[dict]:
    for result in results:
        match = is_false_alarm(result.get("method", "GET"),
                               result.get("url", ""), items)
        if match and str(result.get("verdict", "")).startswith("CANDIDATE"):
            result["verdict"] = "known false alarm — suppressed"
            result["confidence"] = {
                "score": 5, "label": "Low",
                "why": "You previously confirmed this pattern is harmless"
                       + (f": {match['reason']}" if match.get("reason") else "."),
                "next_step": "No action needed unless the response changes.",
            }
    return results
