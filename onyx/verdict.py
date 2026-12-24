"""Shared response verdicts that suppress common false positives.

A 2xx response is not automatically a candidate. Empty result
containers, pagination/metadata-only bodies, search-term echoes,
error-only JSON, and login pages are classified separately so reports
only flag responses that appear to contain actual data.
"""
from __future__ import annotations

import json
import re

_DATA_KEYS = {
    "_results", "results", "items", "data", "records", "entries",
    "objects", "rows", "hits", "nodes", "edges",
}
_METADATA_KEYS = {
    "_links", "links", "_pagination", "pagination", "meta", "metadata",
    "query", "q", "search", "term", "count", "total", "total_count",
    "page", "per_page", "limit", "offset", "next", "previous",
    "has_more", "cursor", "next_cursor",
}
_ERROR_KEYS = {
    "error", "errors", "message", "detail", "details", "code",
    "status", "title", "type",
}
_LOGIN = re.compile(
    r"<title>[^<]*(log ?in|sign ?in)|type=[\"']password[\"']|"
    r"action=[\"'][^\"']*(log ?in|sign ?in)", re.I)
_EMPTY_CONTAINER = re.compile(
    r'"(?:_results|results|items|data|records|entries|objects|rows|hits)"'
    r'\s*:\s*\[\s*\]', re.I)
_OBJECT_ID = re.compile(r'"(?:id|_id|uuid)"\s*:\s*"?[\w-]{2,}', re.I)


def _is_empty_value(value) -> bool:
    if value is None or value == "" or value == [] or value == {}:
        return True
    if isinstance(value, list):
        return all(_is_empty_value(item) for item in value)
    if isinstance(value, dict):
        return all(_is_empty_value(item) for item in value.values())
    return False


def _json_kind(data) -> str | None:
    """Return empty/candidate for parsed JSON, or None if undecided."""
    if _is_empty_value(data):
        return "empty"
    if isinstance(data, list):
        return "candidate" if any(not _is_empty_value(x) for x in data) else "empty"
    if not isinstance(data, dict):
        return "candidate"

    keys = {str(key).lower() for key in data}
    if keys and keys <= _ERROR_KEYS:
        return "empty"

    data_values = [value for key, value in data.items()
                   if str(key).lower() in _DATA_KEYS]
    if data_values:
        if any(not _is_empty_value(value) for value in data_values):
            return "candidate"
        other_keys = keys - _DATA_KEYS
        if other_keys <= _METADATA_KEYS:
            return "empty"

    if keys and keys <= _METADATA_KEYS:
        return "empty"

    counts = [data[key] for key in data
              if str(key).lower() in {"count", "total", "total_count"}]
    if counts and all(count == 0 for count in counts):
        meaningful = [value for key, value in data.items()
                      if str(key).lower() not in _METADATA_KEYS]
        if all(_is_empty_value(value) for value in meaningful):
            return "empty"

    return "candidate"


def classify_response(status: int, body: str) -> tuple[str, str]:
    """Classify a response as candidate, empty, login, blocked, or other."""
    text = body or ""
    stripped = text.strip()
    if status in (401, 403, 404):
        return "blocked", "blocked"
    if not 200 <= status < 300:
        return "other", "other"
    if _LOGIN.search(text):
        return "login", "login page — session not accepted, nothing leaked"
    if stripped in ("", "[]", "{}", "null"):
        return "empty", "empty 200 — nothing leaked"

    try:
        kind = _json_kind(json.loads(stripped))
    except (ValueError, TypeError):
        kind = None
        # Previews can be truncated. An explicitly empty result container
        # with no object ID in the visible body is still not a candidate.
        if _EMPTY_CONTAINER.search(text) and not _OBJECT_ID.search(text):
            kind = "empty"

    if kind == "empty":
        return "empty", "empty 200 — nothing leaked"
    return "candidate", "CANDIDATE — verify manually"
