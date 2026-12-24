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
    # Some APIs return HTTP 200 with success=0/false and an error object.
    # That is a refusal, not leaked data.
    success = next((value for key, value in data.items()
                    if str(key).lower() == "success"), None)
    if success in (0, False) and "error" in keys:
        return "empty"

    data_values = [value for key, value in data.items()
                   if str(key).lower() in _DATA_KEYS]
    if data_values:
        if any(not _is_empty_value(value) for value in data_values):
            return "candidate"
        other_keys = keys - _DATA_KEYS
        if other_keys <= _METADATA_KEYS | _ERROR_KEYS | {"success"}:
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


_SENSITIVE_KEY = re.compile(
    r'"(?:email|username|name|owner|account|workspace|organization|'
    r'api[_-]?key|token|secret|private|role|permission)"\s*:', re.I)


def assess_confidence(status: int, body: str, context: str = "generic") -> dict:
    """Explain how strongly a response looks like a real candidate.

    The score is deliberately capped below 100: Onyx can rank evidence,
    but only a person can prove the data belonged to someone else or
    should not have been visible.
    """
    kind, _verdict = classify_response(status, body)
    text = body or ""
    if kind == "blocked":
        return {"score": 5, "label": "Low",
                "why": "The server blocked the request, so no data was shown.",
                "next_step": "No action needed unless you expected this account to have access."}
    if kind == "empty":
        return {"score": 10, "label": "Low",
                "why": "The request succeeded, but the response contained no actual records.",
                "next_step": "Treat this as a false alarm unless the full response shows data Onyx could not see."}
    if kind == "login":
        return {"score": 10, "label": "Low",
                "why": "The server returned a login page instead of the requested data.",
                "next_step": "Check that the test account is still signed in, then try again only if needed."}
    if kind != "candidate":
        return {"score": 20, "label": "Low",
                "why": "The response was unusual, but it did not clearly contain protected data.",
                "next_step": "Look at the status and response manually before treating this as a finding."}

    score = 45
    reasons = ["the server returned a successful response with apparent data"]
    try:
        parsed = json.loads(text.strip())
    except (ValueError, TypeError):
        parsed = None
    if isinstance(parsed, (dict, list)):
        score += 15
        reasons.append("the response contains structured records")
    if _OBJECT_ID.search(text):
        score += 15
        reasons.append("it includes an object ID")
    if _SENSITIVE_KEY.search(text):
        score += 10
        reasons.append("it includes account or identity fields")
    if len(text) >= 500:
        score += 5
        reasons.append("the response is substantial, not just a status message")

    if context == "ab_swap":
        score += 10
        reasons.append("account B received data from account A's object request")
        next_step = ("Confirm the data belongs to account A, then repeat once "
                     "cleanly as B before reporting.")
    elif context == "probe":
        score += 5
        reasons.append("the endpoint is on Onyx's sensitive-endpoint list")
        next_step = ("Check whether this account should be allowed to see "
                     "these records, and compare with what the normal UI shows.")
    elif context == "aggress":
        score += 5
        reasons.append("a changed request format or trusted header still returned data")
        next_step = ("Compare this with the normal blocked request to prove "
                     "the change made the difference.")
    else:
        next_step = "Verify who owns the data and whether this account should see it."

    score = min(score, 95)
    label = "High" if score >= 75 else "Medium" if score >= 50 else "Low"
    why = "; ".join(reasons)
    return {"score": score, "label": label,
            "why": why[0].upper() + why[1:] + ".",
            "next_step": next_step}
