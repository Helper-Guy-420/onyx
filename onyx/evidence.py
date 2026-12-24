"""Beginner evidence packs: clean candidate reports with secrets removed."""
from __future__ import annotations

import re

_SECRET = re.compile(
    r"(?i)\b(cookie|authorization|api[_-]?key|access[_-]?token|"
    r"refresh[_-]?token|session[_-]?token|password|secret|token)"
    r"(\s*[:=]\s*)([^\s,;\"']+|\"[^\"]*\"|'[^']*')")
_BEARER = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")


def redact(text: str) -> str:
    text = _BEARER.sub("Bearer [REDACTED]", text or "")
    return _SECRET.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", text)


def render_evidence_pack(title: str, program: str, candidates: list[dict]) -> str:
    ordered = sorted(
        candidates,
        key=lambda r: r.get("confidence", {}).get("score", 0),
        reverse=True)
    lines = [
        f"# Evidence pack — {title}",
        "",
        f"Program: {program}",
        f"Candidates to verify: {len(ordered)}",
        "",
        "A candidate is not proof. Use this pack to verify who owns the "
        "data, whether the test account should see it, and whether the "
        "result repeats cleanly.",
        "",
    ]
    if not ordered:
        lines += ["No candidates were found in this run.", ""]
    for number, result in enumerate(ordered, 1):
        method = result.get("method", "GET")
        url = result.get("url", "")
        status = result.get("swap_status", result.get("status", ""))
        length = result.get("swap_length", result.get("length", ""))
        conf = result.get("confidence") or {}
        lines += [
            f"## Candidate {number}: {method} {url}",
            "",
            f"- Response: HTTP {status} ({length} bytes)",
        ]
        if conf:
            lines += [
                f"- Confidence: **{conf['label']} ({conf['score']}/100)**",
                f"- Why Onyx flagged it: {conf['why']}",
                f"- Next step: {conf['next_step']}",
            ]
        preview = redact(result.get("preview", ""))[:600]
        if preview:
            lines += ["", "Response preview (secrets redacted):", "",
                      "```text", preview, "```"]
        lines += [
            "",
            "Verification checklist:",
            "- [ ] Confirm which account owns this data.",
            "- [ ] Confirm the test account should not have access.",
            "- [ ] Repeat once cleanly and record the result.",
            "- [ ] Check the program rules before reporting.",
            "- [ ] Remove cookies, tokens, and personal data from any report.",
            "",
        ]
    return "\n".join(lines)
