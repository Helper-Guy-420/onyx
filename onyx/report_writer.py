"""Turn an evidence pack into a beginner-friendly report draft."""
from __future__ import annotations

import re
from pathlib import Path

from .compare import extract_candidates
from .evidence import redact


def build_report(evidence_text: str, title: str = "",
                 impact: str = "", fix: str = "") -> str:
    candidates = sorted(extract_candidates(evidence_text))
    title = title.strip() or "Candidate finding — verify before reporting"
    lines = [
        f"# {title}",
        "",
        "## Summary",
        "",
        "Describe the weakness in one or two plain sentences. Name the "
        "affected feature and which account could reach data or functions "
        "it should not reach.",
        "",
        "## Affected asset",
        "",
    ]
    lines += [f"- {candidate}" for candidate in candidates] or [
        "- Add the exact URL/endpoint here."]
    lines += [
        "",
        "## Steps to reproduce",
        "",
        "1. Sign in as account A and create/open A's private object.",
        "2. Sign in as unrelated account B.",
        "3. Send the request below as B.",
        "4. Observe the response and compare it with what B should receive.",
        "",
        "## Evidence",
        "",
        "Paste the smallest redacted request/response that proves the issue. "
        "Remove cookies, tokens, passwords, and personal data.",
        "",
        "```text",
        redact(evidence_text.strip())[:3000],
        "```",
        "",
        "## Impact",
        "",
        impact.strip() or (
            "Explain what an attacker could learn or do, whose data is "
            "affected, and whether account creation is required."),
        "",
        "## Recommended fix",
        "",
        fix.strip() or (
            "Check authorization on the server for every object and "
            "function. Deny by default and return 403 or 404 when the "
            "signed-in account does not own the object."),
        "",
        "## Before submitting",
        "",
        "- [ ] I reproduced this cleanly once more.",
        "- [ ] Both accounts are mine and the target is in scope.",
        "- [ ] Secrets and personal data are removed.",
        "- [ ] I checked the program rules and duplicate policy.",
    ]
    return "\n".join(lines)


def write_report(evidence_path: str | Path, out_path: str | Path,
                 title: str = "", impact: str = "", fix: str = "") -> Path:
    evidence = Path(evidence_path).read_text(
        encoding="utf-8", errors="replace")
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(build_report(evidence, title, impact, fix) + "\n",
                   encoding="utf-8")
    return out
