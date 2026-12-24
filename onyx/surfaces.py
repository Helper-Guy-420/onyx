"""Workflow surface mapper: label risky areas in Burp history."""
from __future__ import annotations

import re
from collections import defaultdict
from urllib.parse import urlparse

CATEGORIES = [
    ("Admin / settings", r"admin|settings|roles?|permissions?|members?|team|workspace|organization",
     "Check member vs owner/admin access with role-matrix testing."),
    ("Export / download", r"export|download|report|backup|archive|csv|pdf",
     "Check outsider/member cannot export owner data."),
    ("Share / invite", r"share|invite|invitation|join|link|public",
     "Check invite/share links cannot be reused or guessed."),
    ("Upload / import", r"upload|import|attachment|file|document|media",
     "Check file type, ownership, and who can download it back."),
    ("Webhook / integration", r"webhook|integration|api[-_]?key|token|oauth|app|connection",
     "Check token scopes and who can create or see secrets."),
    ("Billing", r"billing|invoice|payment|subscription|plan|checkout",
     "Check member cannot see/change owner billing."),
    ("Account recovery", r"password|reset|recover|mfa|2fa|otp|verify|email",
     "Check reset/email-change flow carefully and slowly."),
    ("API objects", r"/api/|/v\d+/|graphql",
     "Check object IDs with A/B and role-matrix testing."),
]


def map_surfaces(items, scope=None) -> dict:
    found = defaultdict(list)
    seen = set()
    for item in items:
        url = item.get("url") or ""
        if not url or (scope is not None and not scope.check(url)[0]):
            continue
        parsed = urlparse(url)
        haystack = f"{parsed.path}?{parsed.query}".lower()
        for name, pattern, _advice in CATEGORIES:
            if re.search(pattern, haystack):
                key = (name, item.get("method", "GET").upper(), url)
                if key not in seen:
                    seen.add(key)
                    found[name].append({"method": key[1], "url": url})
    return dict(found)


def render_surfaces(found: dict, program: str) -> str:
    lines = [
        f"# Workflow surface map — {program}",
        "",
        "Onyx read your Burp history locally and labelled risky workflow areas.",
        "This sent no requests. Use it to decide what to test first.",
        "",
    ]
    if not found:
        lines += [
            "No risky workflow surfaces found yet.",
            "Browse more logged-in pages as A: settings, members, exports,",
            "sharing, uploads, billing, API keys, and account recovery.",
            "",
            "Next step: export Burp history again, then rerun surfaces.",
        ]
        return "\n".join(lines) + "\n"
    advice = {name: text for name, _pattern, text in CATEGORIES}
    for name, _pattern, _text in CATEGORIES:
        entries = found.get(name) or []
        if not entries:
            continue
        lines += [f"## {name} ({len(entries)})", "", advice[name], ""]
        for entry in entries[:20]:
            lines.append(f"- {entry['method']} {entry['url']}")
        if len(entries) > 20:
            lines.append(f"- ...and {len(entries) - 20} more")
        lines.append("")
    lines += [
        "Next step: run role-matrix testing on the highest-risk areas first:",
        "  python3 -m onyx roles --scope scope.json --file A-history.xml --outsider-file B-history.xml --member-file C-history.xml",
    ]
    return "\n".join(lines) + "\n"
