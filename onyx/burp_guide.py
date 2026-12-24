"""Guided Burp import check: verify A/B exports before any testing."""
from __future__ import annotations

import re
from pathlib import Path

from .abswap import extract_b_auth, select_candidates
from .burp import load_history


def _summary(label: str, path: str | Path, scope) -> dict:
    path = Path(path)
    if not path.is_file():
        return {"label": label, "path": str(path), "exists": False,
                "items": 0, "in_scope": 0, "authenticated": 0, "error": "file not found"}
    try:
        items = load_history(path)
    except Exception as exc:  # beginner-facing summary, not a crash
        return {"label": label, "path": str(path), "exists": True,
                "items": 0, "in_scope": 0, "authenticated": 0,
                "error": f"could not read export: {exc}"}
    in_scope = [it for it in items if it.get("url") and scope.check(it["url"])[0]]
    authenticated = [it for it in in_scope
                     if re.search(r"(?im)^(cookie|authorization):",
                                  it.get("request") or "")]
    return {"label": label, "path": str(path), "exists": True,
            "items": len(items), "in_scope": len(in_scope),
            "authenticated": len(authenticated), "error": "",
            "_items": items}


def check_burp_import(scope, a_file: str, b_file: str) -> dict:
    a = _summary("Account A", a_file, scope)
    b = _summary("Account B", b_file, scope)
    candidates = []
    b_auth = ""
    if a.get("_items"):
        candidates = select_candidates(a["_items"], scope, False, 100)
    if b.get("_items"):
        b_auth, _item = extract_b_auth(b["_items"], scope)
    ready = bool(a["exists"] and b["exists"] and candidates and b_auth)
    return {"a": a, "b": b, "candidates": len(candidates),
            "b_auth_found": bool(b_auth), "ready": ready}


def render_burp_guide(result: dict) -> str:
    lines = [
        "Guided Burp import check",
        "",
        "Before exporting:",
        "1. Browse the target logged in as account A and open pages that show A's own objects.",
        "2. Export that Burp history as XML or HAR.",
        "3. Repeat in a separate browser/profile as account B. Do not invite B into A's workspace for cross-account testing.",
        "4. Export B's history separately.",
        "",
    ]
    for key in ("a", "b"):
        item = result[key]
        lines.append(f"{item['label']}: {item['path']}")
        if item["error"]:
            lines.append(f"  [FIX] {item['error']}")
        else:
            lines.append(f"  {item['items']} request(s), "
                         f"{item['in_scope']} in scope, "
                         f"{item['authenticated']} authenticated.")
    lines += [
        "",
        f"A/B candidate requests found: {result['candidates']}",
        "Account B session found: " + ("yes" if result["b_auth_found"] else "no"),
        "",
    ]
    if result["ready"]:
        lines.append("Ready. Next command:")
        lines.append("  python3 -m onyx ab-swap --scope scope.json "
                     "--file A-history.xml --auth-file B-history.xml")
        lines.append("What happens next: Onyx shows how many A requests it")
        lines.append("will replay as B and asks before sending anything.")
        lines.append("Replace A-history.xml and B-history.xml with your real")
        lines.append("export filenames if they are different.")
    else:
        lines.append("Not ready yet. Fix the items above, then run this check again.")
        if not result["candidates"]:
            lines.append("- Browse more logged-in pages as A that contain object IDs.")
        if not result["b_auth_found"]:
            lines.append("- Browse logged in as B, then export B's history again.")
    lines.append("This check sent no requests.")
    return "\n".join(lines)
