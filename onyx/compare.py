"""Compare two Onyx reports: what is new, gone, or still present."""
from __future__ import annotations

import re
from pathlib import Path

_CANDIDATE = re.compile(
    r"(?im)^[-#\s]*\*{0,2}(GET|POST|PUT|PATCH|DELETE|HEAD)\s+"
    r"(https?://[^\s*|]+)")
_URL = re.compile(r"https?://[^\s*|)]+")


def extract_candidates(text: str) -> set[str]:
    found = {f"{method.upper()} {url.rstrip('.,')}"
             for method, url in _CANDIDATE.findall(text or "")}
    if found:
        return found
    return {f"GET {url.rstrip('.,')}" for url in _URL.findall(text or "")}


def compare_reports(old_text: str, new_text: str) -> dict:
    old = extract_candidates(old_text)
    new = extract_candidates(new_text)
    return {
        "new": sorted(new - old),
        "gone": sorted(old - new),
        "still": sorted(old & new),
        "old_count": len(old),
        "new_count": len(new),
    }


def compare_files(old_path: str | Path, new_path: str | Path) -> dict:
    return compare_reports(
        Path(old_path).read_text(encoding="utf-8", errors="replace"),
        Path(new_path).read_text(encoding="utf-8", errors="replace"))


def render_comparison(result: dict, old_name: str, new_name: str) -> str:
    lines = [
        "Onyx report comparison",
        "",
        f"Old report: {old_name} ({result['old_count']} candidate(s))",
        f"New report: {new_name} ({result['new_count']} candidate(s))",
        "",
        f"## New in the latest run ({len(result['new'])})",
    ]
    lines += [f"- {item}" for item in result["new"]] or ["- none"]
    lines += ["", f"## Gone since the old run ({len(result['gone'])})"]
    lines += [f"- {item}" for item in result["gone"]] or ["- none"]
    lines += ["", f"## Still present ({len(result['still'])})"]
    lines += [f"- {item}" for item in result["still"]] or ["- none"]
    lines += [
        "",
        "What this means:",
        "- New: appeared in the latest run. Verify ownership and access first.",
        "- Gone: no longer appeared. It may be fixed, blocked, an expired",
        "  session, or simply not tested the same way.",
        "- Still present: appeared in both runs. Verify it once cleanly.",
        "",
        "Next step: open the newest evidence-pack.md and work through its",
        "verification checklist. If a candidate is harmless, remember it with:",
        "  python3 -m onyx false-alarm add --url <candidate-url> --reason \"why it is harmless\"",
    ]
    return "\n".join(lines)
