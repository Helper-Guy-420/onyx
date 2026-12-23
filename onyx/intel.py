"""Disclosed-reports intel: what bug types paid on a HackerOne program.

Reads public hacktivity (no key). Candidates for where to dig, not proof
the same bug still exists.
"""
from __future__ import annotations
import json, urllib.request, urllib.error
from collections import Counter

def fetch_hacktivity(handle, fetch=None):
    url = f"https://hackerone.com/{handle}/hacktivity.json?filter=type:public&page=1"
    if fetch:
        status, body = fetch(url)
    else:
        req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "onyx-intel/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                status, body = r.status, r.read(2000000).decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            status, body = e.code, e.read(200000).decode("utf-8", "replace")
        except Exception as e:
            return {"handle": handle, "error": str(e), "reports": []}
    if status != 200:
        return {"handle": handle, "error": f"HTTP {status}", "reports": []}
    try:
        data = json.loads(body)
    except Exception:
        return {"handle": handle, "error": "not JSON (program may hide hacktivity)", "reports": []}
    reports = []
    items = data.get("reports") or data.get("data") or (data if isinstance(data, list) else [])
    for it in items:
        if not isinstance(it, dict):
            continue
        reports.append({
            "title": it.get("title") or "",
            "severity": (it.get("severity") or {}).get("rating") if isinstance(it.get("severity"), dict) else it.get("severity"),
            "bounty": it.get("bounty_amount") or it.get("total_awarded_amount"),
            "weakness": (it.get("weakness") or {}).get("name") if isinstance(it.get("weakness"), dict) else None,
        })
    return {"handle": handle, "error": None, "reports": reports}

def render_intel(result):
    lines = [f"# Disclosed reports intel — {result['handle']}", ""]
    if result["error"]:
        lines.append(f"Could not read public hacktivity: {result['error']}. "
                     "Check the program page manually.")
        return "\n".join(lines) + "\n"
    reps = result["reports"]
    lines.append(f"{len(reps)} public report(s) on first page.")
    weak = Counter(r["weakness"] for r in reps if r["weakness"])
    if weak:
        lines += ["", "Bug types that paid/disclosed:"]
        lines += [f"- {k}: {v}" for k, v in weak.most_common()]
    lines += ["", "Reports:"]
    for r in reps:
        bounty = f" ${r['bounty']}" if r["bounty"] else ""
        lines.append(f"- [{r['severity'] or '?'}]{bounty} {r['title']}")
    lines += ["", "Use this to pick where to dig. Disclosed != still vulnerable."]
    return "\n".join(lines) + "\n"
