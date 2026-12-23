"""Disclosed-reports intel for a HackerOne program.

HackerOne's hacktivity JSON now returns 406 to scripts, so this reads
bugbounty.fyi's public program page (rewards/scope/stats) and links the
live hacktivity page for disclosed titles. Intel, not proof.
"""
from __future__ import annotations
import html, re, urllib.request, urllib.error

def _get(url, fetch=None):
    if fetch:
        return fetch(url)
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 onyx-intel/1.1"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, r.read(2000000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read(200000).decode("utf-8", "replace")
    except Exception as e:
        return None, str(e)

# HackerOne handle -> bugbounty.fyi slug where they differ
SLUGS = {"fronthq": "front"}

def fetch_hacktivity(handle, fetch=None):
    slug = SLUGS.get(handle, handle)
    status, body = _get(f"https://bugbounty.fyi/programs/{slug}", fetch)
    if status != 200:
        return {"handle": handle, "error": f"bugbounty.fyi HTTP {status}", "reports": [], "facts": []}
    text = html.unescape(re.sub(r"<[^>]+>", " ", body))
    text = re.sub(r"\s+", " ", text)
    facts = []
    for pat in [r"up to \$[\d,]+", r"\$[\d,]+ paid[^\.]*", r"Average bounty[^\.]*",
                r"Reports received[^\.]*", r"total bounties[^\.]*"]:
        m = re.search(pat, text, re.I)
        if m:
            facts.append(m.group(0).strip())
    title = re.search(r"<title>([^<]+)</title>", body)
    return {"handle": handle, "error": None, "reports": [],
            "title": title.group(1) if title else slug, "facts": facts,
            "hacktivity": f"https://hackerone.com/{handle}/hacktivity"}

def render_intel(result):
    lines = [f"# Program intel — {result['handle']}", ""]
    if result["error"]:
        lines.append(f"Could not read intel source: {result['error']}.")
        lines.append(f"Check manually: https://hackerone.com/{result['handle']}/hacktivity")
        return "\n".join(lines) + "\n"
    lines.append(result.get("title", ""))
    lines += [f"- {f}" for f in result.get("facts", [])]
    lines += ["", f"Disclosed titles: {result['hacktivity']}",
              "Use this to pick where to dig. Disclosed != still vulnerable."]
    return "\n".join(lines) + "\n"
