"""Target brief: where to dig on a program, from public sources.

Combines program intel, Wayback archived URLs on in-scope hosts, and a
checklist of rich surfaces. No target requests beyond public archives.
"""
from __future__ import annotations
import json, urllib.request, urllib.error
from urllib.parse import urlparse
from .intel import fetch_hacktivity, render_intel

RICH = ["rules/automations", "macros/templates", "integrations/webhooks",
        "file upload", "sharing/permissions", "API tokens", "SSO",
        "search/filters", "import/export", "admin settings"]

def wayback(host, fetch=None):
    url = (f"http://web.archive.org/cdx/search/cdx?url={host}/*"
           "&output=json&fl=original&collapse=urlkey&limit=200")
    if fetch:
        status, body = fetch(url)
    else:
        req = urllib.request.Request(url, headers={"User-Agent": "onyx-brief/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=25) as r:
                status, body = r.status, r.read(2000000).decode("utf-8", "replace")
        except Exception:
            return []
    if status != 200:
        return []
    try:
        rows = json.loads(body)
    except Exception:
        return []
    return [r[0] for r in rows[1:] if r]

def build_brief(handle, hosts, fetch=None):
    intel = fetch_hacktivity(handle, fetch=fetch)
    archived = {}
    for h in hosts:
        urls = wayback(h, fetch=fetch)
        paths = sorted({urlparse(u).path for u in urls if urlparse(u).path not in ("", "/")})
        archived[h] = paths[:50]
    return {"handle": handle, "intel": intel, "archived": archived}

def render_brief(brief):
    lines = [render_intel(brief["intel"]).rstrip(), "",
             "## Archived paths (Wayback, may still be alive)"]
    for host, paths in brief["archived"].items():
        lines.append(f"### {host} ({len(paths)})")
        lines += [f"- {p}" for p in paths] or ["- none found"]
    lines += ["", "## Rich surfaces to test first",
              *[f"- {r}" for r in RICH], "",
              "Order: cross-tenant reads, low-priv admin actions, stored XSS,",
              "CSRF on settings, upload tricks, then injection probes."]
    return "\n".join(lines) + "\n"
