"""Change monitoring: snapshot a target's surface, diff it later.

Records every distinct in-scope path from history plus JS-mined routes,
with the status/length seen as account B. Re-running with the same name
reports what is new, gone, or changed since last time — new features are
where fresh bugs live. Scope-checked, rate-limited, read-only GETs.
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from urllib.parse import urljoin, urlparse

from .checks import _auth_headers, _fetch, collect_urls
from .jsmine import merge, mine_js


def take_snapshot(items, scope, auth, delay=1.0, sleep=time.sleep, fetch=_fetch):
    delay = max(0.5, delay)
    headers = _auth_headers(auth)
    headers.update(getattr(scope, "extra_headers", None) or {})
    urls = collect_urls(items, scope, limit=80)
    base = None
    if urls:
        p = urlparse(urls[0])
        base = f"{p.scheme}://{p.hostname}"
    # Add JS-mined routes.
    js_urls = [it["url"] for it in items
               if scope.check(it.get("url") or "")[0]
               and urlparse(it["url"]).path.endswith(".js")][:10]
    checked = 0
    if not js_urls and urls:
        checked += 1
        status, _h, body = fetch(urls[0], headers)
        if status in (200,301,302,303,307,308) and body:
            import re as _re
            for src in _re.findall(r'<script[^>]+src=["\']([^"\']+)', body):
                js_urls.append(urljoin(urls[0], src))
    mined = []
    for u in dict.fromkeys(js_urls):
        if checked:
            sleep(delay)
        checked += 1
        status, _h, body = fetch(u, headers)
        if status == 200 and body:
            mined.append(mine_js(body, u))
    routes = merge(mined)["routes"] if mined else []
    known = {urlparse(u).path for u in urls}
    if base:
        for r in routes:
            if r not in known and "{" not in r and "$" not in r:
                urls.append(urljoin(base + "/", r.lstrip("/")))
    surface = {}
    for url in urls[:100]:
        if not scope.check(url)[0]:
            continue
        if checked:
            sleep(delay)
        checked += 1
        status, _h, body = fetch(url, headers)
        path = urlparse(url).path
        surface[path] = {"status": status, "length": len(body),
                         "hash": hashlib.sha256(body.encode()).hexdigest()[:12]}
    return {"surface": surface, "requests": checked}


def diff_snapshots(old: dict, new: dict) -> dict:
    o, n = old.get("surface", {}), new.get("surface", {})
    return {
        "new": sorted(set(n) - set(o)),
        "gone": sorted(set(o) - set(n)),
        "changed": sorted(p for p in set(o) & set(n)
                          if o[p]["status"] != n[p]["status"]
                          or o[p]["hash"] != n[p]["hash"]),
    }


def render_diff(name, diff, first):
    if first:
        return (f"# Snapshot '{name}' saved\n\nBaseline recorded. Run the same "
                f"command again later — anything new, gone, or changed "
                f"will be listed here.\n")
    lines = [f"# Changes since last snapshot '{name}'", "",
             f"New: {len(diff['new'])}  Gone: {len(diff['gone'])}  "
             f"Changed: {len(diff['changed'])}", ""]
    for label in ("new", "changed", "gone"):
        if diff[label]:
            lines.append(f"## {label.title()}")
            lines += [f"- {p}" for p in diff[label]]
            lines.append("")
    if not any(diff.values()):
        lines.append("No changes — surface identical to last snapshot.")
    return "\n".join(lines) + "\n"
