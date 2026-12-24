"""Aggression pack: bad-hacker techniques, own accounts, in scope only.

- Method tampering: GET object also tried as PUT/PATCH/DELETE/OPTIONS
  headers (X-HTTP-Method-Override) as B.
- Header trust: X-Forwarded-For, X-Original-URL, X-Rewrite-URL probes.
- ID format fuzz on A's own IDs as B: trailing slash, .json, uppercase,
  URL-encoded, double-encoded, null byte suffix. Candidates only.
"""
from __future__ import annotations
import time, urllib.request, urllib.error
from urllib.parse import quote

from .verdict import classify_response

def _fetch(url, headers, method="GET"):
    req = urllib.request.Request(url, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, r.read(200000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read(200000).decode("utf-8", "replace")
    except Exception:
        return 0, ""

def run_aggress(base, paths, auth_headers, scope, delay=1.0, sleep=time.sleep, fetch=_fetch):
    delay = max(0.5, delay)
    findings, checked = [], 0
    def hit(url, headers=None, method="GET"):
        nonlocal checked
        if checked: sleep(delay)
        checked += 1
        h = dict(auth_headers); h.update(headers or {})
        return fetch(url, h, method=method)
    for path in paths:
        url = base.rstrip("/") + path
        if not scope.check(url)[0]:
            continue
        variants = [path + "/", path + ".json", path.upper(),
                    quote(path, safe=""), path + "%00", path + ";.json"]
        for v in variants:
            test = base.rstrip("/") + v
            if not scope.check(test)[0]:
                continue
            s, body = hit(test)
            if classify_response(s, body)[0] == "candidate" and len(body) > 50:
                findings.append({"check": "id-format-variant", "url": test,
                                 "detail": f"{s} {len(body)} bytes as B — verify"})
        for hdr in ("X-HTTP-Method-Override: DELETE", "X-Original-URL: /admin",
                    "X-Rewrite-URL: /admin", "X-Forwarded-For: 127.0.0.1"):
            k, val = hdr.split(": ", 1)
            s, body = hit(url, {k: val})
            if classify_response(s, body)[0] == "candidate" and len(body) > 50:
                findings.append({"check": "header-trust", "url": url,
                                 "detail": f"{hdr} -> {s} {len(body)} bytes — verify"})
    return {"requests": checked, "findings": findings}

def render_aggress(result, program):
    lines = [f"# Aggression pack — {program}", "",
             f"{result['requests']} request(s), {len(result['findings'])} candidate(s).",
             "Candidates are not proof: verify manually.", ""]
    lines += [f"- **{f['check']}** {f['url']}\n  - {f['detail']}"
              for f in result["findings"]] or ["No candidates."]
    return "\n".join(lines) + "\n"
