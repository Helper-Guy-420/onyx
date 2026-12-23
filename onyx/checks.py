"""Extra surface checks: CORS, open redirect, reflected input, GraphQL.

Runs against URLs mined from the user's own Burp history, scope-checked,
rate-limited, with the user's own session. Benign markers only: a unique
string for reflection, example.com for redirect/CORS origin. Findings are
candidates to verify manually, not proof.
"""
from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

from .jsmine import merge, mine_js

MARKER = "onyx7f3a9probe"
EVIL_ORIGIN = "https://evil.example.com"
REDIRECT_PARAMS = {"next", "redirect", "redirect_uri", "return", "return_to",
                   "url", "continue", "dest", "destination", "goto", "target"}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def _fetch(url, headers, method="GET", data=None, timeout=15.0):
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(200_000)
            return resp.status, dict(resp.headers), body.decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        body = exc.read(200_000) if exc.fp else b""
        return exc.code, dict(exc.headers or {}), body.decode("utf-8", "replace")
    except Exception:
        return 0, {}, ""


def _auth_headers(auth: str) -> dict:
    headers = {}
    for line in (auth or "").strip().splitlines():
        if ":" in line and " " not in line.split(":", 1)[0]:
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()
    return headers


def collect_urls(items, scope, limit=60):
    seen, out = set(), []
    for it in items:
        url = it.get("url") or ""
        if not scope.check(url)[0]:
            continue
        key = (urlparse(url).hostname, urlparse(url).path)
        if key in seen:
            continue
        seen.add(key)
        out.append(url)
        if len(out) >= limit:
            break
    return out


def run_checks(items, scope, auth, delay=1.0, sleep=time.sleep, fetch=_fetch):
    delay = max(0.5, delay)
    base_headers = _auth_headers(auth)
    base_headers.update(getattr(scope, "extra_headers", None) or {})
    urls = collect_urls(items, scope)
    findings, checked = [], 0

    def hit(url, headers=None, method="GET", data=None):
        nonlocal checked
        if checked:
            sleep(delay)
        checked += 1
        h = dict(base_headers)
        h.update(headers or {})
        return fetch(url, h, method=method, data=data)

    # CORS: does the app reflect an arbitrary Origin with credentials?
    for url in urls[:15]:
        status, headers, _ = hit(url, {"Origin": EVIL_ORIGIN})
        acao = headers.get("Access-Control-Allow-Origin", "")
        acac = headers.get("Access-Control-Allow-Credentials", "")
        if acao == EVIL_ORIGIN:
            findings.append({"check": "cors-reflects-origin", "url": url,
                             "detail": f"ACAO reflects arbitrary origin"
                                       + (" WITH credentials" if acac.lower() == "true" else "")})
        elif acao == "*" and acac.lower() == "true":
            findings.append({"check": "cors-wildcard-credentials", "url": url,
                             "detail": "ACAO * with credentials"})

    # Open redirect + reflected input on parameterised URLs.
    for url in urls:
        parts = urlparse(url)
        params = parse_qsl(parts.query, keep_blank_values=True)
        if not params:
            continue
        for name, _val in params[:4]:
            if name.lower() in REDIRECT_PARAMS:
                q = urlencode([(k, EVIL_ORIGIN if k == name else v) for k, v in params])
                test = urlunparse(parts._replace(query=q))
                status, headers, _ = hit(test)
                loc = headers.get("Location", "")
                if status in (301, 302, 303, 307, 308) and "evil.example.com" in loc:
                    findings.append({"check": "open-redirect", "url": test,
                                     "detail": f"{name} redirects to {loc}"})
            q = urlencode([(k, MARKER if k == name else v) for k, v in params])
            test = urlunparse(parts._replace(query=q))
            status, headers, body = hit(test)
            if MARKER in body and "text/html" in headers.get("Content-Type", ""):
                findings.append({"check": "reflected-input", "url": test,
                                 "detail": f"{name} reflected in HTML (verify encoding manually)"})

    # Injection error probes: SQL error signatures + SSTI math marker.
    # Benign: a quote and {{7*7}}; candidates only, verify manually.
    SQL_ERRORS = ["sql syntax", "mysql_fetch", "ora-01756", "postgresql query failed",
                  "sqlite3.operationalerror", "unclosed quotation mark",
                  "syntax error at or near", "microsoft ole db"]
    for url in urls:
        parts = urlparse(url)
        params = parse_qsl(parts.query, keep_blank_values=True)
        if not params:
            continue
        for name, _val in params[:3]:
            for payload, kind in [("onyx'", "sqli-error"), ("{{7*7}}onyx", "ssti")]:
                q = urlencode([(k, payload if k == name else v) for k, v in params])
                test = urlunparse(parts._replace(query=q))
                status, headers, body = hit(test)
                low = body.lower()
                if kind == "sqli-error" and any(e in low for e in SQL_ERRORS):
                    findings.append({"check": "sqli-error-signature", "url": test,
                                     "detail": f"{name} triggered a database error string (verify manually)"})
                if kind == "ssti" and "49onyx" in body and "{{7*7}}" not in body:
                    findings.append({"check": "ssti-candidate", "url": test,
                                     "detail": f"{name} evaluated {{{{7*7}}}} to 49 (verify manually)"})

    # GraphQL introspection on discovered graphql-ish paths.
    gql_urls = [u for u in urls if "graphql" in urlparse(u).path.lower()]
    for url in gql_urls[:3]:
        payload = json.dumps({"query": "{__schema{queryType{name}}}"}).encode()
        status, headers, body = hit(url, {"Content-Type": "application/json"},
                                    method="POST", data=payload)
        if status == 200 and "__schema" in body:
            findings.append({"check": "graphql-introspection", "url": url,
                             "detail": "Introspection answered (often intended; check policy)"})
    # JS mining: fetch same-host scripts from history, extract routes,
    # probe routes never clicked, flag shipped-secret patterns (masked).
    js_urls = []
    for it in items:
        u = it.get("url") or ""
        if scope.check(u)[0] and urlparse(u).path.endswith(".js") and u not in js_urls:
            js_urls.append(u)
    # Also discover scripts from the app's own HTML (assets often live
    # on a CDN host; fetching public JS is fine, probing stays in scope).
    discovery = []
    if not js_urls:
        for start in urls[:15]:
            url = start
            for _hop in range(4):
                if checked:
                    sleep(delay)
                checked += 1
                status, hdrs, body = fetch(url, {})
                if status in (301, 302, 303, 307, 308) and hdrs.get("Location"):
                    url = urljoin(url, hdrs["Location"])
                    continue
                break
            if status == 200 and body:
                for src in re.findall(r'<script[^>]+src=["\']([^"\']+)', body):
                    js_urls.append(urljoin(url, src))
                for src in re.findall(r'<link[^>]+href=["\']([^"\']+\.js[^"\']*)', body):
                    js_urls.append(urljoin(url, src))
            discovery.append(f"{start} -> {status} ({len(body)} bytes, "
                             f"{body.count('<script')} script tags)")
            if js_urls:
                break
    mined = []
    for u in js_urls[:10]:
        status, _h, body = hit(u)
        if status == 200 and body:
            mined.append(mine_js(body, u))
    summary = merge(mined) if mined else {"routes": [], "params": [], "secrets": []}
    for secret in summary["secrets"]:
        findings.append({"check": "js-shipped-secret-pattern", "url": "(javascript)",
                         "detail": f"{secret['kind']}: {secret['preview']} (masked; verify)"})
    known_paths = {urlparse(u).path for u in urls}
    base = None
    for u in urls:
        base = f"{urlparse(u).scheme}://{urlparse(u).hostname}"
        break
    new_routes = [r for r in summary["routes"]
                  if r not in known_paths and "{" not in r and "$" not in r][:25]
    if base:
        for route in new_routes:
            test = urljoin(base + "/", route.lstrip("/"))
            if not scope.check(test)[0]:
                continue
            status, _h, body = hit(test)
            if 200 <= status < 300 and body.strip() not in ("", "[]", "{}"):
                findings.append({"check": "js-mined-route-answers", "url": test,
                                 "detail": f"Route from JS returned {status} "
                                           f"({len(body)} bytes) as B — verify it should"})
    return {"urls_considered": len(urls), "requests": checked, "findings": findings,
            "js_files": len(js_urls[:10]), "js_routes": len(summary["routes"]),
            "js_new_routes": len(new_routes), "discovery": discovery}


def render_checks(result, program):
    lines = [f"# Extra checks — {program}", "",
             f"Considered {result['urls_considered']} URL(s) from history, "
             f"sent {result['requests']} request(s). "
             f"{len(result['findings'])} candidate finding(s).", "",
             f"JS mining: {result.get('js_files', 0)} script(s), "
             f"{result.get('js_routes', 0)} route(s) found, "
             f"{result.get('js_new_routes', 0)} new route(s) probed.", "",
             *[f"Discovery: {d}" for d in result.get("discovery", [])], "",
             "Candidates are not proof: verify manually before reporting.", ""]
    if result["findings"]:
        for f in result["findings"]:
            lines.append(f"- **{f['check']}** {f['url']}")
            lines.append(f"  - {f['detail']}")
    else:
        lines.append("No CORS, open-redirect, reflected-input, or GraphQL "
                     "introspection candidates found.")
    return "\n".join(lines) + "\n"
