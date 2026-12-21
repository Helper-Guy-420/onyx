"""Polite, in-scope HTTP crawler (standard library only).

- Same-host link discovery only; every URL is scope-checked before fetch.
- Rate-limited with a configurable delay between requests.
- Identifiable User-Agent naming Onyx and the program, so a target's
  defenders can see who is testing and why.
- Inventories pages, forms, response headers, cookies, and technology
  fingerprints (Server / X-Powered-By / meta generator).
- Checks for common security headers and cookie flags; findings are
  configuration observations with remediation notes, not exploits.

If Playwright is installed it can be added later for JS-heavy sites;
v1 deliberately works with zero installs.
"""
from __future__ import annotations

import re
import time
import urllib.error
import urllib.request
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

SECURITY_HEADERS = {
    "strict-transport-security": ("medium", "Add Strict-Transport-Security to force HTTPS."),
    "content-security-policy": ("medium", "Add a Content-Security-Policy to limit script/content sources."),
    "x-content-type-options": ("low", "Add 'X-Content-Type-Options: nosniff'."),
    "x-frame-options": ("low", "Add X-Frame-Options or CSP frame-ancestors to prevent clickjacking."),
    "referrer-policy": ("low", "Add a Referrer-Policy to limit referrer leakage."),
    "permissions-policy": ("low", "Add a Permissions-Policy to restrict browser features."),
}

_SKIP_EXTENSIONS = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".css", ".js",
                    ".ico", ".pdf", ".zip", ".gz", ".mp4", ".woff", ".woff2")


class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.forms: list[dict] = []
        self.meta_generator: str | None = None
        self.title: str = ""
        self._in_title = False
        self._form: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": (a.get("method") or "get").lower(),
                          "inputs": []}
        elif tag == "input" and self._form is not None:
            self._form["inputs"].append({"name": a.get("name", ""), "type": a.get("type", "text")})
        elif tag == "meta" and (a.get("name") or "").lower() == "generator":
            self.meta_generator = a.get("content")
        elif tag == "title":
            self._in_title = True

    def handle_endtag(self, tag):
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None
        elif tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self.title += data.strip()


def _cookie_findings(set_cookie_headers: list[str], url: str) -> list[dict]:
    findings = []
    for header in set_cookie_headers:
        name = header.split("=", 1)[0].strip()
        low = header.lower()
        issues = []
        if "httponly" not in low:
            issues.append("missing HttpOnly")
        if urlparse(url).scheme == "https" and "secure" not in low:
            issues.append("missing Secure")
        if "samesite" not in low:
            issues.append("missing SameSite")
        if issues:
            findings.append({
                "title": f"Cookie '{name}' flag issues: {', '.join(issues)}",
                "category": "cookie-flags",
                "severity": "low", "url": url,
                "evidence": header,
                "remediation": "Set HttpOnly, Secure (on HTTPS), and SameSite on cookies.",
            })
    return findings


class Crawler:
    def __init__(self, scope, audit, max_pages=50, max_depth=3, delay=0.5, timeout=10):
        self.scope = scope
        self.audit = audit
        self.max_pages = max_pages
        self.max_depth = max_depth
        self.delay = delay
        self.timeout = timeout
        self.user_agent = f"Onyx/1.0 (authorized security testing; program: {scope.program})"

    def _fetch(self, url: str):
        req_headers = {"User-Agent": self.user_agent, **self.scope.extra_headers}
        req = urllib.request.Request(url, headers=req_headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = resp.read(512_000)
                headers = {k.lower(): v for k, v in resp.headers.items()}
                cookies = resp.headers.get_all("Set-Cookie") or []
                return resp.status, headers, cookies, body, resp.geturl()
        except urllib.error.HTTPError as exc:
            headers = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
            cookies = exc.headers.get_all("Set-Cookie") if exc.headers else []
            return exc.code, headers, cookies or [], b"", url
        except Exception as exc:  # DNS, TLS, timeout, refused...
            self.audit.log("fetch_error", url=url, error=str(exc))
            return None, {}, [], b"", url

    def crawl(self, start_url: str) -> dict:
        allowed, reason = self.scope.check(start_url)
        self.audit.log("scope_check", target=start_url, allowed=allowed, reason=reason)
        if not allowed:
            raise ValueError(f"Refusing to crawl out-of-scope target: {reason}")

        start_host = urlparse(start_url).hostname
        queue = [(start_url, 0)]
        seen: set[str] = set()
        pages, forms, findings = [], [], []
        script_urls: set[str] = set()
        fingerprints: set[str] = set()

        while queue and len(pages) < self.max_pages:
            url, depth = queue.pop(0)
            url = url.split("#")[0]
            if url in seen or depth > self.max_depth:
                continue
            seen.add(url)
            allowed, reason = self.scope.check(url)
            if not allowed:
                self.audit.log("scope_check", target=url, allowed=False, reason=reason)
                continue
            if urlparse(url).hostname != start_host:
                continue  # same-host only in v1

            self.audit.log("fetch", url=url, depth=depth)
            status, headers, cookies, body, final_url = self._fetch(url)
            if self.delay:
                time.sleep(self.delay)
            if status is None:
                continue

            page = {"url": url, "final_url": final_url, "status": status,
                    "content_type": headers.get("content-type", "")}
            if headers.get("server"):
                fingerprints.add(f"Server: {headers['server']}")
            if headers.get("x-powered-by"):
                fingerprints.add(f"X-Powered-By: {headers['x-powered-by']}")

            for header, (severity, remediation) in SECURITY_HEADERS.items():
                if header not in headers:
                    findings.append({
                        "title": f"Missing security header: {header}",
                        "category": f"missing-header:{header}",
                        "severity": severity, "url": url,
                        "evidence": f"Response headers: {sorted(headers)}",
                        "remediation": remediation,
                    })
            findings.extend(_cookie_findings(cookies, url))

            if "html" in page["content_type"] or body[:15].lower().startswith(b"<!doctype"):
                parser = _PageParser()
                try:
                    parser.feed(body.decode("utf-8", errors="replace"))
                except Exception:
                    pass
                page["title"] = parser.title
                if parser.meta_generator:
                    fingerprints.add(f"meta generator: {parser.meta_generator}")
                for form in parser.forms:
                    forms.append({"page": url, **form,
                                  "action_url": urljoin(url, form["action"] or url)})
                for src in parser.scripts:
                    script_urls.add(urljoin(url, src).split("#")[0])
                for href in parser.links:
                    nxt = urljoin(url, href).split("#")[0]
                    parsed = urlparse(nxt)
                    if parsed.scheme not in ("http", "https"):
                        continue
                    if parsed.path.lower().endswith(_SKIP_EXTENSIONS):
                        continue
                    if nxt not in seen:
                        queue.append((nxt, depth + 1))
            pages.append(page)

        # De-duplicate findings by (title, host): the same missing header on
        # 25 pages is ONE finding affecting 25 pages, not 25 findings.
        unique, by_key = [], {}
        for f in findings:
            host = urlparse(f["url"]).hostname or ""
            # Cookie-flag findings group by category+host: one finding for
            # all cookies on a host, not one per cookie name.
            if f.get("category") == "cookie-flags":
                key = ("cookie-flags", host)
            else:
                key = (f["title"], host)
            if key in by_key:
                agg = by_key[key]
                if f.get("category") == "cookie-flags":
                    name = f["title"].split("'")[1] if "'" in f["title"] else f["title"]
                    if name not in agg["cookies"]:
                        agg["cookies"].append(name)
                if f["url"] not in agg["urls"]:
                    agg["urls"].append(f["url"])
            else:
                agg = dict(f)
                if f.get("category") == "cookie-flags":
                    agg["title"] = "Cookie flag issues"
                    agg["cookies"] = [f["title"].split("'")[1]] if "'" in f["title"] else []
                agg["urls"] = [f["url"]]
                agg["host"] = host
                agg["reportable"] = not self.scope.is_finding_excluded(
                    f.get("category", ""))
                by_key[key] = agg
                unique.append(agg)
        for agg in unique:
            agg["page_count"] = len(agg["urls"])

        # Mine same-host JavaScript for API routes/params/secrets (passive).
        from .jsmine import merge, mine_js
        mined, js_files = [], []
        for js_url in sorted(script_urls)[:15]:
            if urlparse(js_url).hostname != start_host:
                continue
            if not self.scope.check(js_url)[0]:
                continue
            self.audit.log("fetch_js", url=js_url)
            status, headers, cookies, body, final = self._fetch(js_url)
            if self.delay:
                time.sleep(self.delay)
            if status and body:
                js_files.append(js_url)
                mined.append(mine_js(body.decode("utf-8", "replace"), js_url))
        js_intel = merge(mined) if mined else {"routes": [], "params": [], "secrets": []}
        js_intel["files"] = js_files
        self.audit.log("crawl_complete", start_url=start_url, pages=len(pages),
                       forms=len(forms), findings=len(unique),
                       js_files=len(js_files), js_routes=len(js_intel["routes"]))
        return {"start_url": start_url, "pages": pages, "forms": forms,
                "findings": unique, "fingerprints": sorted(fingerprints),
                "js_intel": js_intel}
