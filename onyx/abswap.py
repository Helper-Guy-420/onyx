"""A/B session swapper: replay account A's object requests as account B.

Takes a Burp history export captured as account A plus account B's session
cookie (read from a local file, never logged), and replays the requests
that carry object IDs with B's cookie swapped in. Scope-checked, rate
limited, GET/HEAD only unless --allow-mutating is passed, and every send
is audit-logged (status only -- cookies are never written anywhere).

A 2xx where B should have been blocked is a *candidate* IDOR to verify
manually, not proof: some endpoints legitimately return 200 with empty
or public data.
"""
from __future__ import annotations

import re
import time
import urllib.error
import urllib.request
from urllib.parse import parse_qsl, urlparse

from .burp import _NUMERIC, _UUID, _looks_like_id
from .verdict import assess_confidence, classify_response

_SAFE_METHODS = {"GET", "HEAD"}
_SKIP_HEADERS = {"host", "cookie", "content-length", "connection",
                 "accept-encoding"}
# Any header that might carry A's authentication must go, or the replay
# is still A (Files.com session-token headers caused exactly this).
_AUTH_HEADER = re.compile(r"auth|session|token|api[-_]?key|csrf|xsrf", re.I)


_OBJECT_PATH = re.compile(
    r"/(folders|files|file_actions|bundles|users|groups|api_keys|2fa|"
    r"public_keys|permissions|automations|workspaces|partners|secrets|"
    r"sso_strategies|gpg_keys|behaviors|accounts|connections|datasets|"
    r"uploads|cohorts|streams|targets|outcomes|pipelines|recommenders|"
    r"scopes|webhook_endpoints|traits|events)/[^/]+", re.I)
_SENSITIVE_COLLECTION = re.compile(
    r"/(partners|secrets|automations|sso_strategies|gpg_keys|users|groups|"
    r"api_keys|bundles|public_keys|behaviors|webhooks|accounts|connections|"
    r"datasets|uploads|cohorts|streams|targets|outcomes|pipelines|"
    r"webhook_endpoints)/?$", re.I)


def request_has_object_id(item: dict) -> bool:
    parsed = urlparse(item["url"])
    if _OBJECT_PATH.search(parsed.path):
        return True
    if item.get("method", "").upper() in ("POST", "PUT", "PATCH") \
            and _SENSITIVE_COLLECTION.search(parsed.path):
        return True
    for seg in parsed.path.split("/"):
        if seg and (_UUID.match(seg) or _NUMERIC.match(seg)):
            return True
    for name, value in parse_qsl(parsed.query):
        if _looks_like_id(name, value):
            return True
    body = (item.get("request") or "").split("\n\n", 1)[-1]
    for name, value in re.findall(r'"(\w+)"\s*:\s*"?([\w-]{2,})"?', body):
        if _looks_like_id(name, value):
            return True
    return False


def parse_raw_request(raw: str) -> tuple[dict, bytes]:
    """Headers dict + body bytes from a raw HTTP request (Burp export)."""
    head, _, body = (raw or "").partition("\n\n")
    headers = {}
    for line in head.splitlines()[1:]:  # skip request line
        if ":" in line:
            name, _, value = line.partition(":")
            headers[name.strip()] = value.strip()
    return headers, body.encode("utf-8", "replace")


def select_candidates(items: list[dict], scope, allow_mutating: bool,
                      max_requests: int, cookie_b: str = "") -> list[dict]:
    """In-scope, authenticated, ID-carrying requests, de-duplicated."""
    seen, out = set(), []
    for it in items:
        method = it["method"].upper()
        if not allow_mutating and method not in _SAFE_METHODS:
            continue
        if not it["url"] or not scope.check(it["url"])[0]:
            continue
        if not re.search(r"(?im)^(cookie|authorization):", it.get("request") or ""):
            continue
        # Skip traffic already sent as B (mixed A/B/admin histories):
        # replaying B's own requests as B would flag false candidates.
        if cookie_b and cookie_b.strip() in (it.get("request") or ""):
            continue
        if not request_has_object_id(it):
            continue
        key = (method, it["url"])
        if key in seen:
            continue
        seen.add(key)
        out.append(it)
        if len(out) >= max_requests:
            break
    return out


def replay(item: dict, cookie_b: str, extra_headers: dict | None = None,
           timeout: float = 15.0, id_map: dict | None = None):
    """Send item's request with B's cookie. Returns (status, body length)."""
    headers, body = parse_raw_request(item.get("request") or "")
    headers = {k: v for k, v in headers.items()
               if k.lower() not in _SKIP_HEADERS
               and not _AUTH_HEADER.search(k)}
    # cookie_b file: either a bare cookie value, or full header lines
    # (Cookie: ... plus any session-token header B needs).
    added = False
    for line in cookie_b.strip().splitlines():
        line = line.strip()
        if ":" in line and " " not in line.split(":", 1)[0]:
            name, value = line.split(":", 1)
            headers[name.strip()] = value.strip()
            added = True
    if not added:
        headers["Cookie"] = cookie_b.strip()
    for k, v in (extra_headers or {}).items():
        headers[k] = v
    method = item["method"].upper()
    url = item["url"]
    if id_map:
        # Mass-assignment test: A's request retargeted at B's own IDs
        # (e.g. admin PATCH /users/<A> with role field -> /users/<B>).
        for old, new in id_map.items():
            url = url.replace(str(old), str(new))
            body = body.replace(str(old).encode(), str(new).encode())
    data = body if method not in _SAFE_METHODS and body else None
    req = urllib.request.Request(url, data=data, headers=headers,
                                 method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read()
            return resp.status, len(body), body[:600].decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        body = exc.read() or b""
        return exc.code, len(body), body[:600].decode("utf-8", "replace")
    except Exception:
        return 0, 0, ""


def run_swap(items, scope, cookie_b, delay=1.0, allow_mutating=False,
             max_requests=100, audit=None, sleep=time.sleep,
             sender=replay, id_map=None, start_index=0,
             initial_results=None, progress_callback=None) -> list[dict]:
    """Replay candidates as B. delay is floored at 0.5s (<=2 req/sec)."""
    delay = max(0.5, delay)
    candidates = select_candidates(items, scope, allow_mutating, max_requests, cookie_b)
    results = list(initial_results or [])
    for i, it in enumerate(candidates):
        if i < start_index:
            continue
        if i:
            sleep(delay)
        try:
            out = sender(it, cookie_b, getattr(scope, "extra_headers", None),
                         id_map=id_map)
        except TypeError:
            out = sender(it, cookie_b, getattr(scope, "extra_headers", None))
        status, length = out[0], out[1]
        preview = out[2] if len(out) > 2 else ""
        _kind, verdict = classify_response(status, preview)
        if verdict.startswith("login page"):
            verdict = "login page — B session not accepted, nothing leaked"
        results.append({"method": it["method"].upper(), "url": it["url"],
                        "original_status": it.get("status", ""),
                        "swap_status": status, "swap_length": length,
                        "preview": preview, "verdict": verdict,
                        "confidence": assess_confidence(
                            status, preview, "ab_swap")})
        if audit is not None:
            audit.log("ab_swap", method=it["method"].upper(), url=it["url"],
                      swap_status=status, verdict=verdict)
        if progress_callback is not None:
            progress_callback(i + 1, len(candidates), results)
    return results


def render_swap_report(results: list[dict], program: str) -> str:
    candidates = sorted(
        [r for r in results if r["verdict"].startswith("CANDIDATE")],
        key=lambda r: r.get("confidence", {}).get("score", 0), reverse=True)
    lines = [f"# A/B swap results — {program}", "",
             f"Replayed {len(results)} of account A's object request(s) "
             f"with account B's session. "
             f"{len(candidates)} candidate(s) returned 2xx.", "",
             "A candidate is not proof: verify manually that B actually "
             "saw or changed A's data before reporting.", ""]
    if candidates:
        lines += ["## Candidates — verify these first", ""]
        for r in candidates:
            lines.append(f"- **{r['method']} {r['url']}** — as B: "
                         f"{r['swap_status']} ({r['swap_length']} bytes)")
            conf = r.get("confidence") or {}
            if conf:
                lines.append(f"  - confidence: **{conf['label']} "
                             f"({conf['score']}/100)** — {conf['why']}")
                lines.append(f"  - next step: {conf['next_step']}")
            if r.get("preview"):
                lines.append(f"  - body preview: `{r['preview'][:300]}`")
        lines.append("")
    lines += ["## All replays", "",
              "| Method | URL | As A | As B | Verdict |",
              "|---|---|---|---|---|"]
    for r in results:
        lines.append(f"| {r['method']} | {r['url'][:120]} | "
                     f"{r['original_status']} | {r['swap_status']} | "
                     f"{r['verdict']} |")
    return "\n".join(lines) + "\n"


def extract_b_auth(items: list[dict], scope) -> tuple[str, dict | None]:
    """Pull B's auth headers from B's own Burp export.

    Uses the most recent in-scope request that carries a Cookie or an
    auth/session header, so cookie + token always come from the same
    session (hand-copied pairs often mismatch). Returns (header_lines,
    that_request) for a preflight check; ("", None) if none found.
    """
    from collections import Counter
    hosts = Counter(urlparse(it["url"]).hostname for it in items
                    if scope.check(it["url"])[0])
    main_host = hosts.most_common(1)[0][0] if hosts else None
    def rank(it):
        path = urlparse(it["url"]).path.lower()
        return (urlparse(it["url"]).hostname == main_host,
                not any(w in path for w in ("login", "signin", "signup", "sign_up")),
                200 <= int(it.get("status") or 0) < 400)
    ordered = sorted(items, key=rank)
    for it in reversed(ordered):
        if not scope.check(it["url"])[0]:
            continue
        headers, _ = parse_raw_request(it.get("request") or "")
        picked = {k: v for k, v in headers.items()
                  if k.lower() == "cookie" or _AUTH_HEADER.search(k)}
        if picked:
            lines = "\n".join(f"{k}: {v}" for k, v in picked.items())
            return lines, it
    return "", None
