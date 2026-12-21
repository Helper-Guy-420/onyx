"""Burp Suite history analysis: endpoints, object IDs, A/B (IDOR) checklist.

Parses a Burp HTTP history export (XML) or a HAR file, scope-checks every
host, inventories endpoints and object identifiers, and writes a Markdown
checklist for manual A/B testing with two of your own accounts. It sends no
requests itself -- it only analyses traffic you already generated.
"""
from __future__ import annotations

import base64
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import parse_qsl, urlparse

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_NUMERIC = re.compile(r"^\d{2,}$")
# "id" must be its own token (user_id, orderId, id) -- not a substring,
# or names like last_widget_type / video_id_type slip through as noise.
_ID_NAME = re.compile(
    r"((^|[_-])id($|[_-])|Id$|ID$|(^|[_-])uid($|[_-])|user|account|order|"
    r"address|profile|customer|restaurant|store|cart|payment|invoice|booking)",
    re.I)


_NOISE_NAME = re.compile(
    r"(timestamp|version|offset|limit|page|session|collection|screen|"
    r"browser|device|platform|locale|language|currency|sort|filter|"
    r"latitude|longitude|lat|lng|_ts$|^ts$|count|size|width|height)", re.I)


def _looks_like_id(name: str, value: str) -> bool:
    """Query/body values count only when the NAME looks like an object ID.

    Bare numbers are usually pagination/analytics (offset, timestamp...),
    which flooded the first checklist with junk.
    """
    if _NOISE_NAME.search(name):
        return False
    if not _ID_NAME.search(name):
        return False
    return len(value) >= 2 and value.lower() not in ("true", "false", "null")


def parse_burp_xml(path: Path) -> list[dict]:
    items = []
    root = ET.parse(path).getroot()
    for item in root.iter("item"):
        def text(tag):
            el = item.find(tag)
            return (el.text or "").strip() if el is not None else ""
        req = item.find("request")
        raw = ""
        if req is not None and req.text:
            raw = (base64.b64decode(req.text).decode("utf-8", "replace")
                   if req.get("base64") == "true" else req.text)
        items.append({"url": text("url"), "method": text("method") or "GET",
                      "status": text("status"), "request": raw})
    return items


def parse_har(path: Path) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    items = []
    for entry in data.get("log", {}).get("entries", []):
        req = entry.get("request", {})
        headers = "\n".join(f"{h.get('name','')}: {h.get('value','')}"
                            for h in req.get("headers", []))
        body = (req.get("postData") or {}).get("text", "")
        items.append({"url": req.get("url", ""), "method": req.get("method", "GET"),
                      "status": str(entry.get("response", {}).get("status", "")),
                      "request": headers + "\n\n" + body})
    return items


def load_history(path: Path) -> list[dict]:
    head = path.read_bytes()[:512].lstrip()
    if head.startswith(b"<"):
        return parse_burp_xml(path)
    return parse_har(path)


def analyse(items: list[dict], scope) -> dict:
    endpoints, id_hits, out_of_scope, auth_endpoints = {}, [], set(), set()
    for it in items:
        url = it["url"]
        if not url:
            continue
        parsed = urlparse(url)
        host = parsed.hostname or ""
        if scope is not None and not scope.check(url)[0]:
            out_of_scope.add(host)
            continue
        # Normalise path: replace ID-looking segments with {id}.
        segments, ids = [], []
        for seg in parsed.path.split("/"):
            if seg and (_UUID.match(seg) or _NUMERIC.match(seg)):
                segments.append("{id}")
                ids.append(("path", seg))
            else:
                segments.append(seg)
        template = "/".join(segments) or "/"
        key = (it["method"].upper(), host, template)
        ep = endpoints.setdefault(key, {"method": key[0], "host": host,
                                        "path": template, "count": 0,
                                        "statuses": set(), "example": url})
        ep["count"] += 1
        if it["status"]:
            ep["statuses"].add(it["status"])
        for name, value in parse_qsl(parsed.query):
            if _looks_like_id(name, value):
                ids.append((f"query:{name}", value))
        body = it["request"].split("\n\n", 1)[-1] if it["request"] else ""
        for name, value in re.findall(r'"(\w+)"\s*:\s*"?([\w-]{2,})"?', body):
            if _looks_like_id(name, value):
                ids.append((f"body:{name}", value))
        authed = bool(re.search(r"(?im)^(cookie|authorization):", it["request"] or ""))
        for where, value in ids:
            id_hits.append({"method": key[0], "host": host, "path": template,
                            "where": where, "value": value, "url": url,
                            "authenticated": authed})
        if re.search(r"(?im)^(cookie|authorization):", it["request"] or ""):
            auth_endpoints.add(key)
    for ep in endpoints.values():
        ep["statuses"] = sorted(ep["statuses"])
        ep["authenticated"] = (ep["method"], ep["host"], ep["path"]) in auth_endpoints
    # Unique ID test rows, most valuable first: authenticated + ID present.
    seen, tests = set(), []
    for hit in id_hits:
        k = (hit["method"], hit["host"], hit["path"], hit["where"])
        if k in seen:
            continue
        seen.add(k)
        tests.append(hit)
    tests.sort(key=lambda t: (not t.get("authenticated"), t["host"], t["path"]))
    return {"endpoints": sorted(endpoints.values(),
                                 key=lambda e: (e["host"], e["path"], e["method"])),
            "id_tests": tests, "out_of_scope_hosts": sorted(out_of_scope),
            "total_items": len(items)}


def render_checklist(result: dict, program: str) -> str:
    lines = [f"# Burp A/B (IDOR) checklist — {program}", "",
             f"Analysed {result['total_items']} request(s); "
             f"{len(result['endpoints'])} unique in-scope endpoint(s).", ""]
    if result["out_of_scope_hosts"]:
        lines += ["## Out of scope — do not test these hosts",
                  *[f"- {h}" for h in result["out_of_scope_hosts"]], ""]
    lines += ["## A/B tests (two of your own accounts)", "",
              "For each row: capture the request as account A, replay it with "
              "account B's session/cookies, and check whether B can see or "
              "change A's object. Also try swapping the ID value itself.", ""]
    if not result["id_tests"]:
        lines += ["No object IDs spotted. Browse more logged-in areas "
                  "(profile, orders, addresses) and re-export.", ""]
    for i, t in enumerate(result["id_tests"], 1):
        lines += [f"- [ ] **{i}. {t['method']} {t['host']}{t['path']}** — "
                  f"ID in {t['where']} (example value `{t['value']}`)",
                  f"      Example: {t['url'][:140]}"
                  + ("…" if len(t["url"]) > 140 else "")
                  + (" [authenticated]" if t.get("authenticated") else "")]
    lines += ["", "## Endpoint inventory", "",
              "| Method | Host | Path | Hits | Statuses | Auth |",
              "|---|---|---|---|---|---|"]
    for e in result["endpoints"]:
        lines.append(f"| {e['method']} | {e['host']} | {e['path']} | {e['count']} "
                     f"| {','.join(e['statuses'])} | {'yes' if e['authenticated'] else ''} |")
    lines += ["", "Record each test's outcome (blocked / allowed / data seen) "
              "with request/response evidence before reporting anything."]
    return "\n".join(lines) + "\n"
