"""Sensitive-endpoint prober: one auth export in, a verdict table out.

Probes a built-in list of admin/sensitive API collections on an in-scope
host using account B's session (from a Burp export), so the user does not
have to click through every admin menu to capture traffic first.
Read-only GETs, polite delay, scope-checked, body previews truncated.
"""
from __future__ import annotations

import time
from urllib.parse import urljoin

from .abswap import replay
from .verdict import assess_confidence, classify_response

# Common sensitive collections (Files.com-style REST + Faraday /v1 + generic).
ENDPOINTS = [
    "/api/rest/v1/users", "/api/rest/v1/groups", "/api/rest/v1/partners",
    "/api/rest/v1/secrets", "/api/rest/v1/automations",
    "/api/rest/v1/sso_strategies", "/api/rest/v1/gpg_keys",
    "/api/rest/v1/public_keys", "/api/rest/v1/api_keys",
    "/api/rest/v1/bundles", "/api/rest/v1/behaviors/folders/%2F",
    "/api/rest/v1/history", "/api/rest/v1/site", "/api/rest/v1/invoices",
    "/api/rest/v1/workspaces", "/api/rest/v1/permissions",
    "/api/rest/v1/notifications", "/api/rest/v1/expectations",
    "/api/rest/v1/syncs", "/api/rest/v1/remote_servers",
    "/api/rest/v1/inboxes", "/api/rest/v1/folder_behaviors",
    "/api/rest/v1/settings", "/api/rest/v1/admins",
    # Faraday-style versioned API (api.faraday.ai/v1/...): tenant objects.
    "/v1/accounts", "/v1/accounts/current", "/v1/me", "/v1/connections",
    "/v1/datasets", "/v1/uploads", "/v1/cohorts", "/v1/streams",
    "/v1/targets", "/v1/outcomes", "/v1/pipelines", "/v1/webhook_endpoints",
]


def discovered_paths(items: list[dict]) -> list[str]:
    """Every distinct API path seen in a captured history.

    Covers /api/... and versioned /v1/... (Faraday) plus GraphQL paths.
    Query strings are dropped so variants of one path probe only once.
    """
    from urllib.parse import urlparse
    paths = []
    for it in items:
        path = urlparse(it.get("url") or "").path
        if ("/api/" in path or path.startswith("/v1/")
                or "/graphql" in path) and path not in paths:
            paths.append(path)
    return paths


def run_probe(base_url: str, auth: str, scope, extra_headers=None,
              delay: float = 1.0, sender=replay, sleep=time.sleep,
              extra_paths: list[str] | None = None, start_index=0,
              initial_results=None, progress_callback=None) -> list[dict]:
    delay = max(delay, 0.5)
    results = list(initial_results or [])
    paths = list(ENDPOINTS) + [p for p in (extra_paths or [])
                               if p not in ENDPOINTS]
    for index, path in enumerate(paths):
        if index < start_index:
            continue
        url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
        if not scope.check(url)[0]:
            results.append({"url": url, "status": 0, "length": 0,
                            "preview": "", "verdict": "out of scope — skipped"})
            if progress_callback is not None:
                progress_callback(index + 1, len(paths), results)
            continue
        item = {"method": "GET", "url": url, "request": "GET / HTTP/1.1\n\n"}
        out = sender(item, auth, extra_headers)
        status, length = out[0], out[1]
        preview = out[2] if len(out) > 2 else ""
        kind, verdict = classify_response(status, preview)
        if kind == "candidate":
            verdict = "CANDIDATE — data returned"
        elif kind == "empty":
            verdict = "empty 200"
        elif kind == "login":
            verdict = "login page — session not accepted"
        results.append({"url": url, "status": status, "length": length,
                        "preview": preview, "verdict": verdict,
                        "confidence": assess_confidence(
                            status, preview, "probe")})
        if progress_callback is not None:
            progress_callback(index + 1, len(paths), results)
        sleep(delay)
    return results


def render_probe(results: list[dict], program: str, base_url: str) -> str:
    cands = sorted(
        [r for r in results if r["verdict"].startswith("CANDIDATE")],
        key=lambda r: r.get("confidence", {}).get("score", 0), reverse=True)
    lines = [f"# Endpoint probe — {program}", "",
             f"Base: {base_url}  |  probed as account B, read-only GETs.",
             f"{len(results)} endpoint(s), {len(cands)} candidate(s) "
             "returned data.", "", "## Candidates", ""]
    for r in cands:
        lines.append(f"- **GET {r['url']}** — {r['status']} "
                     f"({r['length']} bytes)")
        conf = r.get("confidence") or {}
        if conf:
            lines.append(f"  - confidence: **{conf['label']} "
                         f"({conf['score']}/100)** — {conf['why']}")
            lines.append(f"  - next step: {conf['next_step']}")
        if r["preview"]:
            lines.append(f"  - body preview: `{r['preview'][:300]}`")
    if not cands:
        lines.append("- none")
    lines += ["", "## All probes", "", "| URL | Status | Verdict |",
              "|---|---|---|"]
    for r in results:
        lines.append(f"| {r['url']} | {r['status']} | {r['verdict']} |")
    return "\n".join(lines) + "\n"
