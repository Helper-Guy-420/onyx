"""Mine JavaScript files for API routes, parameters, and shipped secrets.

Passive analysis of JS the site already serves to your browser: extracts
route-looking strings, fetch/XHR targets, parameter names, and patterns
that look like accidentally-shipped keys. No requests beyond fetching the
JS files themselves (same-host, scope-checked, polite delay).
"""
from __future__ import annotations

import re
from urllib.parse import urljoin, urlparse

_ROUTE = re.compile(r"""["'`](/(?:api|v\d|graphql|auth|user|account|order|"""
                    r"""admin|internal|rest|services?)[\w\-./{}:$?=&%]*)["'`]""")
_FETCH = re.compile(r"""(?:fetch|axios\.\w+|\$\.ajax|XMLHttpRequest)[^\n]{0,80}"""
                    r"""["'`](https?://[^"'`\s]+|/[\w\-./{}:$]+)["'`]""")
_PARAM = re.compile(r"""[?&](\w{2,30})=""")
_SECRET = re.compile(
    r"(?i)(api[_-]?key|secret|access[_-]?token|private[_-]?key|passwd|password)"
    r"\s*[:=]\s*[\"']([A-Za-z0-9_\-./+]{12,})[\"']")
_AWS_KEY = re.compile(r"\bAKIA[0-9A-Z]{16}\b")


def mine_js(text: str, base_url: str) -> dict:
    routes = set()
    for m in _ROUTE.finditer(text):
        routes.add(m.group(1).split("?")[0])
    for m in _FETCH.finditer(text):
        routes.add(urlparse(urljoin(base_url, m.group(1))).path)
    params = sorted({m.group(1) for m in _PARAM.finditer(text)})
    secrets = []
    for m in _SECRET.finditer(text):
        value = m.group(2)
        if value.lower() in ("undefined", "null", "true", "false"):
            continue
        secrets.append({"kind": m.group(1), "preview": value[:4] + "…" + value[-2:]})
    for m in _AWS_KEY.finditer(text):
        secrets.append({"kind": "AWS access key id",
                        "preview": m.group(0)[:4] + "…" + m.group(0)[-2:]})
    return {"routes": sorted(routes), "params": params, "secrets": secrets}


def merge(results: list[dict]) -> dict:
    routes, params, secrets = set(), set(), []
    seen = set()
    for r in results:
        routes.update(r["routes"])
        params.update(r["params"])
        for s in r["secrets"]:
            k = (s["kind"], s["preview"])
            if k not in seen:
                seen.add(k)
                secrets.append(s)
    return {"routes": sorted(routes), "params": sorted(params), "secrets": secrets}
