"""Free passive recon: crt.sh subdomains + Wayback URL inventory.

No API keys. Only queries public indexes for a domain the scope file
authorizes; every result is scope-checked before being reported as
testable, and out-of-scope names are listed separately as do-not-test.
"""
from __future__ import annotations

import json
import urllib.parse
import urllib.request


def _get_json(url: str, timeout: float = 20.0):
    req = urllib.request.Request(url, headers={"User-Agent": "Onyx recon"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def crtsh_subdomains(domain: str, fetcher=_get_json) -> list[str]:
    url = "https://crt.sh/?" + urllib.parse.urlencode(
        {"q": f"%.{domain}", "output": "json"})
    names = set()
    for row in fetcher(url) or []:
        for name in str(row.get("name_value", "")).splitlines():
            name = name.strip().lower().lstrip("*.")
            if name.endswith(domain):
                names.add(name)
    return sorted(names)


def wayback_urls(domain: str, limit: int = 500, fetcher=_get_json) -> list[str]:
    url = "https://web.archive.org/cdx/search/cdx?" + urllib.parse.urlencode(
        {"url": f"{domain}/*", "output": "json", "fl": "original",
         "collapse": "urlkey", "limit": str(limit)})
    rows = fetcher(url) or []
    return sorted({r[0] for r in rows[1:] if r})


def run_recon(domain: str, scope, fetcher=_get_json) -> dict:
    subs = crtsh_subdomains(domain, fetcher)
    urls = wayback_urls(domain, fetcher=fetcher)
    return {
        "domain": domain,
        "subdomains_in_scope": [s for s in subs
                                if scope.check(f"https://{s}")[0]],
        "subdomains_out_of_scope": [s for s in subs
                                    if not scope.check(f"https://{s}")[0]],
        "wayback_urls_in_scope": [u for u in urls if scope.check(u)[0]],
        "wayback_total": len(urls),
    }


def render_recon(result: dict, program: str) -> str:
    lines = [f"# Recon — {result['domain']} ({program})", "",
             "## Subdomains in scope (testable)", ""]
    lines += [f"- {s}" for s in result["subdomains_in_scope"]] or ["- none"]
    lines += ["", "## Subdomains OUT of scope (do not test)", ""]
    lines += [f"- {s}" for s in result["subdomains_out_of_scope"]] or ["- none"]
    lines += ["", f"## Wayback URLs in scope "
              f"({len(result['wayback_urls_in_scope'])} of "
              f"{result['wayback_total']} archived)", ""]
    lines += [f"- {u}" for u in result["wayback_urls_in_scope"][:200]]
    return "\n".join(lines) + "\n"
