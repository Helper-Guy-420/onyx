"""Markdown findings report generation (one per run)."""
from __future__ import annotations

from datetime import datetime, timezone


def _esc(text) -> str:
    return str(text).replace("|", "\\|")


def generate_report(run: dict) -> str:
    scope = run["scope"]
    crawl = run.get("crawl") or {}
    lines = [
        f"# Onyx Report — {scope['program']}",
        "",
        f"- **Target:** {run['target']}",
        f"- **Run started (UTC):** {run['started_at']}",
        f"- **Report generated (UTC):** {datetime.now(timezone.utc).isoformat()}",
        f"- **Audit log:** `{run['audit_log']}`",
        "",
        "## Scope summary",
        "",
        f"- Program: {scope['program']}",
        f"- Authorized targets: {', '.join(scope['authorized_targets'])}",
        f"- Exclusions: {', '.join(scope['exclusions']) or '(none)'}",
        f"- Window: {scope['start_date'] or '—'} to {scope['end_date'] or '—'}",
        f"- Scope file: `{scope['source_path']}`",
        "",
    ]

    if crawl:
        lines += ["## Mapped surface", "",
                  f"Crawled {len(crawl['pages'])} page(s) from {crawl['start_url']}.", ""]
        if crawl["fingerprints"]:
            lines += ["**Technology fingerprints:**",
                      *[f"- {fp}" for fp in crawl["fingerprints"]], ""]
        lines += ["| URL | Status | Title |", "|---|---|---|"]
        for page in crawl["pages"]:
            lines.append(f"| {_esc(page['url'])} | {page['status']} | {_esc(page.get('title', ''))} |")
        lines.append("")
        if crawl["forms"]:
            lines += ["### Forms inventory", "",
                      "| Page | Action | Method | Inputs |", "|---|---|---|---|"]
            for form in crawl["forms"]:
                inputs = ", ".join(f"{i['name']}({i['type']})" for i in form["inputs"])
                lines.append(f"| {_esc(form['page'])} | {_esc(form['action_url'])} | "
                             f"{form['method']} | {_esc(inputs)} |")
            lines.append("")

        findings = crawl["findings"]
        reportable = [f for f in findings if f.get("reportable", True)]
        intel = [f for f in findings if not f.get("reportable", True)]
        lines += ["## Header / configuration findings", "",
                  f"{len(findings)} unique finding(s) after de-duplication "
                  f"({len(reportable)} potentially reportable, "
                  f"{len(intel)} intel-only for this program).", ""]

        def _finding_lines(f):
            urls = f.get("urls") or [f["url"]]
            shown = ", ".join(urls[:3])
            more = f" (+{len(urls) - 3} more)" if len(urls) > 3 else ""
            return [f"### [{f['severity']}] {f['title']}", "",
                    f"- Affected pages: {len(urls)} — {shown}{more}",
                    f"- Evidence: `{f['evidence'][:300]}`",
                    f"- Remediation: {f['remediation']}", ""]

        if reportable:
            lines += ["### Potentially reportable (verify manually first)", ""]
            for f in reportable:
                lines += _finding_lines(f)
        if intel:
            lines += ["### Intel only — excluded by this program, do not report", "",
                      "These observations are real, but the program policy "
                      "excludes this category. Submitting them risks a "
                      "not-applicable close. Use as mapping intel only.", ""]
            for f in intel:
                lines += _finding_lines(f)
        if not findings:
            lines += ["No header/configuration findings.", ""]
        js = crawl.get("js_intel") or {}
        if js.get("files"):
            lines += ["## JavaScript intel (passive)", "",
                      f"Mined {len(js['files'])} JS file(s): "
                      f"{len(js['routes'])} route(s), {len(js['params'])} parameter name(s).", ""]
            if js["routes"]:
                lines += ["### Routes found in JS", "",
                          *[f"- `{r}`" for r in js["routes"][:100]], ""]
            if js["params"]:
                lines += [f"Parameter names seen: {', '.join(js['params'][:60])}", ""]
            if js["secrets"]:
                lines += ["### Possible shipped secrets — verify manually", "",
                          *[f"- {x['kind']}: `{x['preview']}`" for x in js["secrets"]],
                          "", "Previews are masked. Confirm in the JS file before "
                          "reporting; many are public keys by design.", ""]

    if run.get("tools"):
        lines += ["## Tool evidence", "",
                  "| Tool | Status | Evidence file |", "|---|---|---|"]
        for t in run["tools"]:
            lines.append(f"| {t['tool']} | {t['status']} | "
                         f"{'`' + t['evidence'] + '`' if t.get('evidence') else '—'} |")
        lines.append("")

    enum = run.get("local_enumeration")
    if enum:
        lines += ["## Local privilege-escalation enumeration (evidence only)", "",
                  f"Host: {enum['hostname']} — {enum['platform']}", "",
                  f"_{enum['disclaimer']}_", ""]
        for section in enum["sections"]:
            lines += [f"### {section['title']}", "",
                      f"`$ {section['command']}`", "",
                      "```", section["output"], "```", "",
                      f"Manual verification: {section['note']}", ""]

    lines += [
        "## Bugcrowd-style submission outline (fill in by hand)",
        "",
        "Onyx maps and collects evidence; it does not write your submission. "
        "For each finding you verify manually, complete:",
        "",
        "- **Title:**",
        "- **Severity / VRT category:**",
        "- **Affected URL / asset (confirm it is in scope):**",
        "- **Summary:**",
        "- **Steps to reproduce:** 1. … 2. … 3. …",
        "- **Expected vs. actual behaviour:**",
        "- **Impact:**",
        "- **Evidence:** (screenshots, request/response, audit-log timestamps)",
        "- **Remediation suggestion:**",
        "",
        "_Generated by Onyx v1 — authorized testing only. Every action in this "
        "run is recorded in the audit log._",
        "",
    ]
    return "\n".join(lines)
