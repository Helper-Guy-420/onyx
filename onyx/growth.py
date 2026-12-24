"""Target scoring, rich-data checklist, and report quality checker."""
from __future__ import annotations

import re
from pathlib import Path


def score_target(facts: dict) -> tuple[int, list[str]]:
    """Score a target 0-100 from beginner-friendly facts.

    Facts are booleans/numbers supplied by the user after reading the
    program page. Onyx does not guess program rules.
    """
    score = 0
    reasons = []
    rules = [
        ("free_signup", 15, "free signup"),
        ("no_card", 10, "no credit card needed"),
        ("roles", 15, "roles/members/workspaces to test"),
        ("sharing", 10, "sharing/invites/exports/uploads"),
        ("api", 10, "API or mobile surface"),
        ("automation_allowed", 10, "automation not banned"),
        ("low_crowding", 10, "not heavily crowded"),
        ("fresh_feature", 10, "new feature or newer program"),
    ]
    for key, points, label in rules:
        if facts.get(key):
            score += points
            reasons.append(f"+{points}: {label}")
        else:
            reasons.append(f"+0: no {label}")
    reward = int(facts.get("low_reward") or 0)
    if reward >= 250:
        score += 10
        reasons.append("+10: Low reward is at least $250")
    elif reward >= 100:
        score += 5
        reasons.append("+5: Low reward is at least $100")
    else:
        reasons.append("+0: Low reward under $100 or unknown")
    return min(score, 100), reasons


def render_scout(facts: dict, name: str = "Target") -> str:
    score, reasons = score_target(facts)
    if score >= 75:
        verdict = "Strong Onyx fit. Worth building accounts and rich test data."
    elif score >= 50:
        verdict = "Possible fit. Check rules and crowding before spending hours."
    else:
        verdict = "Weak fit for now. Pick a softer target if you can."
    return "\n".join([
        f"Target scout: {name}",
        f"Score: {score}/100",
        verdict,
        "",
        *reasons,
        "",
        "Before testing: copy exact scope into Onyx setup, read automation",
        "rules, and create rich A/B/C test data.",
        "Next step: python3 -m onyx checklist",
    ])


def scout_questions(input_fn=input, print_fn=print) -> tuple[str, dict]:
    print_fn("Onyx target scout")
    print_fn("Answer from the program page. Onyx will not guess the rules.")
    print_fn("Type y for yes, n for no.")
    name = input_fn("Program/target name: ").strip() or "Target"
    questions = [
        ("free_signup", "Can you sign up free?"),
        ("no_card", "No credit card needed?"),
        ("roles", "Does it have roles, members, teams, or workspaces?"),
        ("sharing", "Does it have sharing, invites, exports, or uploads?"),
        ("api", "Does it have an API or mobile app in scope?"),
        ("automation_allowed", "Is automation allowed or not banned?"),
        ("low_crowding", "Does it look not heavily crowded?"),
        ("fresh_feature", "Is it a newer program or fresh feature?"),
    ]
    facts = {}
    for key, label in questions:
        facts[key] = input_fn(f"{label} [y/n] ").strip().lower() in ("y", "yes")
    reward = input_fn("Low reward in dollars, or 0 if unknown: ").strip()
    facts["low_reward"] = int(reward) if reward.isdigit() else 0
    return name, facts


def render_checklist() -> str:
    return """Rich test-data checklist

Empty accounts find nothing. Before running Onyx, create safe demo data.

Account A — owner/admin:
- [ ] Private note/file/document with a clear marker, like KALI-A-SECRET-1
- [ ] Shared workspace/project/folder
- [ ] Export/download page opened
- [ ] Share/invite page opened
- [ ] Upload/attachment created
- [ ] API key/token page opened, but do not share the secret
- [ ] Webhook/integration page opened
- [ ] Billing/invoice page opened
- [ ] Members/roles/permissions page opened
- [ ] Settings/account recovery page opened

Account B — outsider:
- [ ] Separate account, not invited into A workspace
- [ ] Own private note/file with a different marker
- [ ] Burp history exported separately as B-history.xml

Account C — low-privilege member:
- [ ] Invited into A workspace as member/viewer, not admin
- [ ] Burp history exported separately as C-history.xml
- [ ] Note what C should and should not see

Burp exports:
- [ ] A-history.xml from A browsing private/admin/export/share pages
- [ ] B-history.xml from B browsing as outsider
- [ ] C-history.xml from C browsing as member
- [ ] Keep exports private; they can contain cookies

Next step:
  python3 -m onyx session --scope scope.json --a-file A-history.xml --b-file B-history.xml --member-file C-history.xml
"""


def check_report(text: str) -> tuple[int, list[str]]:
    checks = [
        ("Title", bool(re.search(r"^#\s+.+", text, re.M)), "Add a clear title."),
        ("Affected asset", bool(re.search(r"https?://|affected asset", text, re.I)),
         "Name the exact URL/asset."),
        ("Steps to reproduce", "steps to reproduce" in text.lower(),
         "Add numbered steps another tester can repeat."),
        ("Impact", "impact" in text.lower(), "Explain what an attacker gains."),
        ("Evidence", bool(re.search(r"evidence|http 200|response|proof", text, re.I)),
         "Add safe evidence with secrets removed."),
        ("Recommended fix", bool(re.search(r"fix|remediation|recommend", text, re.I)),
         "Add a recommended fix."),
        ("No obvious secrets", not re.search(
            r"(cookie|authorization|api[_-]?key|password)\s*[:=]\s*(?!\[redacted\])\S+",
            text, re.I), "Remove cookies, tokens, passwords, and API keys."),
        ("Ownership proof", bool(re.search(r"account a|account b|owner|outsider|member", text, re.I)),
         "Say which account owned the data and which account should not see it."),
    ]
    score = round(100 * sum(1 for _n, ok, _fix in checks if ok) / len(checks))
    lines = []
    for name, ok, fix in checks:
        lines.append(f"{'PASS' if ok else 'FIX'}: {name}" + ("" if ok else f" — {fix}"))
    return score, lines


def render_report_check(path: str | Path) -> str:
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    score, lines = check_report(text)
    verdict = ("Ready to review before submitting." if score >= 85 else
               "Needs work before submitting." if score >= 50 else
               "Not ready yet. Fix the missing parts first.")
    return "\n".join([
        "Report quality check",
        f"Score: {score}/100",
        verdict,
        "",
        *lines,
        "",
        "Next step: fix every FIX line, reproduce once cleanly, then submit.",
    ])
