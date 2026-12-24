"""Role-matrix testing: owner requests replayed as other roles.

Beginner idea:
- A = owner/admin who owns private objects.
- B = outsider, unrelated account. B should see none of A's private data.
- C = low-privilege member inside A's workspace. C may see shared things,
  but should not get owner/admin-only data or actions.
- Logged out = nobody. Should see no private data.

Onyx replays A's object requests as each role and builds a matrix.
A candidate is not proof; a person verifies ownership and expected access.
"""
from __future__ import annotations

import time

from .abswap import replay, run_swap


def _logged_out_sender(item, _cookie, extra_headers=None, id_map=None):
    return replay(item, "Cookie: ", extra_headers)


def run_role_matrix(items, scope, outsider_cookie="", member_cookie="",
                    delay=1.0, max_requests=100, sleep=time.sleep,
                    sender=replay) -> dict:
    roles = {}
    if outsider_cookie:
        roles["outsider"] = run_swap(
            items, scope, outsider_cookie, delay=delay,
            max_requests=max_requests, sleep=sleep, sender=sender)
    if member_cookie:
        roles["member"] = run_swap(
            items, scope, member_cookie, delay=delay,
            max_requests=max_requests, sleep=sleep, sender=sender)
    roles["logged_out"] = run_swap(
        items, scope, "", delay=delay, max_requests=max_requests,
        sleep=sleep, sender=_logged_out_sender if sender is replay else sender)
    return roles


def _is_candidate(result) -> bool:
    return bool(result and result.get("verdict", "").startswith("CANDIDATE"))


def render_role_matrix(roles: dict, program: str) -> str:
    urls = []
    seen = set()
    for results in roles.values():
        for result in results:
            key = (result["method"], result["url"])
            if key not in seen:
                seen.add(key)
                urls.append(key)
    by_role = {
        role: {(r["method"], r["url"]): r for r in results}
        for role, results in roles.items()
    }
    lines = [
        f"# Role matrix — {program}",
        "",
        "A owner requests were replayed as other roles.",
        "Outsider and logged-out should see no private A data.",
        "Member may see shared workspace data, but not owner/admin-only data.",
        "A candidate is not proof. Verify who owns the data and what that",
        "role should be allowed to see before reporting.",
        "",
        "| Method | URL | Outsider | Member | Logged out | Meaning |",
        "|---|---|---|---|---|---|",
    ]
    interesting = []
    for method, url in urls:
        cells = {}
        for role in ("outsider", "member", "logged_out"):
            result = by_role.get(role, {}).get((method, url))
            if result is None:
                cells[role] = "not tested"
            else:
                mark = "CANDIDATE" if _is_candidate(result) else "held"
                cells[role] = f"{result['swap_status']} {mark}"
        outsider = _is_candidate(by_role.get("outsider", {}).get((method, url)))
        member = _is_candidate(by_role.get("member", {}).get((method, url)))
        logged = _is_candidate(by_role.get("logged_out", {}).get((method, url)))
        if logged:
            meaning = "Serious: private-looking data without login. Verify first."
        elif outsider:
            meaning = "Outsider may see A data. Verify ownership."
        elif member:
            meaning = "Member can access it. Check if member should."
        else:
            meaning = "Held for tested roles."
        if outsider or member or logged:
            interesting.append((method, url, meaning))
        lines.append(
            f"| {method} | {url[:120]} | {cells['outsider']} | "
            f"{cells['member']} | {cells['logged_out']} | {meaning} |")
    lines += ["", "## Verify these first", ""]
    if interesting:
        for method, url, meaning in interesting:
            lines.append(f"- **{method} {url}** — {meaning}")
    else:
        lines.append("- Nothing flagged. Tested roles were held.")
    lines += [
        "",
        "Next step: for each candidate, confirm the data belongs to A,",
        "confirm that role should not see it, repeat once cleanly, then",
        "write the report with secrets removed.",
    ]
    return "\n".join(lines) + "\n"
