"""Beginner learning helpers: glossary, status codes, and roadmap."""
from __future__ import annotations

GLOSSARY = {
    "scope": ("The exact targets you are authorized to test. Anything "
              "outside scope is off limits, even if it looks interesting."),
    "authorization": ("Permission to test, and also what an account is "
                      "allowed to do. Context tells you which meaning applies."),
    "authentication": ("Proving who you are, usually with a password, "
                       "token, or multi-factor code."),
    "idor": ("Insecure Direct Object Reference: changing an ID in a "
             "request and receiving another user's object."),
    "broken access control": ("The server lets a user reach data or "
                              "functions their account should not reach."),
    "session": ("The cookie or token that keeps you signed in after login."),
    "cookie": ("A small value the browser sends back to a site, often "
               "used to identify your session."),
    "token": ("A secret value used like a key. Treat tokens like passwords."),
    "candidate": ("Something Onyx flagged for manual verification. A "
                  "candidate is not proof of a vulnerability."),
    "false positive": ("A flagged result that turns out to be harmless "
                       "or expected behaviour."),
    "xss": ("Cross-site scripting: attacker-controlled text is treated "
            "by a browser as code instead of plain text."),
    "sqli": ("SQL injection: input changes a database query instead of "
             "being treated as ordinary data."),
    "cors": ("Cross-Origin Resource Sharing: rules for whether one "
             "website may read another site's responses in a browser."),
    "csrf": ("Cross-Site Request Forgery: tricking a signed-in browser "
             "into sending an unwanted request."),
    "ssrf": ("Server-Side Request Forgery: making a server fetch a URL "
             "the attacker chooses."),
    "evidence": ("The request, response, screenshots, and notes that let "
                 "someone reproduce and verify a finding."),
    "impact": ("What an attacker could actually do or learn because of "
               "the weakness."),
    "remediation": ("The fix: what the owner should change so the "
                    "weakness no longer works."),
}

STATUS_CODES = {
    200: ("OK", "The request succeeded. Check whether the data returned "
                 "belongs to the account that asked."),
    201: ("Created", "Something new was created. Confirm it belongs to "
                      "the right account."),
    204: ("No Content", "Success with no response body."),
    301: ("Moved Permanently", "The server redirected to another URL."),
    302: ("Found / Redirect", "Follow where it sends you; login redirects "
                              "often mean the session was not accepted."),
    400: ("Bad Request", "The server rejected the request shape or input."),
    401: ("Unauthorized", "Authentication is missing or invalid. The "
                           "session may be expired."),
    403: ("Forbidden", "The server understood the request but refuses "
                        "access. This often means access control held."),
    404: ("Not Found", "The object does not exist, or the server hides "
                        "objects you may not access. Both can be safe."),
    405: ("Method Not Allowed", "That HTTP method is not allowed here."),
    409: ("Conflict", "The request conflicts with current state."),
    422: ("Unprocessable Content", "Input was understood but failed "
                                    "validation."),
    429: ("Too Many Requests", "Rate limiting. Slow down and respect it."),
    500: ("Server Error", "The server failed. Note the input and check "
                           "whether it repeats; do not keep hammering it."),
}


def render_glossary(term: str | None = None) -> str:
    if term:
        key = term.strip().lower()
        if key in GLOSSARY:
            return f"{key}\n\n{GLOSSARY[key]}"
        matches = [name for name in GLOSSARY if key in name]
        if matches:
            lines = [f"No exact term '{term}'. Did you mean:"]
            lines += [f"- {name}: {GLOSSARY[name]}" for name in matches]
            return "\n".join(lines)
        return (f"No glossary entry for '{term}' yet.\n"
                "Type: python3 -m onyx glossary")
    lines = ["Onyx beginner glossary", ""]
    lines += [f"- {name}: {meaning}" for name, meaning in GLOSSARY.items()]
    lines += ["", "For one term, type:",
              "  python3 -m onyx glossary idor"]
    return "\n".join(lines)


def render_status(code: int | None = None) -> str:
    if code is not None:
        if code in STATUS_CODES:
            name, meaning = STATUS_CODES[code]
            return f"HTTP {code} — {name}\n\n{meaning}"
        return (f"HTTP {code} is not in Onyx's beginner decoder yet.\n"
                "Type: python3 -m onyx status")
    lines = ["HTTP status codes beginners see most", ""]
    lines += [f"- {code} {name}: {meaning}"
              for code, (name, meaning) in STATUS_CODES.items()]
    lines += ["", "For one code, type:", "  python3 -m onyx status 403"]
    return "\n".join(lines)


def render_roadmap() -> str:
    return "\n".join([
        "Onyx beginner practice roadmap",
        "",
        "1. Learn the legal line: only test systems you own or are "
        "authorized to test.",
        "2. Run Onyx Lesson 1: python3 -m onyx demo --check",
        "3. Run Onyx Lesson 2: python3 -m onyx demo --check --lesson 2",
        "4. Run Onyx Lesson 3 (HTTP basics): "
        "python3 -m onyx demo --check --lesson 3",
        "5. Run Onyx Lesson 4 (authentication vs authorization): "
        "python3 -m onyx demo --check --lesson 4",
        "6. Practise free in PortSwigger Web Security Academy Apprentice "
        "labs: access control and authentication first.",
        "7. Practise in deliberately vulnerable local apps such as OWASP "
        "Juice Shop or WebGoat.",
        "8. For every lab, write notes: what you sent, what came back, "
        "why it matters, and how to fix it.",
        "9. Only then pick a bug bounty program, copy its exact scope "
        "into Onyx setup, and test slowly.",
        "",
        "Next step: python3 -m onyx glossary",
    ])
