"""OWASP coverage map: what Onyx checks, and what remains manual."""
from __future__ import annotations

CATEGORIES = [
    ("A01 Broken Access Control", "covered",
     "A/B swap, endpoint probe, aggression pack, evidence packs.",
     "Manually verify ownership, roles, exports, attachments, and background jobs."),
    ("A02 Cryptographic Failures", "partial",
     "Header/cookie checks and masked secret-pattern spotting.",
     "Manually review TLS, password storage claims, token design, and sensitive data handling."),
    ("A03 Injection", "partial",
     "SQLi/SSTI error probes and reflected-input checks.",
     "Manually test inputs in a lab/program scope; Onyx does not dump databases."),
    ("A04 Insecure Design", "manual",
     "Testing plan and notes help structure manual review.",
     "Review business logic, abuse cases, rate limits, and workflow design."),
    ("A05 Security Misconfiguration", "covered",
     "Headers, cookies, CORS, open redirects, exposed endpoint probing, JS mining.",
     "Review cloud/storage/admin settings and error pages manually."),
    ("A06 Vulnerable and Outdated Components", "partial",
     "Tech fingerprinting and optional nuclei/whatweb wrappers if installed.",
     "Confirm versions and advisories manually; a banner alone is not proof."),
    ("A07 Identification and Authentication Failures", "partial",
     "Session/auth extraction checks, login-page detection, Lesson 4.",
     "Manually review password reset, MFA, lockout, and account recovery in scope."),
    ("A08 Software and Data Integrity Failures", "manual",
     "Snapshot/change monitoring can show unexpected changes.",
     "Review update, upload, deserialization, and supply-chain paths manually."),
    ("A09 Security Logging and Monitoring Failures", "manual",
     "Onyx audit log records your own testing actions.",
     "You usually cannot prove the target's logging from outside; note it, do not guess."),
    ("A10 Server-Side Request Forgery", "manual",
     "Onyx flags URL-fetching surfaces during recon/checks where visible.",
     "Only test SSRF where the program explicitly allows it and with safe callbacks."),
]


def render_owasp() -> str:
    lines = [
        "Onyx OWASP coverage map",
        "",
        "Covered means Onyx has a direct check. Partial means Onyx helps "
        "but manual verification is required. Manual means Onyx mainly "
        "helps you plan, note, and report.",
        "",
    ]
    for name, level, onyx, manual in CATEGORIES:
        lines += [
            f"## {name} — {level}",
            f"Onyx: {onyx}",
            f"Beginner next check: {manual}",
            "",
        ]
    lines += [
        "Next step: write your plan before testing.",
        "  python3 -m onyx plan",
    ]
    return "\n".join(lines)


def owasp_label(text: str) -> str:
    lowered = (text or "").lower()
    if any(word in lowered for word in ("idor", "access control", "account b", "a/b")):
        return "A01 Broken Access Control"
    if any(word in lowered for word in ("sql", "ssti", "injection", "xss", "reflected")):
        return "A03 Injection"
    if any(word in lowered for word in ("cors", "redirect", "header", "cookie", "graphql")):
        return "A05 Security Misconfiguration"
    if any(word in lowered for word in ("login", "session", "authentication", "mfa")):
        return "A07 Identification and Authentication Failures"
    return "Unmapped — verify manually"
