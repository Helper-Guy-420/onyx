"""Local self-test environment: prove Onyx features work safely."""
from __future__ import annotations

import tempfile
from pathlib import Path

from .crypto import decode_jwt, encode_text, hash_text, lesson as crypto_lesson
from .demo import (render_demo_check, render_demo_lesson2,
                   render_demo_lesson3, render_demo_lesson4,
                   run_demo_check, run_demo_lesson2,
                   run_demo_lesson3, run_demo_lesson4)
from .doctor import render_doctor, run_doctor
from .learn import render_glossary, render_roadmap, render_status
from .owasp import render_owasp
from .plan import add_note, build_plan, list_notes
from .report_writer import build_report
from .roles import render_role_matrix
from .surfaces import map_surfaces, render_surfaces
from .verdict import classify_response


def run_selftest(print_fn=print) -> tuple[int, int]:
    checks = []

    def check(name, condition, detail):
        checks.append((name, bool(condition), detail))
        print_fn(f"{'PASS' if condition else 'FAIL'}: {name} — {detail}")

    print_fn("Onyx self-test environment")
    print_fn("Everything here is local/demo data. No real target is touched.")
    print_fn("")

    lesson1 = render_demo_check(run_demo_check())
    check("Lesson 1 IDOR demo", "High" in lesson1 and "demo" in lesson1.lower(),
          "B receiving A note is flagged high confidence")
    check("Lesson 2 encoded marker", "encoded" in render_demo_lesson2(run_demo_lesson2()).lower(),
          "encoded stored marker is not treated as XSS proof")
    check("Lesson 3 HTTP basics", "HTTP basics" in render_demo_lesson3(run_demo_lesson3()),
          "request/response/status explained")
    check("Lesson 4 auth vs authorization", "who are you" in render_demo_lesson4(run_demo_lesson4()),
          "authentication and authorization separated")
    check("Crypto lesson", "Encoding is NOT protection" in crypto_lesson(),
          "encoding/hash/encryption explained")
    check("Crypto encode", "aGVsbG8=" in encode_text("hello"),
          "hello encodes to Base64 aGVsbG8=")
    check("Crypto hash", "SHA-256" in hash_text("hello"),
          "SHA-256 fingerprint produced")
    check("Crypto JWT", "demo-a" in decode_jwt(
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJkZW1vLWEifQ.signature"),
        "JWT payload decoded locally")
    check("Glossary", "another user" in render_glossary("idor"),
          "IDOR explained in plain English")
    check("Status decoder", "Forbidden" in render_status(403),
          "403 explained")
    check("Roadmap", "PortSwigger" in render_roadmap(),
          "free practice path present")
    check("OWASP map", "A01 Broken Access Control" in render_owasp(),
          "OWASP categories mapped")
    check("False-positive filter", classify_response(
        200, '{"success":0,"error":{"message":"API key is required"},"results":null}')[0] == "empty",
        "success=0 error response ignored")
    check("Real candidate filter", classify_response(
        200, '{"id":1,"email":"a@example.com"}')[0] == "candidate",
        "actual record flagged")

    answers = iter(["My practice lab", "127.0.0.1", "real customer data",
                    "A owner, B outsider, C member", "B gets A note",
                    "real data appears", "lab only", "today"])
    plan = build_plan(input_fn=lambda prompt: next(answers),
                      print_fn=lambda *args: None)
    check("Testing plan", "My practice lab" in plan,
          "plan builder writes beginner plan")

    with tempfile.TemporaryDirectory() as tmp:
        notes = Path(tmp) / "notes.md"
        add_note("self-test note", notes)
        check("Notes journal", "self-test note" in list_notes(notes),
              "note saved and listed")

    report = build_report(
        "## Candidate 1: GET https://app.example.com/notes/1\nCookie: session=abc123")
    check("Report writer redaction", "abc123" not in report,
          "cookie secret removed from report draft")

    items = [
        {"method": "GET", "url": "https://app.example.com/admin/members"},
        {"method": "GET", "url": "https://app.example.com/export/invoices"},
    ]
    found = map_surfaces(items)
    check("Surface mapper", "Admin / settings" in found and "Export / download" in found,
          "risky workflows labelled without sending requests")
    check("Surface report", "sent no requests" in render_surfaces(found, "Example"),
          "surface report explains next step")

    roles = {
        "outsider": [{"method": "GET", "url": "https://app.example.com/notes/1",
                      "swap_status": 403, "verdict": "blocked"}],
        "member": [{"method": "GET", "url": "https://app.example.com/notes/1",
                    "swap_status": 200, "verdict": "CANDIDATE — verify manually"}],
        "logged_out": [{"method": "GET", "url": "https://app.example.com/notes/1",
                        "swap_status": 401, "verdict": "blocked"}],
    }
    check("Role matrix", "Member can access it" in render_role_matrix(roles, "Example"),
          "member access separated from outsider/logged-out")

    doctor = render_doctor(run_doctor(cwd=Path.cwd()))
    check("Doctor", "Onyx Doctor" in doctor,
          "doctor report produced")

    passed = sum(1 for _name, ok, _detail in checks if ok)
    print_fn("")
    print_fn(f"Self-test result: {passed}/{len(checks)} passed.")
    if passed == len(checks):
        print_fn("Onyx features checked here are working as expected.")
        print_fn("Next step: python3 -m onyx start")
    else:
        print_fn("Some checks failed. Do not trust those features until fixed.")
        print_fn("Next step: send Kali a screenshot of the FAIL lines.")
    return passed, len(checks)
