"""Safe beginner demo: a tiny intentionally vulnerable local app.

Everything runs on 127.0.0.1 only. The demo teaches the core A/B idea:
account A owns a private note, account B should not be able to read it,
and Onyx explains the evidence when the demo app incorrectly allows it.
"""
from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from .verdict import assess_confidence

_NOTES = {
    "1": {"id": "1", "owner": "demo-a", "title": "Account A private note",
          "body": "DEMO-A-SECRET: this belongs to account A."},
    "2": {"id": "2", "owner": "demo-b", "title": "Account B private note",
          "body": "DEMO-B-SECRET: this belongs to account B."},
}
_SESSIONS = {"demo-a-session": "demo-a", "demo-b-session": "demo-b"}


class DemoHandler(BaseHTTPRequestHandler):
    server_version = "OnyxDemo/1.0"

    def log_message(self, format, *args):  # keep beginner output clean
        return

    def _send_json(self, status: int, data: dict) -> None:
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _account(self) -> str | None:
        cookie = self.headers.get("Cookie", "")
        for part in cookie.split(";"):
            name, _, value = part.strip().partition("=")
            if name == "session":
                return _SESSIONS.get(value)
        return None

    def do_GET(self):  # noqa: N802 - BaseHTTPRequestHandler API
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        account = self._account()

        if path == "/":
            body = b"""<!doctype html><title>Onyx beginner demo</title>
<h1>Onyx beginner demo</h1>
<p>This tiny app runs only on your computer.</p>
<p>Lesson: account B should not read account A's private note.</p>
<p>Run <code>python3 -m onyx demo --check</code> for the guided check.</p>
"""
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/api/me":
            if not account:
                return self._send_json(401, {"error": "login required"})
            return self._send_json(200, {"id": account, "username": account})

        if path == "/api/notes":
            if not account:
                return self._send_json(401, {"error": "login required"})
            own = [note for note in _NOTES.values()
                   if note["owner"] == account]
            return self._send_json(200, {"results": own})

        if path.startswith("/api/notes/"):
            if not account:
                return self._send_json(401, {"error": "login required"})
            note = _NOTES.get(path.rsplit("/", 1)[-1])
            if not note:
                return self._send_json(404, {"error": "note not found"})
            # Intentional demo bug: ownership is not checked here.
            return self._send_json(200, note)

        if path == "/api/search":
            query = parse_qs(parsed.query).get("q", [""])[0]
            return self._send_json(
                200, {"query": query, "results": [], "count": 0})

        if path == "/api/comments":
            return self._send_json(200, {"results": [{
                "id": "comment-1", "owner": "demo-a",
                "body": "KALI-XSS-LESSON &lt;onyx-marker&gt;encoded&lt;/onyx-marker&gt;",
            }]})

        if path == "/admin":
            return self._send_json(403, {"error": "admins only"})

        return self._send_json(404, {"error": "not found"})


def make_demo_server(port: int = 8899) -> ThreadingHTTPServer:
    """Create the demo server bound to localhost only."""
    return ThreadingHTTPServer(("127.0.0.1", port), DemoHandler)


def _get(base_url: str, path: str, account: str | None = None):
    headers = {}
    if account:
        headers["Cookie"] = f"session=demo-{account}-session"
    request = urllib.request.Request(base_url + path, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def run_demo_check(port: int = 0) -> dict:
    """Run the guided lesson against a temporary localhost demo."""
    server = make_demo_server(port)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        a_status, a_body = _get(base_url, "/api/notes/1", "a")
        b_status, b_body = _get(base_url, "/api/notes/1", "b")
        search_status, search_body = _get(
            base_url, "/api/search?q=DEMO-A-SECRET", "b")
        admin_status, admin_body = _get(base_url, "/admin", "b")
    finally:
        server.shutdown()
        server.server_close()

    candidate = assess_confidence(b_status, b_body, "ab_swap")
    empty = assess_confidence(search_status, search_body, "probe")
    blocked = assess_confidence(admin_status, admin_body, "probe")
    return {
        "base_url": base_url,
        "a_status": a_status,
        "b_status": b_status,
        "candidate": candidate,
        "empty": empty,
        "blocked": blocked,
        "found_demo_secret": "DEMO-A-SECRET" in b_body,
    }


def render_demo_check(result: dict) -> str:
    candidate = result["candidate"]
    return "\n".join([
        "Onyx beginner demo — guided A/B lesson",
        "",
        "1. Account A opened its own private note: "
        f"HTTP {result['a_status']} (expected).",
        "2. Account B asked for account A's note by changing the ID to 1: "
        f"HTTP {result['b_status']}.",
        "3. B received A's demo secret: "
        + ("yes — this is the intentional demo bug."
           if result["found_demo_secret"] else "no."),
        f"   Confidence: {candidate['label']} ({candidate['score']}/100)",
        f"   Why: {candidate['why']}",
        f"   Next step: {candidate['next_step']}",
        "",
        "False-alarm lesson:",
        f"- Search returned no records: {result['empty']['label']} "
        f"confidence ({result['empty']['score']}/100).",
        f"- Admin page blocked B: {result['blocked']['label']} "
        f"confidence ({result['blocked']['score']}/100).",
        "",
        "What you learned: a real candidate needs actual data, the wrong "
        "account receiving it, and manual confirmation of who owns it.",
        "This demo only ran on 127.0.0.1 (your own computer).",
        "",
        "For Lesson 2, type:",
        "  python3 -m onyx demo --check --lesson 2",
    ])


def serve_demo(port: int = 8899, print_fn=print) -> None:
    server = make_demo_server(port)
    print_fn("Onyx beginner demo is running on your computer only:")
    print_fn(f"  http://127.0.0.1:{server.server_address[1]}")
    print_fn("Press Ctrl+C to stop it.")
    print_fn("For the guided lesson, stop this and run:")
    print_fn("  python3 -m onyx demo --check")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print_fn("\nDemo stopped.")
    finally:
        server.server_close()


def run_demo_lesson2(port: int = 0) -> dict:
    """Lesson 2: encoded stored marker and blocked admin access."""
    server = make_demo_server(port)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        comment_status, comment_body = _get(base_url, "/api/comments", "b")
        admin_status, admin_body = _get(base_url, "/admin", "b")
        me_status, me_body = _get(base_url, "/api/me", "b")
    finally:
        server.shutdown()
        server.server_close()
    return {
        "comment_status": comment_status,
        "marker_encoded": "&lt;onyx-marker&gt;" in comment_body,
        "marker_raw": "<onyx-marker>" in comment_body,
        "admin_status": admin_status,
        "admin_confidence": assess_confidence(admin_status, admin_body, "probe"),
        "me_status": me_status,
        "me_is_b": '"demo-b"' in me_body,
    }


def render_demo_lesson2(result: dict) -> str:
    return "\n".join([
        "Onyx beginner demo — Lesson 2: stored markers and admin access",
        "",
        f"1. Account B identity check: HTTP {result['me_status']} "
        + ("(confirmed as demo-b)." if result["me_is_b"] else "(not confirmed)."),
        f"2. Stored comment marker: HTTP {result['comment_status']}.",
        "   Marker came back encoded: "
        + ("yes — the browser treats it as text, not code."
           if result["marker_encoded"] else "no."),
        "   Raw marker present: "
        + ("yes — investigate carefully." if result["marker_raw"]
           else "no — stored XSS held in this demo."),
        f"3. Admin page as B: HTTP {result['admin_status']} "
        f"({result['admin_confidence']['label']} confidence, "
        f"{result['admin_confidence']['score']}/100).",
        "",
        "What you learned: seeing your marker stored is not enough. "
        "For stored XSS, it must come back in a form the browser executes. "
        "Encoded output is a false alarm.",
        "This demo only ran on 127.0.0.1 (your own computer).",
        "",
        "Next, check your setup. Type:",
        "  python3 -m onyx doctor",
    ])
