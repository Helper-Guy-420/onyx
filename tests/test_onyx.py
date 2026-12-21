"""Onyx tests: scope gate, audit log, report, and a localhost end-to-end run.

Run from the project root:  python3 -m unittest discover -s tests -v
No external network is touched — the E2E test uses 127.0.0.1 only.
"""
import json
import sys
import tempfile
import threading
import unittest
from datetime import date, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from onyx.audit import AuditLog
from onyx.checkpoints import Checkpointer
from onyx.crawler import Crawler
from onyx.report import generate_report
from onyx.scope import Scope, ScopeError

TODAY = date.today()


def write_scope(tmp, **overrides):
    data = {
        "program": "Test Program",
        "authorized_targets": ["example.com", "*.example.com", "127.0.0.1"],
        "exclusions": ["admin.example.com"],
        "start_date": str(TODAY - timedelta(days=1)),
        "end_date": str(TODAY + timedelta(days=30)),
        "authorization_attestation": "I confirm I am authorized to test these targets.",
        "preapproved_categories": ["crawl"],
    }
    data.update(overrides)
    path = Path(tmp) / "scope.json"
    path.write_text(json.dumps(data))
    return path


class ScopeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_in_scope_exact_and_wildcard(self):
        scope = Scope.load(write_scope(self.tmp.name))
        self.assertTrue(scope.check("https://example.com/login")[0])
        self.assertTrue(scope.check("https://app.example.com/")[0])
        self.assertTrue(scope.check("127.0.0.1")[0])

    def test_out_of_scope_refused(self):
        scope = Scope.load(write_scope(self.tmp.name))
        self.assertFalse(scope.check("https://other-site.test/")[0])
        self.assertFalse(scope.check("https://example.com.evil.test/")[0])

    def test_exclusion_wins_over_wildcard(self):
        scope = Scope.load(write_scope(self.tmp.name))
        allowed, reason = scope.check("https://admin.example.com/")
        self.assertFalse(allowed)
        self.assertIn("exclusion", reason)

    def test_expired_scope_refused(self):
        path = write_scope(self.tmp.name, end_date=str(TODAY - timedelta(days=1)))
        with self.assertRaises(ScopeError):
            Scope.load(path)

    def test_missing_attestation_refused(self):
        path = write_scope(self.tmp.name, authorization_attestation="")
        with self.assertRaises(ScopeError):
            Scope.load(path)

    def test_missing_file_refused(self):
        with self.assertRaises(ScopeError):
            Scope.load(Path(self.tmp.name) / "nope.json")

    def test_cidr_matching(self):
        path = write_scope(self.tmp.name, authorized_targets=["192.0.2.0/24"])
        scope = Scope.load(path)
        self.assertTrue(scope.check("192.0.2.55")[0])
        self.assertFalse(scope.check("192.0.3.55")[0])


class AuditAndCheckpointTests(unittest.TestCase):
    def test_audit_log_jsonl_and_checkpoint_decisions(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = Scope.load(write_scope(tmp))
            log_path = Path(tmp) / "audit.jsonl"
            with AuditLog(log_path) as audit:
                audit.log("run_start", target="https://example.com")
                cp = Checkpointer(scope, audit, input_fn=lambda prompt: "yes")
                self.assertTrue(cp.approve("crawl", "crawl"))          # preapproved
                self.assertTrue(cp.approve("port_scan", "nmap"))       # typed yes
                cp_no = Checkpointer(scope, audit, input_fn=lambda prompt: "no")
                self.assertFalse(cp_no.approve("vuln_scan", "nuclei"))  # denied
            records = [json.loads(line) for line in log_path.read_text().splitlines()]
            events = [r["event"] for r in records]
            self.assertEqual(events[0], "run_start")
            decisions = [r["decision"] for r in records if r["event"] == "checkpoint"]
            self.assertEqual(decisions, ["preapproved_in_scope", "approved", "denied"])
            self.assertTrue(all("ts" in r for r in records))


class ReportTests(unittest.TestCase):
    def test_report_sections(self):
        run = {
            "target": "https://example.com", "started_at": "2026-12-20T00:00:00Z",
            "audit_log": "audit.jsonl",
            "scope": {"program": "Test", "authorized_targets": ["example.com"],
                      "exclusions": [], "start_date": "2026-12-01",
                      "end_date": "2027-01-01", "source_path": "scope.json"},
            "crawl": {"start_url": "https://example.com",
                      "pages": [{"url": "https://example.com", "status": 200, "title": "Home"}],
                      "forms": [], "fingerprints": ["Server: test"],
                      "findings": [{"title": "Missing security header: x-frame-options",
                                    "severity": "low", "url": "https://example.com",
                                    "evidence": "headers", "remediation": "Add it."}]},
            "tools": [{"tool": "nmap", "status": "not_installed"}],
        }
        report = generate_report(run)
        for needle in ["# Onyx Report", "## Scope summary", "## Mapped surface",
                       "## Header / configuration findings", "## Tool evidence",
                       "## Bugcrowd-style submission outline"]:
            self.assertIn(needle, report)


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/":
            body = (b"<html><head><title>Lab Home</title>"
                    b"<meta name='generator' content='LabCMS 1.0'></head><body>"
                    b"<a href='/login'>Login</a> <a href='https://outside.test/'>out</a>"
                    b"</body></html>")
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Server", "LabServer/2.0")
            self.send_header("Set-Cookie", "session=abc; Path=/")
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/login":
            body = (b"<html><head><title>Login</title></head><body>"
                    b"<form action='/auth' method='post'>"
                    b"<input name='user' type='text'>"
                    b"<input name='pass' type='password'></form></body></html>")
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()


class LocalhostEndToEndTests(unittest.TestCase):
    def test_crawl_report_audit_against_localhost(self):
        server = HTTPServer(("127.0.0.1", 0), _Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                scope = Scope.load(write_scope(tmp))
                log_path = Path(tmp) / "audit.jsonl"
                with AuditLog(log_path) as audit:
                    crawler = Crawler(scope, audit, max_pages=10, delay=0)
                    result = crawler.crawl(f"http://127.0.0.1:{port}/")
                urls = [p["url"] for p in result["pages"]]
                self.assertIn(f"http://127.0.0.1:{port}/", urls)
                self.assertIn(f"http://127.0.0.1:{port}/login", urls)
                self.assertFalse(any("outside.test" in u for u in urls))
                self.assertEqual(len(result["forms"]), 1)
                self.assertEqual(result["forms"][0]["method"], "post")
                titles = [f["title"] for f in result["findings"]]
                self.assertTrue(any("content-security-policy" in t for t in titles))
                cookie = [f for f in result["findings"]
                          if f.get("category") == "cookie-flags"]
                self.assertEqual(len(cookie), 1)  # grouped, one per host
                self.assertIn("session", cookie[0].get("cookies", []))
                self.assertTrue(any("LabServer" in fp for fp in result["fingerprints"]))
                records = [json.loads(l) for l in log_path.read_text().splitlines()]
                self.assertTrue(any(r["event"] == "crawl_complete" for r in records))
                report = generate_report({
                    "target": f"http://127.0.0.1:{port}/", "started_at": "now",
                    "audit_log": str(log_path), "scope": scope.summary(),
                    "crawl": result, "tools": []})
                self.assertIn("Lab Home", report)
        finally:
            server.shutdown()


class DedupeAndFilterTests(unittest.TestCase):
    def test_excluded_categories_and_report_split(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_scope(tmp, excluded_finding_categories=[
                "missing-header:*", "cookie-flags"])
            scope = Scope.load(path)
            self.assertTrue(scope.is_finding_excluded("missing-header:content-security-policy"))
            self.assertTrue(scope.is_finding_excluded("cookie-flags"))
            self.assertFalse(scope.is_finding_excluded("idor"))
            crawl = {"start_url": "https://example.com/", "pages": [],
                     "forms": [], "fingerprints": [],
                     "findings": [
                         {"title": "Missing security header: content-security-policy",
                          "category": "missing-header:content-security-policy",
                          "severity": "medium", "url": "https://example.com/",
                          "urls": ["https://example.com/", "https://example.com/a"],
                          "page_count": 2, "reportable": False,
                          "evidence": "headers", "remediation": "Add CSP."}]}
            report = generate_report({"target": "https://example.com/",
                                      "started_at": "now", "audit_log": "x",
                                      "scope": scope.summary(),
                                      "crawl": crawl, "tools": []})
            self.assertIn("Intel only", report)
            self.assertIn("Affected pages: 2", report)
            self.assertIn("1 unique finding(s)", report)


if __name__ == "__main__":
    unittest.main()
