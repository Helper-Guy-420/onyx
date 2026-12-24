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


class BurpAndJsTests(unittest.TestCase):
    def test_burp_analysis_finds_idor_candidates(self):
        import base64 as b64
        from onyx.burp import analyse, load_history, render_checklist
        req = b64.b64encode(b"GET /api/orders/12345 HTTP/1.1\r\nCookie: s=abc\r\n\r\n").decode()
        xml = f"""<?xml version="1.0"?><items>
        <item><url>https://www.zomato.com/api/orders/12345</url><method>GET</method>
        <status>200</status><request base64="true">{req}</request></item>
        <item><url>https://blog.zomato.com/api/orders/999</url><method>GET</method>
        <status>200</status><request base64="true">{req}</request></item>
        </items>"""
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "history.xml"; f.write_text(xml)
            scope = Scope.load(str(Path(__file__).parent.parent / "scope.example.json")) \
                if False else None
            from onyx.scope import Scope as _S
            scope_file = Path(td) / "scope.json"
            scope_file.write_text(json.dumps({
                "program": "Test", "authorized_targets": ["www.zomato.com"],
                "exclusions": ["blog.zomato.com"], "authorization_attestation": "authorized",
                "start_date": "2020-01-01", "end_date": "2099-01-01"}))
            scope = _S.load(str(scope_file))
            result = analyse(load_history(f), scope)
            self.assertEqual(len(result["id_tests"]), 1)
            self.assertEqual(result["out_of_scope_hosts"], ["blog.zomato.com"])
            self.assertIn("A/B tests", render_checklist(result, "Test"))

    def test_js_mining(self):
        from onyx.jsmine import mine_js
        js = """fetch('/api/v2/orders?user_id=5'); const k={api_key:"abcd1234efgh5678"};
                var u="/graphql";"""
        out = mine_js(js, "https://www.zomato.com/app.js")
        self.assertIn("/api/v2/orders", out["routes"])
        self.assertIn("user_id", out["params"])
        self.assertTrue(out["secrets"])
        self.assertNotIn("abcd1234efgh5678", json.dumps(out))


class TestAbSwap(unittest.TestCase):
    def _scope(self):
        from onyx.scope import Scope
        return Scope(program="test", authorized_targets=["127.0.0.1"],
                     exclusions=[], authorization_attestation="mine",
                     start_date=date(2020, 1, 1), end_date=date(2030, 1, 1))

    def test_selects_only_id_carrying_authed_in_scope_gets(self):
        from onyx.abswap import select_candidates
        base = "http://127.0.0.1:9"
        items = [
            {"url": f"{base}/api/keys/12345", "method": "GET", "status": "200",
             "request": "GET / HTTP/1.1\nCookie: a=1\n\n"},
            {"url": f"{base}/api/keys/12345", "method": "DELETE", "status": "200",
             "request": "DELETE / HTTP/1.1\nCookie: a=1\n\n"},
            {"url": f"{base}/api/settings", "method": "GET", "status": "200",
             "request": "GET / HTTP/1.1\nCookie: a=1\n\n"},
            {"url": "http://evil.example/api/keys/12345", "method": "GET",
             "status": "200", "request": "GET / HTTP/1.1\nCookie: a=1\n\n"},
            {"url": f"{base}/api/keys?user_id=777", "method": "GET",
             "status": "200", "request": "GET / HTTP/1.1\n\n"},
        ]
        picked = select_candidates(items, self._scope(), False, 100)
        self.assertEqual([p["url"] for p in picked],
                         [f"{base}/api/keys/12345"])
        picked = select_candidates(items, self._scope(), True, 100)
        self.assertEqual(len(picked), 2)

    def test_replay_swaps_cookie_and_flags_candidates(self):
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from onyx.abswap import run_swap

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                cookie = self.headers.get("Cookie", "")
                if self.path == "/api/leaky/111" and "b=2" in cookie:
                    body, code = b"a-data", 200
                elif "b=2" in cookie:
                    body, code = b"no", 403
                else:
                    body, code = b"ok", 200
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            port = server.server_address[1]
            items = [
                {"url": f"http://127.0.0.1:{port}/api/keys/12345",
                 "method": "GET", "status": "200",
                 "request": "GET / HTTP/1.1\nCookie: a=1\n\n"},
                {"url": f"http://127.0.0.1:{port}/api/leaky/111",
                 "method": "GET", "status": "200",
                 "request": "GET / HTTP/1.1\nCookie: a=1\n\n"},
            ]
            results = run_swap(items, self._scope(), "b=2", delay=0.5,
                               sleep=lambda s: None)
            self.assertEqual(results[0]["swap_status"], 403)
            self.assertEqual(results[0]["verdict"], "blocked")
            self.assertEqual(results[1]["swap_status"], 200)
            self.assertTrue(results[1]["verdict"].startswith("CANDIDATE"))
        finally:
            server.shutdown()


class TestAbSwapPaths(unittest.TestCase):
    def test_path_objects_and_b_traffic_excluded(self):
        from onyx.abswap import select_candidates
        from onyx.scope import Scope
        scope = Scope(program="t", authorized_targets=["127.0.0.1"],
                      authorization_attestation="mine",
                      start_date=date(2020, 1, 1), end_date=date(2030, 1, 1))
        items = [
            {"url": "http://127.0.0.1:9/api/rest/v1/folders/kali1-private",
             "method": "GET", "status": "200",
             "request": "GET / HTTP/1.1\nCookie: a=1\n\n"},
            {"url": "http://127.0.0.1:9/api/rest/v1/folders/kali2-private",
             "method": "GET", "status": "200",
             "request": "GET / HTTP/1.1\nCookie: b=2\n\n"},
            {"url": "http://127.0.0.1:9/api/rest/v1/settings",
             "method": "GET", "status": "200",
             "request": "GET / HTTP/1.1\nCookie: a=1\n\n"},
        ]
        picked = select_candidates(items, scope, False, 100, cookie_b="b=2")
        self.assertEqual([p["url"] for p in picked],
                         ["http://127.0.0.1:9/api/rest/v1/folders/kali1-private"])


class TestAbSwapAuthStrip(unittest.TestCase):
    def test_a_auth_headers_stripped_b_headers_used(self):
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from onyx.abswap import replay
        seen = {}
        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.update(self.headers)
                self.send_response(200); self.end_headers()
                self.wfile.write(b"ok")
            def log_message(self, *a): pass
        srv = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        item = {"url": f"http://127.0.0.1:{srv.server_port}/api/users/1",
                "method": "GET",
                "request": "GET /api/users/1 HTTP/1.1\nHost: x\n"
                           "Cookie: a=1\nX-FilesApi-Auth: ATOKEN\n"
                           "Authorization: Bearer A\n\n"}
        status, _, _preview = replay(item, "Cookie: b=2\nX-FilesApi-Auth: BTOKEN")
        srv.shutdown()
        self.assertEqual(status, 200)
        self.assertEqual(seen.get("Cookie"), "b=2")
        self.assertEqual(seen.get("X-Filesapi-Auth") or seen.get("X-FilesApi-Auth"), "BTOKEN")
        self.assertNotIn("Authorization", seen)


class TestExtractBAuth(unittest.TestCase):
    def test_latest_in_scope_auth_pair(self):
        from onyx.abswap import extract_b_auth
        from onyx.scope import Scope
        scope = Scope(program="t", authorized_targets=["127.0.0.1"],
                      authorization_attestation="mine",
                      start_date=date(2020, 1, 1), end_date=date(2030, 1, 1))
        items = [
            {"url": "http://127.0.0.1:9/api/a", "method": "GET",
             "request": "GET / HTTP/1.1\nCookie: old=1\nX-FilesApi-Auth: OLD\n\n"},
            {"url": "http://127.0.0.1:9/api/b", "method": "GET",
             "request": "GET / HTTP/1.1\nCookie: new=2\nX-FilesApi-Auth: NEW\nUser-Agent: x\n\n"},
            {"url": "http://evil.example/api/c", "method": "GET",
             "request": "GET / HTTP/1.1\nCookie: evil=3\n\n"},
        ]
        lines, item = extract_b_auth(items, scope)
        self.assertIn("Cookie: new=2", lines)
        self.assertIn("X-FilesApi-Auth: NEW", lines)
        self.assertNotIn("User-Agent", lines)
        self.assertEqual(item["url"], "http://127.0.0.1:9/api/b")


class TestIdMap(unittest.TestCase):
    def test_id_substitution_url_and_body(self):
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from onyx.abswap import replay
        seen = {}
        class H(BaseHTTPRequestHandler):
            def do_PATCH(self):
                seen["path"] = self.path
                seen["body"] = self.rfile.read(
                    int(self.headers.get("Content-Length", 0))).decode()
                self.send_response(200); self.end_headers()
                self.wfile.write(b"{}")
            def log_message(self, *a): pass
        srv = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        item = {"url": f"http://127.0.0.1:{srv.server_port}/api/users/111",
                "method": "PATCH",
                "request": "PATCH /api/users/111 HTTP/1.1\nHost: x\n"
                           "Cookie: a=1\nContent-Type: application/json\n\n"
                           '{"id":111,"role":"billing"}'}
        status, _, _ = replay(item, "Cookie: b=2", id_map={"111": "222"})
        srv.shutdown()
        self.assertEqual(status, 200)
        self.assertEqual(seen["path"], "/api/users/222")
        self.assertIn('"id":222', seen["body"])


class TestReconAndEmptyVerdict(unittest.TestCase):
    def test_recon_scope_split(self):
        from onyx.recon import run_recon
        from onyx.scope import Scope
        scope = Scope(program="t", authorized_targets=["app.example.com"],
                      authorization_attestation="mine",
                      start_date=date(2020, 1, 1), end_date=date(2030, 1, 1))
        def fake(url):
            if "crt.sh" in url:
                return [{"name_value": "app.example.com\nother.example.com"}]
            return [["original"], ["https://app.example.com/login"],
                    ["https://other.example.com/x"]]
        r = run_recon("example.com", scope, fetcher=fake)
        self.assertEqual(r["subdomains_in_scope"], ["app.example.com"])
        self.assertEqual(r["subdomains_out_of_scope"], ["other.example.com"])
        self.assertEqual(r["wayback_urls_in_scope"],
                         ["https://app.example.com/login"])


class TestProbe(unittest.TestCase):
    def test_probe_verdicts(self):
        from onyx.probe import run_probe
        from onyx.scope import Scope
        scope = Scope(program="t", authorized_targets=["app.example.com"],
                      authorization_attestation="mine",
                      start_date=date(2020, 1, 1), end_date=date(2030, 1, 1))
        def fake(item, auth, extra=None):
            if item["url"].endswith("/users"):
                return 200, 20, '[{"id":1}]'
            if item["url"].endswith("/groups"):
                return 200, 2, "[]"
            return 403, 0, ""
        r = run_probe("https://app.example.com", "Cookie: b=2", scope,
                      sender=fake, sleep=lambda s: None)
        verdicts = {x["url"].rsplit("/", 1)[-1]: x["verdict"] for x in r}
        self.assertTrue(verdicts["users"].startswith("CANDIDATE"))
        self.assertEqual(verdicts["groups"], "empty 200")
        self.assertEqual(verdicts["partners"], "blocked")


class TestFalsePositiveVerdicts(unittest.TestCase):
    def test_empty_containers_and_metadata_are_not_candidates(self):
        from onyx.verdict import classify_response
        bodies = [
            '{"_results": [], "_pagination": {"next": null}}',
            '{"results": [], "query": "KALI-A-SECRET-1", "count": 0}',
            '{"data": [], "meta": {"total": 0}}',
            '{"_links": {"self": "https://example.test/inboxes"}, '
            '"_results": []}',
            '{"error": "not found", "message": "No results"}',
            '<html><title>Sign in</title><input type="password"></html>',
        ]
        for body in bodies:
            self.assertNotEqual(classify_response(200, body)[0],
                                "candidate", body)

    def test_actual_data_still_flags_candidate(self):
        from onyx.verdict import classify_response
        for body in ('{"_results": [{"id": "inb_123", "name": "Support"}]}',
                     '{"id": "tea_123", "email": "a@example.test"}',
                     '[{"id": 1, "name": "secret"}]'):
            self.assertEqual(classify_response(200, body)[0],
                             "candidate", body)


class TestFaradayShapes(unittest.TestCase):
    def test_swap_selects_faraday_tenant_objects(self):
        from onyx.abswap import request_has_object_id
        for url in ("https://api.faraday.ai/v1/connections/conn-abc",
                    "https://api.faraday.ai/v1/datasets/my-dataset",
                    "https://api.faraday.ai/v1/uploads/transactions/a.csv",
                    "https://api.faraday.ai/v1/accounts/acct-xyz"):
            self.assertTrue(request_has_object_id(
                {"url": url, "method": "GET", "request": ""}), url)

    def test_probe_discovers_v1_paths_once(self):
        from onyx.probe import ENDPOINTS, discovered_paths
        items = [{"url": "https://api.faraday.ai/v1/connections?x=1"},
                 {"url": "https://api.faraday.ai/v1/connections?x=2"},
                 {"url": "https://api.faraday.ai/v1/datasets"},
                 {"url": "https://app.faraday.ai/login"}]
        self.assertEqual(discovered_paths(items),
                         ["/v1/connections", "/v1/datasets"])
        self.assertIn("/v1/connections", ENDPOINTS)
        self.assertIn("/v1/uploads", ENDPOINTS)


class TestConfidenceScores(unittest.TestCase):
    def test_empty_and_blocked_are_low_confidence(self):
        from onyx.verdict import assess_confidence
        self.assertEqual(assess_confidence(200, '{"results": []}')['label'], 'Low')
        self.assertEqual(assess_confidence(403, 'Forbidden')['score'], 5)

    def test_ab_candidate_explains_evidence_and_next_step(self):
        from onyx.verdict import assess_confidence
        body = '{"id": "doc_123", "owner": "account-a", "email": "a@example.com"}'
        result = assess_confidence(200, body, 'ab_swap')
        self.assertEqual(result['label'], 'High')
        self.assertLessEqual(result['score'], 95)
        self.assertIn('account B', result['why'])
        self.assertIn('account A', result['next_step'])


class TestGuidedSetup(unittest.TestCase):
    def test_wizard_builds_valid_scope(self):
        from datetime import date
        from onyx.scope import Scope
        from onyx.setup import build_scope, write_scope
        answers = iter([
            'Example Program',
            'https://app.example.com/login, api.example.com',
            'admin.example.com',
            '90',
            'y',
            'YES',
        ])
        data = build_scope(input_fn=lambda prompt: next(answers),
                           print_fn=lambda *args: None,
                           today=date(2026, 12, 24))
        self.assertEqual(data['authorized_targets'],
                         ['app.example.com', 'api.example.com'])
        self.assertEqual(data['exclusions'], ['admin.example.com'])
        self.assertEqual(data['end_date'], '2027-03-24')
        with tempfile.TemporaryDirectory() as tmp:
            path = write_scope(Path(tmp) / 'scope.json', data)
            scope = Scope.load(path, today=date(2026, 12, 24))
            self.assertTrue(scope.check('https://app.example.com/')[0])
            self.assertFalse(scope.check('https://admin.example.com/')[0])
            with self.assertRaises(FileExistsError):
                write_scope(path, data)

    def test_wizard_requires_explicit_authorization(self):
        from onyx.setup import build_scope
        answers = iter(['Example', 'app.example.com', '', '30', 'n', 'yes'])
        with self.assertRaises(ValueError):
            build_scope(input_fn=lambda prompt: next(answers),
                        print_fn=lambda *args: None)


class TestBeginnerDemo(unittest.TestCase):
    def test_guided_demo_finds_intentional_ab_bug(self):
        from onyx.demo import render_demo_check, run_demo_check
        result = run_demo_check()
        self.assertEqual(result['a_status'], 200)
        self.assertEqual(result['b_status'], 200)
        self.assertTrue(result['found_demo_secret'])
        self.assertEqual(result['candidate']['label'], 'High')
        self.assertEqual(result['empty']['label'], 'Low')
        self.assertEqual(result['blocked']['label'], 'Low')
        self.assertIn('127.0.0.1', render_demo_check(result))


class TestResumeAndEvidence(unittest.TestCase):
    def test_checkpoint_round_trip_and_resume_lookup(self):
        from onyx.resume import find_resume, fingerprint, save_checkpoint
        with tempfile.TemporaryDirectory() as tmp:
            print_id = fingerprint('probe', {'base': 'https://app.example.com'})
            path = Path(tmp) / '20261224T000000Z' / 'resume-state.json'
            save_checkpoint(path, command='probe', print_id=print_id,
                            completed=3, total=10,
                            results=[{'url': 'https://app.example.com/a'}])
            found = find_resume(tmp, 'probe', print_id)
            self.assertEqual(found['completed'], 3)
            save_checkpoint(path, command='probe', print_id=print_id,
                            completed=10, total=10, results=[], complete=True)
            self.assertIsNone(find_resume(tmp, 'probe', print_id))

    def test_probe_resume_skips_completed_endpoints(self):
        from onyx.probe import ENDPOINTS, run_probe
        from onyx.scope import Scope
        scope = Scope(program='t', authorized_targets=['app.example.com'],
                      authorization_attestation='ok')
        calls = []
        def sender(item, auth, headers=None):
            calls.append(item['url'])
            return 403, 9, 'Forbidden'
        initial = [{'url': 'old', 'status': 403, 'length': 9,
                    'preview': '', 'verdict': 'blocked'}] * 2
        results = run_probe('https://app.example.com', 'Cookie: b=2', scope,
                            delay=0, sender=sender, sleep=lambda _: None,
                            start_index=2, initial_results=initial)
        self.assertEqual(len(calls), len(ENDPOINTS) - 2)
        self.assertEqual(len(results), len(ENDPOINTS))

    def test_evidence_pack_redacts_secrets(self):
        from onyx.evidence import render_evidence_pack
        pack = render_evidence_pack('A/B swap', 'Example', [{
            'method': 'GET', 'url': 'https://app.example.com/notes/1',
            'swap_status': 200, 'swap_length': 100,
            'preview': 'Cookie: session=abc123 Authorization: Bearer xyz789',
            'confidence': {'label': 'High', 'score': 80, 'why': 'Data returned.',
                           'next_step': 'Verify ownership.'}}])
        self.assertNotIn('abc123', pack)
        self.assertNotIn('xyz789', pack)
        self.assertIn('[REDACTED]', pack)
        self.assertIn('Verification checklist', pack)


class TestBeginnerRoadmap(unittest.TestCase):
    def test_false_alarm_memory_suppresses_id_variants(self):
        from onyx.false_alarms import (add_false_alarm, load_false_alarms,
                                       suppress_false_alarms)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'alarms.json'
            add_false_alarm('GET', 'https://app.example.com/notes/123',
                            'public demo note', path)
            results = [{'method': 'GET',
                        'url': 'https://app.example.com/notes/456',
                        'verdict': 'CANDIDATE — verify manually'}]
            suppress_false_alarms(results, load_false_alarms(path))
            self.assertIn('false alarm', results[0]['verdict'])

    def test_doctor_reports_missing_scope_fix(self):
        from onyx.doctor import render_doctor, run_doctor
        with tempfile.TemporaryDirectory() as tmp:
            checks = run_doctor(cwd=tmp)
            scope = [c for c in checks if c['name'] == 'Scope file'][0]
            self.assertFalse(scope['ok'])
            self.assertIn('onyx setup', render_doctor(checks))

    def test_lesson2_encoded_marker(self):
        from onyx.demo import render_demo_lesson2, run_demo_lesson2
        result = run_demo_lesson2()
        self.assertTrue(result['marker_encoded'])
        self.assertFalse(result['marker_raw'])
        self.assertEqual(result['admin_status'], 403)
        self.assertIn('false alarm', render_demo_lesson2(result))

    def test_report_comparison(self):
        from onyx.compare import compare_reports
        old = '- **GET https://app.example.com/notes/1**\n- **GET https://app.example.com/notes/2**'
        new = '- **GET https://app.example.com/notes/2**\n- **GET https://app.example.com/notes/3**'
        result = compare_reports(old, new)
        self.assertEqual(len(result['new']), 1)
        self.assertEqual(len(result['gone']), 1)
        self.assertEqual(len(result['still']), 1)

    def test_start_menu_choice(self):
        from onyx.start import run_start
        answers = iter(['99', '4'])
        printed = []
        command = run_start(input_fn=lambda prompt: next(answers),
                            print_fn=printed.append)
        self.assertEqual(command, 'doctor')
        self.assertIn('Onyx start menu', '\n'.join(printed))


class TestLearningPackAndOwasp(unittest.TestCase):
    def test_glossary_status_roadmap(self):
        from onyx.learn import render_glossary, render_roadmap, render_status
        self.assertIn('another user', render_glossary('idor'))
        self.assertIn('Forbidden', render_status(403))
        self.assertIn('PortSwigger', render_roadmap())

    def test_lessons_3_and_4(self):
        from onyx.demo import (render_demo_lesson3, render_demo_lesson4,
                               run_demo_lesson3, run_demo_lesson4)
        self.assertIn('HTTP basics', render_demo_lesson3(run_demo_lesson3()))
        self.assertIn('who are you', render_demo_lesson4(run_demo_lesson4()))

    def test_plan_and_notes(self):
        from onyx.plan import add_note, build_plan, list_notes
        answers = iter(['Example', 'app.example.com', 'admin.example.com',
                        'A and B', 'B gets A note', 'real data', 'lab', 'today'])
        plan = build_plan(input_fn=lambda prompt: next(answers),
                          print_fn=lambda *args: None)
        self.assertIn('app.example.com', plan)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'notes.md'
            add_note('tested demo', path)
            self.assertIn('tested demo', list_notes(path))

    def test_report_writer_redacts(self):
        from onyx.report_writer import build_report
        report = build_report(
            '## Candidate 1: GET https://app.example.com/notes/1\nCookie: session=abc123')
        self.assertNotIn('abc123', report)
        self.assertIn('Steps to reproduce', report)

    def test_owasp_map_and_label(self):
        from onyx.owasp import owasp_label, render_owasp
        self.assertIn('A01 Broken Access Control', render_owasp())
        self.assertEqual(owasp_label('IDOR account B'), 'A01 Broken Access Control')


class TestCryptoPack(unittest.TestCase):
    def test_crypto_lesson_and_tools(self):
        from onyx.crypto import (check_cookie, decode_jwt, encode_text,
                                 hash_text, identify_hash, lesson)
        self.assertIn('Encoding is NOT protection', lesson())
        self.assertIn('aGVsbG8=', encode_text('hello'))
        self.assertIn('SHA-256', hash_text('hello'))
        self.assertIn('could be MD5', identify_hash('5d41402abc4b2a76b9719d911017c592'))
        self.assertIn('demo-a', decode_jwt('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJkZW1vLWEifQ.signature'))
        self.assertIn('OK: Secure', check_cookie('session=demo; Secure; HttpOnly; SameSite=Lax'))


class TestFilesComFalsePositive(unittest.TestCase):
    def test_success_zero_error_is_empty(self):
        from onyx.verdict import classify_response
        body='{"success":0,"error":{"message":"API key is required","code":250},"results":null}'
        self.assertEqual(classify_response(200, body)[0], 'empty')


class TestRoleMatrix(unittest.TestCase):
    def test_role_matrix_report(self):
        from onyx.roles import render_role_matrix
        roles = {
            'outsider': [{'method':'GET','url':'https://app.example.com/notes/1','swap_status':403,'verdict':'blocked'}],
            'member': [{'method':'GET','url':'https://app.example.com/notes/1','swap_status':200,'verdict':'CANDIDATE — verify manually'}],
            'logged_out': [{'method':'GET','url':'https://app.example.com/notes/1','swap_status':401,'verdict':'blocked'}],
        }
        report = render_role_matrix(roles, 'Example')
        self.assertIn('Member can access it', report)
        self.assertIn('Verify these first', report)


class TestSurfaces(unittest.TestCase):
    def test_surface_mapper(self):
        from onyx.surfaces import map_surfaces, render_surfaces
        items=[{'method':'GET','url':'https://app.example.com/admin/members'},
               {'method':'GET','url':'https://app.example.com/export/invoices'}]
        found=map_surfaces(items)
        self.assertIn('Admin / settings', found)
        self.assertIn('Export / download', found)
        self.assertIn('sent no requests', render_surfaces(found, 'Example'))


class TestSelftest(unittest.TestCase):
    def test_selftest_passes(self):
        from onyx.selftest import run_selftest
        passed, total = run_selftest(print_fn=lambda *args: None)
        self.assertEqual(passed, total)


class TestGrowthPack(unittest.TestCase):
    def test_scout_checklist_report_check(self):
        from onyx.growth import check_report, render_checklist, render_scout
        self.assertIn('Strong Onyx fit', render_scout({
            'free_signup': True, 'no_card': True, 'roles': True,
            'sharing': True, 'api': True, 'automation_allowed': True,
            'low_crowding': True, 'fresh_feature': True,
            'low_reward': 250}, 'Example'))
        self.assertIn('KALI-A-SECRET-1', render_checklist())
        score, lines = check_report('# Bug\nAffected asset https://app.example.com\nSteps to reproduce\nImpact\nEvidence HTTP 200\nRecommended fix\nAccount A owner, account B outsider')
        self.assertGreaterEqual(score, 85)


class TestFeedback(unittest.TestCase):
    def test_feedback_redacts_and_url(self):
        from onyx.feedback import build_feedback, feedback_url
        text = build_feedback({'title':'Confused','trying':'setup','screen':'plan','confused':'step 4','expected':'example','actual':'Cookie: session=abc123'})
        self.assertNotIn('abc123', text)
        self.assertIn('github.com/Helper-Guy-420/onyx/issues/new', feedback_url(text))


class TestDoctorExampleScope(unittest.TestCase):
    def test_doctor_warns_on_example_scope(self):
        import tempfile
        from pathlib import Path
        from onyx.doctor import render_doctor, run_doctor
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, 'scope.json').write_text('{"program":"Example Program Name","authorized_targets":["app.example.com"],"exclusions":[],"start_date":"2026-01-01","end_date":"2027-01-01","authorization_attestation":"I confirm I am authorized to test these targets under this program, within these dates and its rules.","preapproved_categories":[]}')
            text = render_doctor(run_doctor(cwd=tmp))
            self.assertIn('example scope', text)
            self.assertIn('[FIX] Scope file', text)


class TestWindowsSetup(unittest.TestCase):
    def test_windows_setup_explains_levels(self):
        from onyx.windows_setup import render_windows_setup
        text=render_windows_setup()
        self.assertIn("Python is required", text)
        self.assertIn("Burp Suite Community is recommended", text)
        self.assertIn("optional extras", text)


class TestBeginnerTools(unittest.TestCase):
    def test_beginner_tools_explain_scope(self):
        from onyx.external_tools import render_beginner_tools
        text=render_beginner_tools()
        self.assertIn("httpx", text)
        self.assertIn("subfinder", text)
        self.assertIn("not automatically in scope", text)
