"""Auto-update tests. Localhost only; no external network.

A throwaway HTTP server on 127.0.0.1 serves a manifest and a prepared
update zip; each test runs the updater against a temp project root.
"""
import hashlib
import io
import json
import sys
import tempfile
import threading
import unittest
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from onyx import __version__
from onyx.updater import check_and_maybe_update, parse_version

PASSING_TEST = (
    "import unittest\n"
    "class T(unittest.TestCase):\n"
    "    def test_ok(self):\n"
    "        self.assertTrue(True)\n"
)
FAILING_TEST = (
    "import unittest\n"
    "class T(unittest.TestCase):\n"
    "    def test_bad(self):\n"
    "        self.assertTrue(False)\n"
)


def make_update_zip(version="9.9.9", test_source=PASSING_TEST,
                    extra_members=None):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("onyx/__init__.py", f'__version__ = "{version}"\n')
        zf.writestr("tests/test_dummy.py", test_source)
        zf.writestr("README.md", f"# Onyx {version}\n")
        for name, content in (extra_members or {}).items():
            zf.writestr(name, content)
    return buf.getvalue()


class UpdateServer:
    """Serves /manifest.json and /onyx.zip; counts manifest hits."""

    def __init__(self, zip_bytes, sha256=None, version="9.9.9"):
        self.zip_bytes = zip_bytes
        self.sha256 = sha256 or hashlib.sha256(zip_bytes).hexdigest()
        self.version = version
        self.manifest_hits = 0
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/manifest.json":
                    outer.manifest_hits += 1
                    body = json.dumps({
                        "version": outer.version,
                        "zip_url": f"http://127.0.0.1:{outer.port}/onyx.zip",
                        "sha256": outer.sha256,
                        "notes": "test update",
                    }).encode()
                    self._send(body, "application/json")
                elif self.path == "/onyx.zip":
                    self._send(outer.zip_bytes, "application/zip")
                else:
                    self.send_response(404)
                    self.end_headers()

            def _send(self, body, content_type):
                self.send_response(200)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()

    @property
    def manifest_url(self):
        return f"http://127.0.0.1:{self.port}/manifest.json"


def make_project(root: Path, manifest_url: str | None):
    (root / "onyx").mkdir(parents=True)
    (root / "tests").mkdir()
    (root / "onyx" / "__init__.py").write_text(
        f'__version__ = "{__version__}"\n')
    (root / "tests" / "test_dummy.py").write_text(PASSING_TEST)
    (root / "README.md").write_text("# old readme\n")
    (root / "scope.example.json").write_text("{}\n")
    (root / "scope.json").write_text('{"program": "user scope, do not touch"}')
    if manifest_url is not None:
        (root / "update.json").write_text(json.dumps({
            "manifest_url": manifest_url,
            "auto_update": True,
            "check_interval_hours": 24,
        }))


class UpdaterTests(unittest.TestCase):
    def test_version_parsing(self):
        self.assertGreater(parse_version("1.2.0"), parse_version("1.1.9"))
        self.assertEqual(parse_version("v2.0"), (2, 0))

    def test_newer_version_applies_and_scope_untouched(self):
        with tempfile.TemporaryDirectory() as tmp, \
                UpdateServer(make_update_zip()) as server:
            root = Path(tmp)
            make_project(root, server.manifest_url)
            result = check_and_maybe_update(root=root, quiet=True)
            self.assertEqual(result["status"], "updated")
            self.assertIn("9.9.9",
                          (root / "onyx" / "__init__.py").read_text())
            self.assertEqual(
                (root / "scope.json").read_text(),
                '{"program": "user scope, do not touch"}')
            state = json.loads(
                (root / ".onyx-update-state.json").read_text())
            self.assertEqual(state["last_result"], "updated")
            self.assertTrue(any((root / ".onyx-backup").iterdir()))
            self.assertIn("applied", (root / "update.log").read_text())

    def test_checksum_mismatch_aborts_old_version_intact(self):
        with tempfile.TemporaryDirectory() as tmp, \
                UpdateServer(make_update_zip(), sha256="0" * 64) as server:
            root = Path(tmp)
            make_project(root, server.manifest_url)
            result = check_and_maybe_update(root=root, quiet=True)
            self.assertEqual(result["status"], "checksum_mismatch")
            self.assertIn(__version__,
                          (root / "onyx" / "__init__.py").read_text())
            self.assertEqual((root / "README.md").read_text(),
                             "# old readme\n")

    def test_failing_tests_trigger_rollback(self):
        zip_bytes = make_update_zip(test_source=FAILING_TEST)
        with tempfile.TemporaryDirectory() as tmp, \
                UpdateServer(zip_bytes) as server:
            root = Path(tmp)
            make_project(root, server.manifest_url)
            result = check_and_maybe_update(root=root, quiet=True)
            self.assertEqual(result["status"], "rolled_back")
            self.assertIn(__version__,
                          (root / "onyx" / "__init__.py").read_text())
            self.assertEqual((root / "README.md").read_text(),
                             "# old readme\n")
            self.assertIn("rolled back", (root / "update.log").read_text())

    def test_check_interval_respected(self):
        with tempfile.TemporaryDirectory() as tmp, \
                UpdateServer(make_update_zip(),
                             version=__version__) as server:
            root = Path(tmp)
            make_project(root, server.manifest_url)
            first = check_and_maybe_update(root=root, now=1_000_000.0,
                                           quiet=True)
            self.assertEqual(first["status"], "up_to_date")
            second = check_and_maybe_update(root=root, now=1_000_060.0,
                                            quiet=True)
            self.assertEqual(second["status"], "skipped_interval")
            self.assertEqual(server.manifest_hits, 1)

    def test_missing_update_json_means_no_attempt(self):
        with tempfile.TemporaryDirectory() as tmp, \
                UpdateServer(make_update_zip()) as server:
            root = Path(tmp)
            make_project(root, manifest_url=None)
            result = check_and_maybe_update(root=root, quiet=True)
            self.assertEqual(result["status"], "disabled")
            self.assertEqual(server.manifest_hits, 0)

    def test_check_only_reports_without_applying(self):
        with tempfile.TemporaryDirectory() as tmp, \
                UpdateServer(make_update_zip()) as server:
            root = Path(tmp)
            make_project(root, server.manifest_url)
            result = check_and_maybe_update(root=root, force=True,
                                            check_only=True, quiet=True)
            self.assertEqual(result["status"], "update_available")
            self.assertIn(__version__,
                          (root / "onyx" / "__init__.py").read_text())

    def test_zip_slip_and_user_files_never_extracted(self):
        zip_bytes = make_update_zip(extra_members={
            "../evil.py": "pwned",
            "scope.json": '{"program": "overwritten"}',
            "update.json": '{"manifest_url": "https://evil.example/x"}',
            "onyx-runs/report.md": "nope",
        })
        with tempfile.TemporaryDirectory() as tmp, \
                UpdateServer(zip_bytes) as server:
            root = Path(tmp)
            make_project(root, server.manifest_url)
            result = check_and_maybe_update(root=root, quiet=True)
            self.assertEqual(result["status"], "updated")
            self.assertFalse((root.parent / "evil.py").exists())
            self.assertIn("user scope, do not touch",
                          (root / "scope.json").read_text())
            self.assertIn("127.0.0.1", (root / "update.json").read_text())
            self.assertFalse((root / "onyx-runs").exists())


if __name__ == "__main__":
    unittest.main()
