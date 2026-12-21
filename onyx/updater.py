"""Zero-interaction auto-update for Onyx.

Design goals (Aaron asked for "easiest possible, no interaction at all"):

- OFF unless ``update.json`` exists in the project root. No config file =
  no network traffic, behaviour exactly as before.
- When enabled, Onyx checks a small JSON manifest at most once per
  ``check_interval_hours`` (default 24) at the start of any command.
  Failures are silent and never block the command the user actually ran.
- An update is applied only if the downloaded zip's SHA-256 matches the
  manifest, the zip contains only allowed code paths, and the full unit
  test suite passes against the new code. Otherwise the previous version
  is restored automatically.
- User files are never overwritten: scope*.json (except the shipped
  scope.example.json), update.json, onyx-runs/, state and logs are all
  left untouched. Only onyx/, tests/, README.md and scope.example.json
  are replaced.
- No prompts anywhere. One printed line when an update lands or rolls
  back; everything else goes to update.log.

Trust model: auto-update trusts whoever controls the manifest URL and
the zip it points to. Point it only at a repository you control
(e.g. your own GitHub repo). The checksum protects against corruption
and mismatched files, not against a compromised manifest.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import io
import json
import shutil
import subprocess
import sys
import time
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from urllib.parse import urlparse

from . import __version__

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONFIG_NAME = "update.json"
STATE_NAME = ".onyx-update-state.json"
LOG_NAME = "update.log"
BACKUP_DIR = ".onyx-backup"

# Only these paths may be replaced by an update. Everything else in a
# zip is ignored (and logged), never extracted.
ALLOWED_FILES = {"README.md", "scope.example.json"}
ALLOWED_DIRS = {"onyx", "tests"}

MANIFEST_MAX_BYTES = 1_000_000
ZIP_MAX_BYTES = 20_000_000  # 20 MB cap
MANIFEST_TIMEOUT = 5
ZIP_TIMEOUT = 30
TEST_TIMEOUT = 180


def parse_version(text) -> tuple:
    """'1.2.3' -> (1, 2, 3). Non-numeric parts become 0."""
    parts = []
    for chunk in str(text).strip().lstrip("v").split("."):
        digits = "".join(c for c in chunk if c.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts) or (0,)


def _url_allowed(url: str) -> bool:
    """https anywhere; plain http only to localhost (for local testing)."""
    parsed = urlparse(url or "")
    if parsed.scheme == "https":
        return bool(parsed.hostname)
    if parsed.scheme == "http":
        return parsed.hostname in ("127.0.0.1", "localhost", "::1")
    return False


def _log(root: Path, message: str) -> None:
    try:
        stamp = datetime.now(timezone.utc).isoformat()
        with open(root / LOG_NAME, "a", encoding="utf-8") as fh:
            fh.write(f"{stamp} {message}\n")
    except OSError:
        pass  # logging must never break anything


def load_config(root: Path) -> dict | None:
    """Return update config, or None if missing/invalid (update OFF)."""
    path = root / CONFIG_NAME
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict) or not data.get("manifest_url"):
        return None
    return {
        "manifest_url": str(data["manifest_url"]),
        "auto_update": bool(data.get("auto_update", True)),
        "check_interval_hours": float(data.get("check_interval_hours", 24)),
    }


def _load_state(root: Path) -> dict:
    try:
        data = json.loads((root / STATE_NAME).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _save_state(root: Path, state: dict) -> None:
    try:
        (root / STATE_NAME).write_text(json.dumps(state, indent=2),
                                       encoding="utf-8")
    except OSError:
        pass


def _fetch(url: str, max_bytes: int, timeout: float) -> bytes:
    if not _url_allowed(url):
        raise ValueError(f"refusing non-https URL: {url!r}")
    req = urllib.request.Request(
        url, headers={"User-Agent": f"Onyx/{__version__} (auto-update)"})
    chunks, total = [], 0
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"download exceeds {max_bytes} byte cap: {url}")
            chunks.append(chunk)
    return b"".join(chunks)


def _normalised_member(name: str) -> PurePosixPath | None:
    """Map a zip member to a safe project-relative path, or None to skip.

    Handles zips built either from the project root (onyx/..., tests/...)
    or containing one wrapping folder (onyx-pentest-agent/onyx/...).
    Rejects absolute paths, '..' traversal, and anything outside the
    allowed code paths.
    """
    path = PurePosixPath(name.replace("\\", "/"))
    if path.is_absolute() or ".." in path.parts:
        return None
    parts = [p for p in path.parts if p not in ("", ".")]
    if not parts:
        return None
    # Strip one wrapping top-level folder if needed.
    if parts[0] not in ALLOWED_DIRS and parts[0] not in ALLOWED_FILES \
            and len(parts) > 1:
        parts = parts[1:]
    if not parts or ".." in parts:
        return None
    rel = PurePosixPath(*parts)
    if len(parts) == 1 and parts[0] in ALLOWED_FILES:
        return rel
    if parts[0] in ALLOWED_DIRS and len(parts) > 1 \
            and "__pycache__" not in parts:
        return rel
    return None


def _backup(root: Path) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest = root / BACKUP_DIR / stamp
    dest.mkdir(parents=True, exist_ok=True)
    for name in sorted(ALLOWED_DIRS):
        src = root / name
        if src.is_dir():
            shutil.copytree(src, dest / name,
                            ignore=shutil.ignore_patterns("__pycache__"))
    for name in sorted(ALLOWED_FILES):
        src = root / name
        if src.is_file():
            shutil.copy2(src, dest / name)
    return dest


def _restore(root: Path, backup: Path) -> None:
    for name in sorted(ALLOWED_DIRS):
        current, saved = root / name, backup / name
        if current.is_dir():
            shutil.rmtree(current)
        if saved.is_dir():
            shutil.copytree(saved, current)
    for name in sorted(ALLOWED_FILES):
        saved = backup / name
        if saved.is_file():
            shutil.copy2(saved, root / name)


def _extract(root: Path, zip_bytes: bytes) -> list[str]:
    extracted = []
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            # Reject symlinks (unix file type in external attributes).
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                _log(root, f"skipped symlink in update zip: {info.filename}")
                continue
            rel = _normalised_member(info.filename)
            if rel is None:
                _log(root, f"skipped disallowed path in update zip: "
                           f"{info.filename}")
                continue
            target = root.joinpath(*rel.parts)
            # Belt-and-braces: resolved target must stay inside root.
            if root.resolve() not in target.resolve().parents \
                    and target.resolve() != root.resolve():
                _log(root, f"skipped escaping path in update zip: "
                           f"{info.filename}")
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(zf.read(info))
            extracted.append(str(rel))
    return extracted


def _run_tests(root: Path) -> tuple[bool, str]:
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "unittest", "discover", "-s", "tests"],
            cwd=root, capture_output=True, text=True, timeout=TEST_TIMEOUT)
        tail = (proc.stderr or proc.stdout or "")[-2000:]
        return proc.returncode == 0, tail
    except Exception as exc:  # timeout, missing interpreter, ...
        return False, f"test run error: {exc}"


def check_and_maybe_update(root: Path | None = None, force: bool = False,
                           check_only: bool = False,
                           now: float | None = None,
                           quiet: bool = False) -> dict:
    """The whole pipeline. Never raises; returns a result dict.

    Statuses: disabled, skipped_interval, error, up_to_date,
    update_available (check_only), updated, rolled_back,
    checksum_mismatch.
    """
    root = Path(root) if root is not None else PROJECT_ROOT
    now = time.time() if now is None else now
    result = {"status": "disabled", "current_version": __version__}

    def say(message: str) -> None:
        if not quiet:
            print(message)

    try:
        config = load_config(root)
        if config is None:
            return result
        if not config["auto_update"] and not force:
            _log(root, "auto-update disabled in update.json; skipping")
            return result

        state = _load_state(root)
        interval = config["check_interval_hours"] * 3600
        last_check = float(state.get("last_check", 0) or 0)
        if not force and now - last_check < interval:
            result["status"] = "skipped_interval"
            return result

        # --- fetch manifest -------------------------------------------
        try:
            raw = _fetch(config["manifest_url"], MANIFEST_MAX_BYTES,
                         MANIFEST_TIMEOUT)
            manifest = json.loads(raw.decode("utf-8"))
            new_version = str(manifest["version"])
            zip_url = str(manifest["zip_url"])
            expected_sha = str(manifest["sha256"]).strip().lower()
            notes = str(manifest.get("notes", "")).strip()
        except Exception as exc:
            _log(root, f"manifest check failed: {exc}")
            if not check_only:
                state.update(last_check=now, last_result="error")
                _save_state(root, state)
            result.update(status="error", error=str(exc))
            return result

        result["latest_version"] = new_version
        if parse_version(new_version) <= parse_version(__version__):
            _log(root, f"up to date (current {__version__}, "
                       f"manifest {new_version})")
            if not check_only:
                state.update(last_check=now, last_result="up_to_date",
                             last_version=__version__)
                _save_state(root, state)
            result["status"] = "up_to_date"
            return result

        if check_only:
            _log(root, f"update available: {__version__} -> {new_version}")
            result.update(status="update_available", notes=notes)
            say(f"Onyx update available: v{__version__} -> v{new_version}"
                + (f" — {notes}" if notes else ""))
            return result

        # --- download + verify ----------------------------------------
        try:
            zip_bytes = _fetch(zip_url, ZIP_MAX_BYTES, ZIP_TIMEOUT)
            if zip_url.split("?")[0].lower().endswith(".b64"):
                # Update zips may be hosted base64-encoded (e.g. in a git
                # repo, which stores text). SHA-256 is over the decoded zip.
                zip_bytes = base64.b64decode(zip_bytes, validate=False)
        except Exception as exc:
            _log(root, f"update download failed: {exc}")
            state.update(last_check=now, last_result="error")
            _save_state(root, state)
            result.update(status="error", error=str(exc))
            return result

        actual_sha = hashlib.sha256(zip_bytes).hexdigest()
        if actual_sha != expected_sha:
            _log(root, f"CHECKSUM MISMATCH for v{new_version}: manifest "
                       f"{expected_sha}, downloaded {actual_sha}; aborting")
            state.update(last_check=now, last_result="checksum_mismatch")
            _save_state(root, state)
            result["status"] = "checksum_mismatch"
            return result

        # --- backup, extract, test, keep or roll back -----------------
        backup = _backup(root)
        _log(root, f"applying update {__version__} -> {new_version} "
                   f"(backup: {backup})")
        try:
            extracted = _extract(root, zip_bytes)
            if not any(p.startswith("onyx/") for p in extracted):
                raise ValueError("update zip contained no onyx/ code")
        except Exception as exc:
            _restore(root, backup)
            _log(root, f"update extraction failed, rolled back: {exc}")
            state.update(last_check=now, last_result="rolled_back")
            _save_state(root, state)
            result.update(status="rolled_back", error=str(exc))
            say(f"Onyx update to v{new_version} failed and was rolled "
                f"back; still on v{__version__}.")
            return result

        passed, test_tail = _run_tests(root)
        if passed:
            _log(root, f"update to v{new_version} applied, tests passed; "
                       f"{len(extracted)} file(s) replaced")
            state.update(last_check=now, last_result="updated",
                         last_version=new_version)
            _save_state(root, state)
            result.update(status="updated", notes=notes)
            say(f"Onyx updated to v{new_version}"
                + (f" — {notes}" if notes else ""))
            return result

        _restore(root, backup)
        _log(root, f"update to v{new_version} FAILED tests, rolled back "
                   f"to v{__version__}. Test output tail:\n{test_tail}")
        state.update(last_check=now, last_result="rolled_back")
        _save_state(root, state)
        result["status"] = "rolled_back"
        say(f"Onyx update to v{new_version} failed its tests and was "
            f"rolled back; still on v{__version__}.")
        return result

    except Exception as exc:  # the updater must never break Onyx itself
        try:
            _log(root, f"unexpected updater error (ignored): {exc!r}")
        except Exception:
            pass
        result.update(status="error", error=str(exc))
        return result


def maybe_auto_update() -> dict:
    """Called at the start of every command. Silent unless an update
    lands or rolls back. Never raises."""
    try:
        return check_and_maybe_update()
    except Exception:
        return {"status": "error"}
