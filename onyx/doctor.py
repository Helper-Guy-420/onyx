"""Onyx Doctor: plain-English checks for common beginner setup problems."""
from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

from . import __version__
from .false_alarms import DEFAULT_PATH
from .scope import Scope, ScopeError


def run_doctor(scope_path: str | None = None, cwd: str | Path = ".") -> list[dict]:
    cwd = Path(cwd)
    checks = []

    def add(name, ok, detail, fix=""):
        checks.append({"name": name, "ok": bool(ok),
                       "detail": detail, "fix": fix})

    version = ".".join(str(part) for part in sys.version_info[:3])
    add("Python", sys.version_info >= (3, 10),
        f"Python {version} found.",
        "Install Python 3.10 or newer, then run Onyx again.")
    add("Onyx version", True, f"Onyx {__version__} is running.")

    try:
        probe = cwd / ".onyx-doctor-write-test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        add("Folder writable", True, "Onyx can write reports in this folder.")
    except OSError as exc:
        add("Folder writable", False, f"Onyx cannot write here: {exc}",
            "Move to a folder you own, such as your home folder, and try again.")

    if scope_path:
        try:
            scope = Scope.load(scope_path)
            example = "example" in scope.program.lower() or any(
                "example.com" in target for target in scope.authorized_targets)
            add("Scope file", not example,
                f"{scope.program}: {', '.join(scope.authorized_targets)}" +
                (" This still looks like the example scope. Do not test yet."
                 if example else ""),
                "Run: python3 -m onyx setup --scope scope.json --force")
        except ScopeError as exc:
            add("Scope file", False, str(exc),
                "Run: python3 -m onyx setup --scope scope.json")
    elif (cwd / "scope.json").is_file():
        try:
            scope = Scope.load(cwd / "scope.json")
            example = "example" in scope.program.lower() or any(
                "example.com" in target for target in scope.authorized_targets)
            add("Scope file", not example,
                f"scope.json found for {scope.program}." +
                (" This still looks like the example scope. Do not test yet."
                 if example else ""),
                "Run: python3 -m onyx setup --force")
        except ScopeError as exc:
            add("Scope file", False, str(exc),
                "Fix scope.json or run: python3 -m onyx setup --force")
    else:
        add("Scope file", False, "No scope.json found in this folder.",
            "Run: python3 -m onyx setup")

    update = cwd / "update.json"
    if update.is_file():
        try:
            data = json.loads(update.read_text(encoding="utf-8"))
            add("Auto-update", bool(data.get("manifest_url")),
                "update.json found." if data.get("manifest_url")
                else "update.json has no manifest_url.",
                "Set manifest_url in update.json or delete it to disable updates.")
        except (OSError, ValueError) as exc:
            add("Auto-update", False, f"update.json is not valid JSON: {exc}",
                "Fix update.json or delete it; Onyx still works without it.")
    else:
        add("Auto-update", True,
            "Off. That is fine; Onyx works without auto-update.")

    alarms = cwd / DEFAULT_PATH
    if alarms.is_file():
        try:
            data = json.loads(alarms.read_text(encoding="utf-8"))
            add("False-alarm memory", isinstance(data, list),
                f"{len(data) if isinstance(data, list) else 0} remembered pattern(s).",
                "Delete .onyx-false-alarms.json if it is corrupted.")
        except (OSError, ValueError) as exc:
            add("False-alarm memory", False, f"File is not valid JSON: {exc}",
                "Delete .onyx-false-alarms.json and add false alarms again.")
    else:
        add("False-alarm memory", True, "Empty. That is normal for a new install.")

    for tool in ("nmap", "whatweb", "nuclei", "httpx", "subfinder"):
        found = shutil.which(tool)
        add(f"Optional tool: {tool}", True,
            f"{tool} found." if found else
            f"{tool} not found. Optional; Onyx will skip it.")

    return checks


def render_doctor(checks: list[dict]) -> str:
    lines = ["Onyx Doctor", ""]
    problems = 0
    for check in checks:
        mark = "OK" if check["ok"] else "FIX"
        if not check["ok"]:
            problems += 1
        lines.append(f"[{mark}] {check['name']}: {check['detail']}")
        if not check["ok"] and check.get("fix"):
            lines.append(f"      Fix: {check['fix']}")
    if problems:
        lines += ["",
                  f"{problems} thing(s) to fix above. Start with the first FIX line.",
                  "",
                  "After fixing it, run Doctor again. Type:",
                  "  python3 -m onyx doctor"]
    else:
        lines += ["",
                  "Everything looks ready.",
                  "That means Onyx can run. It does not mean you should test",
                  "anything yet. Choose based on where you are:",
                  "",
                  "If you are still learning, run the safe demo:",
                  "  python3 -m onyx demo --check",
                  "",
                  "If you have a real authorized target but no scope file yet:",
                  "  python3 -m onyx setup",
                  "",
                  "If you already made a testing plan and scope file, check",
                  "your Burp A/B exports before sending test requests:",
                  "  python3 -m onyx burp-guide --scope scope.json --a-file A-history.xml --b-file B-history.xml",
                  "",
                  "If you are not sure, open the start menu:",
                  "  python3 -m onyx start"]
    return "\n".join(lines)
