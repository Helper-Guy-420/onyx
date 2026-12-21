"""Local privilege-escalation ENUMERATION AND EVIDENCE ONLY.

For systems Aaron owns or is explicitly authorized to test (e.g. his own
lab VM). This module collects standard facts — OS/kernel, sudo rights,
SUID binaries, writable paths, services, cron jobs — and writes them up
with manual-verification notes.

It contains NO exploit payloads, NO exploit code, NO credential attacks,
NO persistence, and NO evasion. Finding a misconfiguration is where
Onyx stops; verifying and reporting it is Aaron's job, by hand, within
the rules of whatever program authorized the test.
"""
from __future__ import annotations

import os
import platform
import shutil
import subprocess

# Read-only fact-gathering commands. Nothing here changes system state.
_CHECKS = [
    ("OS / kernel", ["uname", "-a"],
     "Compare kernel version against known-vulnerability lists manually; "
     "an old kernel alone is not a finding without a working, in-scope proof."),
    ("Identity and groups", ["id"],
     "Note group memberships (docker, lxd, disk, adm...) — each can matter; verify manually."),
    ("Sudo rights (non-interactive listing)", ["sudo", "-n", "-l"],
     "Look for NOPASSWD entries or binaries that can break out to a shell "
     "(check GTFOBins manually). Onyx does not attempt any breakout."),
    ("SUID binaries", ["find", "/usr/bin", "/usr/sbin", "/bin", "/sbin",
                       "-perm", "-4000", "-type", "f"],
     "Compare against the stock SUID list for the distro; unusual entries deserve manual review."),
    ("Cron jobs (user)", ["crontab", "-l"],
     "Check whether any scheduled script is writable by a lower-privileged user."),
    ("Listening services", ["ss", "-tlnp"],
     "Note services bound to localhost only — they are reachable after local access, not before."),
    ("Running processes (top)", ["ps", "aux"],
     "Look for root-owned processes running from writable locations; verify manually."),
]


def _run(cmd, timeout=30):
    if not shutil.which(cmd[0]):
        return f"({cmd[0]} not installed — skipped)"
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        out = (proc.stdout or "").strip()
        err = (proc.stderr or "").strip()
        return out or err or f"(no output, exit {proc.returncode})"
    except subprocess.TimeoutExpired:
        return f"(timed out after {timeout}s)"


def collect_local_enumeration(audit=None) -> dict:
    """Collect enumeration facts about THIS machine. Changes nothing."""
    sections = []
    for title, cmd, note in _CHECKS:
        if audit:
            audit.log("local_enum_check", check=title, command=cmd)
        sections.append({"title": title, "command": " ".join(cmd),
                         "output": _run(cmd)[:4000], "note": note})

    # Writable directories on PATH — a classic manual-review item.
    writable = [p for p in os.environ.get("PATH", "").split(":")
                if p and os.path.isdir(p) and os.access(p, os.W_OK)]
    sections.append({
        "title": "Writable directories on PATH",
        "command": "(checked in Python)",
        "output": "\n".join(writable) if writable else "(none — good)",
        "note": "A writable PATH directory ahead of system dirs can hijack "
                "commands run by other users/scripts; verify who else uses this PATH.",
    })

    return {
        "hostname": platform.node(),
        "platform": platform.platform(),
        "sections": sections,
        "disclaimer": ("Enumeration and evidence only. No exploitation was attempted. "
                       "Verify each item manually and only within your authorization."),
    }
