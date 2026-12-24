"""Beginner-safe optional external tool wrappers.

These tools are never bundled with Onyx. Onyx only uses them if the user
already installed them, and only after scope checks in the caller.
"""
from __future__ import annotations
import shutil, subprocess

BEGINNER_TOOLS = {
    "httpx": "Fast HTTP probing: status, title, and basic tech for in-scope hosts.",
    "subfinder": "Passive subdomain discovery for a domain you are authorized to test.",
}

def available(name):
    return shutil.which(name) is not None

def render_beginner_tools():
    lines = ["Onyx beginner optional tools", "", "These are not bundled with Onyx.", "Onyx only uses them if you already installed them.", "Missing tools are skipped. Onyx core still works.", ""]
    for name, why in BEGINNER_TOOLS.items():
        mark = "FOUND" if available(name) else "MISSING"
        lines += [f"[{mark}] {name}", f"  Why: {why}", ""]
    lines += ["Safety rules:", "- Only run these on targets inside your scope file.", "- Subdomains found by subfinder are not automatically in scope.", "- Check every new host against the program rules before testing it.", "", "Next step:", "  python3 -m onyx doctor"]
    return "\n".join(lines)

def run_httpx(url, timeout=30):
    if not available("httpx"):
        return {"ok": False, "tool": "httpx", "detail": "httpx not installed. Optional; skipped."}
    proc = subprocess.run(["httpx", "-silent", "-status-code", "-title", "-tech-detect", "-u", url], capture_output=True, text=True, timeout=timeout)
    return {"ok": proc.returncode == 0, "tool": "httpx", "output": proc.stdout.strip(), "error": proc.stderr.strip()}

def run_subfinder(domain, timeout=60):
    if not available("subfinder"):
        return {"ok": False, "tool": "subfinder", "detail": "subfinder not installed. Optional; skipped."}
    proc = subprocess.run(["subfinder", "-silent", "-d", domain], capture_output=True, text=True, timeout=timeout)
    hosts = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    return {"ok": proc.returncode == 0, "tool": "subfinder", "hosts": hosts, "error": proc.stderr.strip(), "warning": "Found subdomains are not automatically in scope. Check program rules first."}
