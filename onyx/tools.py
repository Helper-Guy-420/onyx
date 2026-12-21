"""Wrappers for standard Kali tools, used only if already installed.

Each wrapper: checks shutil.which (skips gracefully if absent),
scope-checks its target, passes an approval checkpoint, runs with a
timeout, and saves raw output as an evidence file. Onyx never downloads
tools or templates.
"""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from urllib.parse import urlparse

TIMEOUT_SECONDS = 600


def _run(name, cmd, scope, audit, checkpointer, category, target_for_scope,
         evidence_dir: Path, description: str) -> dict:
    exe = shutil.which(cmd[0])
    if not exe:
        audit.log("tool_skipped", tool=name, reason=f"{cmd[0]} not installed")
        return {"tool": name, "status": "not_installed"}
    allowed, reason = scope.check(target_for_scope)
    audit.log("scope_check", target=target_for_scope, allowed=allowed, reason=reason, tool=name)
    if not allowed:
        return {"tool": name, "status": "out_of_scope", "reason": reason}
    if not checkpointer.approve(category, description):
        return {"tool": name, "status": "not_approved"}
    cmd = [exe] + cmd[1:]
    audit.log("tool_invocation", tool=name, command=cmd)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT_SECONDS)
        output = (proc.stdout or "") + ("\n[stderr]\n" + proc.stderr if proc.stderr else "")
        status = f"exit {proc.returncode}"
    except subprocess.TimeoutExpired as exc:
        output = (exc.stdout or b"").decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        status = f"timeout after {TIMEOUT_SECONDS}s"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    evidence_path = evidence_dir / f"{name}.txt"
    evidence_path.write_text(f"$ {' '.join(cmd)}\n\n{output}", encoding="utf-8")
    audit.log("tool_complete", tool=name, status=status, evidence=str(evidence_path))
    return {"tool": name, "status": status, "evidence": str(evidence_path),
            "output_preview": output[:2000]}


def run_nmap(host: str, scope, audit, checkpointer, evidence_dir: Path) -> dict:
    """Service/version scan of one in-scope host (no aggressive scripts)."""
    return _run("nmap", ["nmap", "-sV", "--top-ports", "100", "-T3", host],
                scope, audit, checkpointer, "port_scan", host, evidence_dir,
                f"nmap service/version scan (top 100 ports) of {host}")


def run_whatweb(url: str, scope, audit, checkpointer, evidence_dir: Path) -> dict:
    """Technology fingerprinting of one in-scope URL."""
    return _run("whatweb", ["whatweb", "--no-errors", url],
                scope, audit, checkpointer, "fingerprint_tool", url, evidence_dir,
                f"whatweb fingerprinting of {url}")


def run_nuclei(url: str, scope, audit, checkpointer, evidence_dir: Path) -> dict:
    """Nuclei with templates already on disk only — never downloads any."""
    template_dirs = [Path.home() / "nuclei-templates",
                     Path.home() / ".local" / "nuclei-templates"]
    templates = next((d for d in template_dirs if d.is_dir()), None)
    if templates is None:
        audit.log("tool_skipped", tool="nuclei",
                  reason="no local nuclei-templates directory; Onyx does not download templates")
        return {"tool": "nuclei", "status": "no_local_templates"}
    return _run("nuclei",
                ["nuclei", "-u", url, "-t", str(templates),
                 "-disable-update-check", "-no-interactsh", "-silent"],
                scope, audit, checkpointer, "vuln_scan", url, evidence_dir,
                f"nuclei scan of {url} using local templates in {templates}")


def run_all_tools(target_url: str, scope, audit, checkpointer, evidence_dir: Path) -> list[dict]:
    host = urlparse(target_url).hostname or target_url
    return [
        run_nmap(host, scope, audit, checkpointer, evidence_dir),
        run_whatweb(target_url, scope, audit, checkpointer, evidence_dir),
        run_nuclei(target_url, scope, audit, checkpointer, evidence_dir),
    ]
