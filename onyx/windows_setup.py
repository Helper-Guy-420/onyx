"""Windows beginner setup helper."""
from __future__ import annotations
import platform, shutil, sys
TOOLS = [
    ("Python 3", "required", "Runs Onyx itself. Without Python, Onyx cannot start.", "python dot org downloads windows page", "Download Windows installer (64-bit). Tick Add python.exe to PATH. Click Install Now."),
    ("Burp Suite Community", "recommended", "Records browser requests so Onyx can replay Account A requests as Account B.", "PortSwigger Burp Community download page", "Install Burp Suite Community for Windows. It is free."),
    ("nmap", "optional", "Port and service scanning when a program allows it.", "nmap dot org download page", "Install Nmap for Windows, including Npcap if offered."),
    ("whatweb", "optional", "Technology fingerprinting. Harder on Windows; Onyx skips it if missing.", "WhatWeb GitHub page", "Optional. Beginners can skip this."),
    ("nuclei", "optional", "Template-based checks. Advanced setup; Onyx skips it if missing.", "Nuclei GitHub releases page", "Optional. Beginners can skip this."),
]
def tool_found(name):
    if name == "Python 3":
        return sys.version_info >= (3, 10)
    return shutil.which({"Burp Suite Community": "burpsuite", "nmap": "nmap", "whatweb": "whatweb", "nuclei": "nuclei"}[name]) is not None
def render_windows_setup():
    lines = ["Onyx Windows beginner setup", "", f"You are on: {platform.system()} {platform.release()}", "", "Plain English first:", "- Python is required. It runs Onyx.", "- Burp Suite Community is recommended for real authorized target testing.", "- nmap, whatweb, and nuclei are optional extras.", "- If an optional tool is missing, Onyx does not break. It skips it.", "- Onyx does not bundle Burp or nmap. Download them only from official sites.", ""]
    for name, level, why, where, step in TOOLS:
        found = tool_found(name)
        lines += [f"[{'FOUND' if found else 'MISSING'}] {name} ({level})", f"  Why: {why}"]
        if not found:
            lines += [f"  Official download: {where}", f"  Beginner step: {step}"]
        lines.append("")
    lines += ["After installing anything, close PowerShell, open it again in the Onyx folder, then type:", "  py -m onyx doctor", "", "Then prove Onyx works:", "  py -m onyx selftest", "  py -m onyx demo --check", "  py -m onyx start"]
    return "\n".join(lines)
