"""Guided first-run setup: build a scope file from plain questions.

The wizard never guesses authorization. The user must name the program,
list the exact targets, and explicitly confirm they are allowed to test
them before Onyx writes the scope file.
"""
from __future__ import annotations

import json
import re
from datetime import date, timedelta
from pathlib import Path
from urllib.parse import urlparse

_HOST = re.compile(r"^(?:\*\.)?[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$", re.I)


def _clean_target(value: str) -> str:
    value = value.strip().strip(",")
    if "://" in value:
        value = urlparse(value).hostname or ""
    else:
        value = value.split("/", 1)[0].split(":", 1)[0]
    return value.lower().rstrip(".")


def _targets(raw: str) -> list[str]:
    out = []
    for part in re.split(r"[,\s]+", raw or ""):
        target = _clean_target(part)
        if target and target not in out:
            out.append(target)
    return out


def _ask(input_fn, prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    answer = input_fn(f"{prompt}{suffix}: ").strip()
    return answer or default


def _yes(answer: str) -> bool:
    return answer.strip().lower() in ("y", "yes")


def build_scope(input_fn=input, print_fn=print, today: date | None = None) -> dict:
    today = today or date.today()
    print_fn("Onyx guided setup")
    print_fn("Answer in plain words. Onyx will write the scope file for you.")
    print_fn("Only list targets the program or owner has authorized you to test.")
    print_fn("")

    program = ""
    while not program:
        program = _ask(input_fn, "Program or project name")
        if not program:
            print_fn("Please enter a name, for example: Example HackerOne program")

    targets = []
    while not targets:
        raw = _ask(
            input_fn,
            "Authorized targets, separated by commas "
            "(example: app.example.com, api.example.com)")
        targets = _targets(raw)
        invalid = [t for t in targets if not _HOST.match(t)]
        if invalid:
            print_fn(f"These do not look like hostnames: {', '.join(invalid)}")
            targets = []
        elif not targets:
            print_fn("Please enter at least one authorized target.")

    exclusions = _targets(_ask(
        input_fn,
        "Targets that are OUT of scope, separated by commas "
        "(leave blank if none)"))
    overlap = sorted(set(targets) & set(exclusions))
    if overlap:
        raise ValueError(
            "These targets are both authorized and excluded: "
            + ", ".join(overlap))

    while True:
        days_raw = _ask(input_fn, "How many days is this authorization good for?",
                        "365")
        try:
            days = int(days_raw)
        except ValueError:
            print_fn("Please enter a number of days, for example: 365")
            continue
        if days < 1:
            print_fn("Please enter at least 1 day.")
            continue
        break

    preapproved = []
    if _yes(_ask(input_fn,
                 "Pre-approve polite crawling of these targets? (y/N)", "N")):
        preapproved.append("crawl")

    print_fn("")
    print_fn("Please check this carefully:")
    print_fn(f"  Program: {program}")
    print_fn(f"  Authorized: {', '.join(targets)}")
    print_fn(f"  Excluded: {', '.join(exclusions) or '(none)'}")
    print_fn(f"  Window: {today.isoformat()} to "
             f"{(today + timedelta(days=days)).isoformat()}")
    print_fn("")
    confirm = _ask(
        input_fn,
        "Type YES to confirm you are authorized to test these targets")
    if confirm != "YES":
        raise ValueError("Setup cancelled: authorization was not confirmed.")

    return {
        "program": program,
        "authorized_targets": targets,
        "exclusions": exclusions,
        "start_date": today.isoformat(),
        "end_date": (today + timedelta(days=days)).isoformat(),
        "authorization_attestation": (
            f"I confirm I am authorized to test {', '.join(targets)} "
            f"for {program}."),
        "preapproved_categories": preapproved,
        "excluded_finding_categories": [],
    }


def write_scope(path: str | Path, scope: dict, overwrite: bool = False) -> Path:
    path = Path(path)
    if path.exists() and not overwrite:
        raise FileExistsError(
            f"{path} already exists. Choose another name or use --force "
            "if you really want to replace it.")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(scope, indent=2) + "\n", encoding="utf-8")
    return path
