"""Beginner feedback builder. Local only; user submits manually."""
from __future__ import annotations

import urllib.parse
from pathlib import Path

from . import __version__
from .evidence import redact

ISSUE_URL = "https://github.com/Helper-Guy-420/onyx/issues/new"


def build_feedback(answers: dict) -> str:
    title = answers.get("title") or "Onyx feedback"
    body = f"""## What I was trying to do
{answers.get('trying', '')}

## Command or screen
{answers.get('screen', '')}

## What confused me or went wrong
{answers.get('confused', '')}

## What I expected
{answers.get('expected', '')}

## What actually happened
{answers.get('actual', '')}

## Onyx version
{__version__}

## Safety check
- [ ] I removed cookies, tokens, passwords, API keys, and private target data.
"""
    return f"# {title}\n\n" + redact(body)


def feedback_url(text: str) -> str:
    title = text.splitlines()[0].lstrip("# ").strip() if text.strip() else "Onyx feedback"
    query = urllib.parse.urlencode({"title": title, "body": text})
    return f"{ISSUE_URL}?{query}"


def ask_feedback(input_fn=input, print_fn=print) -> str:
    print_fn("Onyx feedback")
    print_fn("Tell us where you got stuck. Beginner confusion is valuable.")
    print_fn("Do not paste cookies, tokens, passwords, API keys, or private target data.")
    print_fn("Nothing sends automatically. Onyx writes a file you can review first.")
    print_fn("")
    answers = {
        "title": input_fn("Short title: ").strip(),
        "trying": input_fn("What were you trying to do? ").strip(),
        "screen": input_fn("What command or screen were you on? ").strip(),
        "confused": input_fn("What confused you or went wrong? ").strip(),
        "expected": input_fn("What did you expect to happen? ").strip(),
        "actual": input_fn("What actually happened? ").strip(),
    }
    return build_feedback(answers)


def write_feedback(text: str, path: str | Path = "onyx-feedback.md") -> Path:
    path = Path(path)
    path.write_text(text + "\n", encoding="utf-8")
    return path
