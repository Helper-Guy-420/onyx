"""Beginner testing plan and notes journal."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

QUESTIONS = [
    ("program", "What are you testing?",
     "This is just a name for your plan so you remember what it was for.\n"
     "If this is a bug bounty, type the company/program name from the\n"
     "program page. If a client hired you, type the client's project name.\n"
     "If you are only practising on your own computer, type: My practice lab\n"
     "Example answer: Example HackerOne program"),
    ("authorized", "Which websites/apps are you allowed to test?",
     "These are called authorized targets. Copy them exactly from the\n"
     "program's in-scope list. In scope means: you have permission.\n"
     "Type website names separated by commas.\n"
     "Example answer: app.example.com, api.example.com\n"
     "If a website is not clearly listed as allowed, do not type it."),
    ("excluded", "What must you NOT test or NOT do?",
     "These are out-of-scope targets or forbidden actions.\n"
     "Out of scope means: do not touch it, even if you find it.\n"
     "Examples: admin.example.com, real customer data, denial of service,\n"
     "social engineering, password guessing.\n"
     "Copy these from the program rules. Leave blank only if none are listed."),
    ("accounts", "Which test accounts and Burp histories will you use?",
     "For access-control testing, you need two accounts you own.\n"
     "Account A is a standard user who owns a private object, such as\n"
     "a note, file, invoice, or workspace item.\n"
     "Account B is a separate, unrelated standard user. B should NOT be\n"
     "able to see A's private object. Do not invite B into A's workspace\n"
     "if you want cross-account proof.\n"
     "What to do in Burp Suite:\n"
     "1. Log in as A, browse A's private pages, then export/copy Burp\n"
     "   history and save it as A-history.xml.\n"
     "2. Log in as B in a separate browser/profile, browse as B, then\n"
     "   export/copy Burp history again and save it as B-history.xml.\n"
     "Onyx uses A-history.xml for A's requests and B-history.xml for\n"
     "B's session. Keep both files private; they can contain cookies.\n"
     "Example answer: A standard user (A-history.xml), "
     "B unrelated standard user (B-history.xml)"),
    ("proof", "What result would prove a real problem?",
     "Think before testing: what would convince the program this is real?\n"
     "Good proof is small and safe. Use your own fake/demo data.\n"
     "Example answer: B receives A's private note title\n"
     "Bad proof: downloading real customer data. Do not do that."),
    ("stop", "When will you stop testing?",
     "Decide your stop signs now, while you are calm.\n"
     "Stop if real customer data appears, the site starts erroring,\n"
     "you hit a rate limit, or you are unsure whether something is allowed.\n"
     "Example answer: Stop on real data, errors, rate limits, or scope doubt"),
    ("contact", "Who do you contact if something breaks?",
     "For a bug bounty, this may be the program contact or support channel.\n"
     "For a client, type the client's named contact.\n"
     "If this is only your own lab, type: Lab only - nobody\n"
     "Example answer: Program support through HackerOne"),
    ("window", "When are you allowed to test?",
     "Some programs allow testing any time. Some clients give dates/times.\n"
     "Type the allowed dates or times so future-you does not guess.\n"
     "Example answer: Any time during the program, slowly\n"
     "Example answer: Dec 24 to Dec 31, evenings only"),
]


def build_plan(input_fn=input, print_fn=print) -> str:
    print_fn("Onyx testing plan")
    print_fn("A testing plan is a short note you write BEFORE testing.")
    print_fn("It answers: What am I allowed to test? What must I avoid?")
    print_fn("Which accounts will I use? What proof am I looking for?")
    print_fn("When do I stop? Who do I contact if something breaks?")
    print_fn("")
    print_fn("You do not need perfect wording. Plain answers are fine.")
    print_fn("Onyx will turn your answers into a plan file you can reread.")
    print_fn("This sends no requests and tests nothing.")
    print_fn("")
    answers = {}
    for index, (key, label, help_text) in enumerate(QUESTIONS, 1):
        print_fn(f"Step {index} of {len(QUESTIONS)}: {label}")
        print_fn(help_text)
        answers[key] = input_fn("Your answer: ").strip()
        print_fn("")
    lines = ["# Onyx testing plan", ""]
    for key, label, _help in QUESTIONS:
        lines += [f"## {label}", "", answers[key] or "(not filled in)", ""]
    lines += [
        "## Beginner checklist",
        "",
        "- [ ] Scope copied exactly from the program or owner.",
        "- [ ] Test accounts are mine and unrelated where cross-account proof matters.",
        "- [ ] I know what evidence proves impact without touching real data.",
        "- [ ] I know my stop conditions and contact.",
        "- [ ] Notes journal is open: python3 -m onyx note add \"...\"",
        "",
        "Next step: python3 -m onyx doctor",
    ]
    return "\n".join(lines)


def write_plan(path: str | Path, text: str) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text + "\n", encoding="utf-8")
    return path


def add_note(text: str, path: str | Path = "onyx-notes.md") -> Path:
    path = Path(path)
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    entry = f"- {stamp}: {text.strip()}\n"
    if path.exists():
        with path.open("a", encoding="utf-8") as handle:
            handle.write(entry)
    else:
        path.write_text("# Onyx notes journal\n\n" + entry, encoding="utf-8")
    return path


def list_notes(path: str | Path = "onyx-notes.md") -> str:
    path = Path(path)
    if not path.is_file():
        return ("No notes yet.\n\nAdd one with:\n"
                "  python3 -m onyx note add \"What I tested and saw\"")
    return path.read_text(encoding="utf-8", errors="replace").rstrip()
