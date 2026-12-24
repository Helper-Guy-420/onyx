"""One-command beginner start menu."""
from __future__ import annotations

MENU = [
    ("1", "Run the safe beginner demo (Lesson 1)", "demo --check"),
    ("2", "Run Lesson 2: stored markers and admin access", "demo --check --lesson 2"),
    ("3", "Set up a new authorized target", "setup"),
    ("4", "Check my setup with Onyx Doctor", "doctor"),
    ("5", "Check my Burp A/B exports", "burp-guide --scope scope.json --a-file A-history.xml --b-file B-history.xml"),
    ("6", "Compare two reports", "compare --old old-report.md --new new-report.md"),
    ("7", "Show all Onyx commands", "--help"),
    ("8", "Open the beginner glossary", "glossary"),
    ("9", "See the OWASP coverage map", "owasp"),
    ("10", "See the free practice roadmap", "roadmap"),
    ("11", "Learn cryptography basics", "crypto lesson"),
    ("12", "Role-matrix test help", "roles --help"),
    ("13", "Guided session help", "session --help"),
    ("14", "Run local self-test", "selftest"),
    ("15", "Score a target", "scout"),
    ("16", "Rich test-data checklist", "checklist"),
    ("17", "Send beginner feedback", "feedback"),
    ("0", "Quit", ""),
]


def render_menu() -> str:
    lines = [
        "Onyx start menu",
        "Free, beginner-friendly, authorized testing only.",
        "",
    ]
    lines += [f"{key}. {label}" for key, label, _cmd in MENU]
    return "\n".join(lines)


def choose(choice: str) -> tuple[str, str] | None:
    choice = (choice or "").strip()
    for key, label, command in MENU:
        if choice == key:
            return label, command
    return None


def run_start(input_fn=input, print_fn=print) -> str:
    print_fn(render_menu())
    while True:
        picked = choose(input_fn("\nChoose a number: "))
        if picked:
            label, command = picked
            if not command:
                print_fn("Goodbye.")
                return ""
            print_fn(f"\n{label}")
            print_fn("Run this command:")
            print_fn(f"  python3 -m onyx {command}")
            return command
        print_fn("Please choose one of the numbers in the menu.")
