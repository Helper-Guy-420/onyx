"""Onyx command-line interface.

  python3 -m onyx validate-scope --scope scope.json
  python3 -m onyx run --scope scope.json --target https://example.com [--dry-run]
  python3 -m onyx enum-local --scope scope.json

Every run writes a timestamped folder under --out (default ./onyx-runs)
containing audit.jsonl, evidence/, and report.md.
"""
from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .audit import AuditLog
from .checkpoints import Checkpointer
from .abswap import (extract_b_auth, render_swap_report, replay,
                    run_swap, select_candidates)
from .checks import render_checks, run_checks
from .intel import fetch_hacktivity, render_intel
from .brief import build_brief, render_brief
from .aggress import render_aggress, run_aggress
from .snapshot import diff_snapshots, render_diff, take_snapshot
from .probe import discovered_paths, render_probe, run_probe
from .recon import render_recon, run_recon
from .burp import analyse, load_history, render_checklist
from .crawler import Crawler
from .privesc import collect_local_enumeration
from .report import generate_report
from .scope import Scope, ScopeError
from .start import run_start
from .setup import build_scope, write_scope
from .demo import (render_demo_check, render_demo_lesson2,
                   render_demo_lesson3, render_demo_lesson4, run_demo_check,
                   run_demo_lesson2, run_demo_lesson3, run_demo_lesson4,
                   serve_demo)
from .evidence import render_evidence_pack
from .learn import render_glossary, render_roadmap, render_status
from .owasp import render_owasp
from .plan import add_note, build_plan, list_notes, write_plan
from .report_writer import write_report
from .feedback import ask_feedback, feedback_url, write_feedback
from .growth import render_checklist, render_report_check, render_scout, scout_questions
from .selftest import run_selftest
from .surfaces import map_surfaces, render_surfaces
from .roles import render_role_matrix, run_role_matrix
from .crypto import (check_cookie, decode_jwt, decode_text, encode_text,
                     hash_text, identify_hash, lesson as crypto_lesson)
from .resume import find_resume, fingerprint, save_checkpoint
from .burp_guide import check_burp_import, render_burp_guide
from .compare import compare_files, render_comparison
from .doctor import render_doctor, run_doctor
from .windows_setup import render_windows_setup
from .external_tools import render_beginner_tools
from .false_alarms import (DEFAULT_PATH as FALSE_ALARM_PATH,
                           add_false_alarm, load_false_alarms,
                           remove_false_alarm, suppress_false_alarms)
from .tools import run_all_tools
from .updater import check_and_maybe_update, maybe_auto_update


def _run_dir(out: str) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = Path(out) / stamp
    (path / "evidence").mkdir(parents=True, exist_ok=True)
    return path


def _load_scope_or_exit(path: str) -> Scope:
    try:
        return Scope.load(path)
    except ScopeError as exc:
        print(f"Onyx refused to run: {exc}", file=sys.stderr)
        raise SystemExit(2)


def cmd_validate_scope(args) -> int:
    scope = _load_scope_or_exit(args.scope)
    print(f"Scope OK: {scope.program}")
    print(f"  authorized: {', '.join(scope.authorized_targets)}")
    print(f"  exclusions: {', '.join(scope.exclusions) or '(none)'}")
    print(f"  window: {scope.start_date or '—'} to {scope.end_date or '—'}")
    if args.target:
        allowed, reason = scope.check(args.target)
        print(f"  target {args.target}: {'ALLOWED' if allowed else 'REFUSED'} ({reason})")
        return 0 if allowed else 1
    return 0


def cmd_setup(args) -> int:
    try:
        scope_data = build_scope()
        path = write_scope(args.scope, scope_data, overwrite=args.force)
        scope = Scope.load(path)
    except (EOFError, KeyboardInterrupt):
        print("\nSetup cancelled. Nothing was written.")
        return 1
    except (ValueError, FileExistsError, ScopeError) as exc:
        print(f"Onyx setup stopped: {exc}", file=sys.stderr)
        return 2
    print(f"\nScope file written: {path}")
    print(f"Scope OK: {scope.program}")
    print("Next, check a target with:")
    print(f"  python3 -m onyx validate-scope --scope {path} "
          f"--target https://{scope.authorized_targets[0].replace('*.', 'app.')}")
    print("That check sends no requests. It only proves Onyx reads your")
    print("scope file and recognizes the target as authorized.")
    print("After that, open the start menu:")
    print("  python3 -m onyx start")
    return 0


def cmd_demo(args) -> int:
    if args.check:
        if args.lesson == 2:
            print(render_demo_lesson2(run_demo_lesson2()))
        elif args.lesson == 3:
            print(render_demo_lesson3(run_demo_lesson3()))
        elif args.lesson == 4:
            print(render_demo_lesson4(run_demo_lesson4()))
        else:
            print(render_demo_check(run_demo_check()))
        return 0
    serve_demo(port=args.port)
    return 0


def cmd_false_alarm(args) -> int:
    if args.action in ("add", "remove") and not args.url:
        print("Onyx refused: --url is required for add/remove.", file=sys.stderr)
        return 2
    if args.action == "add":
        item = add_false_alarm(args.method, args.url, args.reason, args.file)
        print(f"Remembered false alarm: {item['method']} "
              f"{item['host']}{item['path']}")
        return 0
    if args.action == "remove":
        removed = remove_false_alarm(args.method, args.url, args.file)
        print("False alarm removed." if removed else "No matching false alarm found.")
        return 0
    items = load_false_alarms(args.file)
    if not items:
        print("No false alarms remembered yet.")
    for item in items:
        suffix = f" — {item['reason']}" if item.get("reason") else ""
        print(f"- {item['method']} {item['host']}{item['path']}{suffix}")
    return 0


def cmd_tools(args) -> int:
    print(render_beginner_tools())
    return 0


def cmd_windows_setup(args) -> int:
    print(render_windows_setup())
    return 0


def cmd_doctor(args) -> int:
    checks = run_doctor(args.scope)
    print(render_doctor(checks))
    return 0 if all(check["ok"] for check in checks) else 1


def cmd_burp_guide(args) -> int:
    scope = _load_scope_or_exit(args.scope)
    result = check_burp_import(scope, args.a_file, args.b_file)
    print(render_burp_guide(result))
    return 0 if result["ready"] else 1


def cmd_compare(args) -> int:
    for path in (args.old, args.new):
        if not Path(path).is_file():
            print(f"Onyx refused: report not found: {path}", file=sys.stderr)
            return 2
    result = compare_files(args.old, args.new)
    print(render_comparison(result, args.old, args.new))
    return 0


def cmd_start(args) -> int:
    try:
        run_start()
    except (EOFError, KeyboardInterrupt):
        print("\nGoodbye.")
    return 0


def cmd_glossary(args) -> int:
    print(render_glossary(args.term))
    return 0


def cmd_status(args) -> int:
    print(render_status(args.code))
    return 0


def cmd_roadmap(args) -> int:
    print(render_roadmap())
    return 0


def cmd_owasp(args) -> int:
    print(render_owasp())
    return 0


def cmd_plan(args) -> int:
    try:
        text = build_plan()
    except (EOFError, KeyboardInterrupt):
        print("\nPlan cancelled. Nothing was written.")
        return 1
    path = write_plan(args.out, text)
    print(f"Testing plan written: {path}")
    print("Your plan is saved. Nothing has been tested yet.")
    print("Next, run Doctor to check Onyx itself is ready:")
    print("  python3 -m onyx doctor")
    print("Doctor will then tell you whether to run the demo, set up a")
    print("scope file, or check Burp A/B exports.")
    return 0


def cmd_note(args) -> int:
    if args.action == "add":
        if not args.text:
            print("Onyx refused: note text is required.", file=sys.stderr)
            return 2
        path = add_note(args.text, args.file)
        print(f"Note saved: {path}")
        return 0
    print(list_notes(args.file))
    return 0


def cmd_crypto(args) -> int:
    if args.action == "lesson":
        print(crypto_lesson())
    elif args.action == "encode":
        print(encode_text(args.value))
    elif args.action == "decode":
        print(decode_text(args.value))
    elif args.action == "hash":
        print(hash_text(args.value))
    elif args.action == "identify":
        print(identify_hash(args.value))
    elif args.action == "jwt":
        print(decode_jwt(args.value))
    elif args.action == "cookie":
        print(check_cookie(args.value))
    return 0


def cmd_report(args) -> int:
    if not Path(args.evidence).is_file():
        print(f"Onyx refused: evidence pack not found: {args.evidence}",
              file=sys.stderr)
        return 2
    path = write_report(args.evidence, args.out, args.title,
                        args.impact, args.fix)
    print(f"Report draft written: {path}")
    print("Next: read it, reproduce cleanly, and remove secrets before submitting.")
    return 0


def cmd_roles(args) -> int:
    scope = _load_scope_or_exit(args.scope)
    history = Path(args.file)
    if not history.is_file():
        print(f"Onyx refused: A history file not found: {history}", file=sys.stderr)
        return 2
    items = load_history(history)
    cookies = {}
    for label, path_value in (("outsider", args.outsider_file),
                              ("member", args.member_file)):
        if not path_value:
            continue
        path = Path(path_value)
        if not path.is_file():
            print(f"Onyx refused: {label} history file not found: {path}",
                  file=sys.stderr)
            return 2
        cookie, _item = extract_b_auth(load_history(path), scope)
        if not cookie:
            print(f"Onyx refused: no in-scope authenticated request found "
                  f"in the {label} export. Browse logged in as that role, "
                  "then export again.", file=sys.stderr)
            return 2
        cookies[label] = cookie
        print(f"{label.title()} auth pulled from export.")
    candidates = select_candidates(items, scope, False, args.max, "")
    print("Role-matrix test")
    print("A is the owner. Outsider and logged-out should see no private A data.")
    print("Member may see shared data, but not owner/admin-only data.")
    print(f"{len(candidates)} A object request(s) will be replayed for each "
          f"tested role against {scope.program}, one every "
          f"{max(0.5, args.delay):.1f}s (GET/HEAD only).")
    if not candidates:
        print("Nothing to replay. Browse more logged-in, ID-carrying pages "
              "as account A and re-export.")
        return 0
    if not args.yes:
        answer = input("Send these requests now? [y/N] ").strip().lower()
        if answer not in ("y", "yes"):
            print("Aborted. Nothing was sent.")
            return 0
    roles = run_role_matrix(
        items, scope,
        outsider_cookie=cookies.get("outsider", ""),
        member_cookie=cookies.get("member", ""),
        delay=args.delay, max_requests=args.max)
    run_dir = _run_dir(args.out)
    report = run_dir / "role-matrix.md"
    report.write_text(render_role_matrix(roles, scope.program),
                      encoding="utf-8")
    flagged = sum(1 for results in roles.values() for r in results
                  if r["verdict"].startswith("CANDIDATE"))
    print(f"Role matrix complete: {flagged} candidate result(s) across roles.")
    print(f"Report: {report}")
    print("Next: open the report and verify the first candidate manually.")
    return 0


def cmd_surfaces(args) -> int:
    scope = _load_scope_or_exit(args.scope)
    history = Path(args.file)
    if not history.is_file():
        print(f"Onyx refused: history file not found: {history}", file=sys.stderr)
        return 2
    found = map_surfaces(load_history(history), scope)
    print(render_surfaces(found, scope.program))
    return 0


def cmd_session(args) -> int:
    scope = _load_scope_or_exit(args.scope)
    a_path = Path(args.a_file)
    if not a_path.is_file():
        print(f"Onyx refused: A history file not found: {a_path}", file=sys.stderr)
        return 2
    items = load_history(a_path)
    cookies = {}
    for label, value in (("outsider", args.b_file), ("member", args.member_file)):
        if not value:
            continue
        path = Path(value)
        if not path.is_file():
            print(f"Onyx refused: {label} history file not found: {path}", file=sys.stderr)
            return 2
        cookie, _item = extract_b_auth(load_history(path), scope)
        if not cookie:
            print(f"Onyx refused: no authenticated {label} request found. "
                  "Browse logged in as that role and export again.", file=sys.stderr)
            return 2
        cookies[label] = cookie
    if "outsider" not in cookies:
        print("Onyx refused: session needs --b-file for the outsider account.",
              file=sys.stderr)
        return 2
    from collections import Counter
    from urllib.parse import urlparse
    hosts = Counter(urlparse(it["url"]).hostname for it in items
                    if it.get("url") and scope.check(it["url"])[0])
    if not hosts:
        print("Onyx refused: no in-scope URLs in A history.", file=sys.stderr)
        return 2
    base = args.base or f"https://{hosts.most_common(1)[0][0]}"
    if not scope.check(base)[0]:
        print(f"Onyx refused: {base} is not in scope.", file=sys.stderr)
        return 2
    surfaces = map_surfaces(items, scope)
    candidates = select_candidates(items, scope, False, args.max, "")
    print("Onyx guided session")
    print(f"Program: {scope.program}")
    print(f"Base: {base}")
    print(f"Workflow surfaces found: {sum(len(v) for v in surfaces.values())}")
    print(f"A object requests for role testing: {len(candidates)}")
    print("Steps: surface map, role matrix, endpoint probe, checks, summary.")
    print(f"Requests are spaced one every {max(0.5, args.delay):.1f}s.")
    if not args.yes:
        answer = input("Send these requests now? [y/N] ").strip().lower()
        if answer not in ("y", "yes"):
            print("Aborted. Nothing was sent.")
            return 0
    run_dir = _run_dir(args.out)
    (run_dir / "surface-map.md").write_text(
        render_surfaces(surfaces, scope.program), encoding="utf-8")
    print("Step 1 of 4: role-matrix testing...")
    roles = run_role_matrix(items, scope, cookies.get("outsider", ""),
                            cookies.get("member", ""), delay=args.delay,
                            max_requests=args.max)
    (run_dir / "role-matrix.md").write_text(
        render_role_matrix(roles, scope.program), encoding="utf-8")
    print("Step 2 of 4: endpoint probe as outsider...")
    probe_results = run_probe(base, cookies["outsider"], scope,
                              getattr(scope, "extra_headers", None),
                              delay=args.delay,
                              extra_paths=discovered_paths(items))
    (run_dir / "probe-report.md").write_text(
        render_probe(probe_results, scope.program, base), encoding="utf-8")
    print("Step 3 of 4: CORS / redirect / reflected / GraphQL / injection checks...")
    checks = run_checks(items, scope, cookies["outsider"], delay=args.delay)
    (run_dir / "checks-report.md").write_text(
        render_checks(checks, scope.program), encoding="utf-8")
    role_flagged = [(role, r) for role, results in roles.items()
                    for r in results if r["verdict"].startswith("CANDIDATE")]
    probe_flagged = [r for r in probe_results
                     if r["verdict"].startswith("CANDIDATE")]
    lines = [f"# Onyx session summary — {scope.program}", "",
             f"Base: {base}", "",
             f"- Workflow surfaces: {sum(len(v) for v in surfaces.values())}",
             f"- Role-matrix candidates: {len(role_flagged)}",
             f"- Probe candidates: {len(probe_flagged)}",
             f"- Check findings: {len(checks['findings'])}",
             "", "## Verify first", ""]
    for role, result in role_flagged[:20]:
        lines.append(f"- Role {role}: {result['method']} {result['url']}")
    for result in probe_flagged[:20]:
        lines.append(f"- Probe: GET {result['url']}")
    for finding in checks["findings"][:20]:
        lines.append(f"- Check {finding['check']}: {finding['url']}")
    if not role_flagged and not probe_flagged and not checks["findings"]:
        lines.append("- Nothing flagged. Tested roles and checks held.")
    lines += ["", "Files in this folder: surface-map.md, role-matrix.md,",
              "probe-report.md, checks-report.md, session-summary.md.",
              "", "Next step: verify the first candidate manually. Confirm",
              "ownership, expected access, and repeat once cleanly before reporting."]
    summary = run_dir / "session-summary.md"
    summary.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("Step 4 of 4: summary written.")
    print(f"Session folder: {run_dir}")
    print(f"Summary: {summary}")
    print("Next: open session-summary.md and verify the first candidate.")
    return 0


def cmd_selftest(args) -> int:
    passed, total = run_selftest()
    return 0 if passed == total else 1


def cmd_scout(args) -> int:
    try:
        name, facts = scout_questions()
    except (EOFError, KeyboardInterrupt):
        print("\nScout cancelled.")
        return 1
    print(render_scout(facts, name))
    return 0


def cmd_checklist(args) -> int:
    print(render_checklist())
    return 0


def cmd_report_check(args) -> int:
    if not Path(args.file).is_file():
        print(f"Onyx refused: report file not found: {args.file}", file=sys.stderr)
        return 2
    print(render_report_check(args.file))
    return 0


def cmd_feedback(args) -> int:
    try:
        text = ask_feedback()
    except (EOFError, KeyboardInterrupt):
        print("\nFeedback cancelled. Nothing was written or sent.")
        return 1
    path = write_feedback(text, args.out)
    print(f"Feedback written: {path}")
    print("Review it first. Remove secrets or private target data.")
    print("Submit it here when ready:")
    print(feedback_url(text))
    return 0


def cmd_run(args) -> int:
    scope = _load_scope_or_exit(args.scope)
    allowed, reason = scope.check(args.target)
    if not allowed:
        print(f"Onyx refused to run: target out of scope — {reason}", file=sys.stderr)
        return 2

    run_dir = _run_dir(args.out)
    started = datetime.now(timezone.utc).isoformat()
    with AuditLog(run_dir / "audit.jsonl") as audit:
        audit.log("run_start", version=__version__, target=args.target,
                  scope=scope.summary(), dry_run=args.dry_run)
        audit.log("scope_check", target=args.target, allowed=True, reason=reason)
        checkpointer = Checkpointer(scope, audit, dry_run=args.dry_run)

        run = {"target": args.target, "scope": scope.summary(),
               "started_at": started, "audit_log": str(run_dir / "audit.jsonl")}

        if args.dry_run:
            print("Dry run — plan only, no network traffic:")
            print(f"  1. Crawl {args.target} (same-host, max {args.max_pages} pages, "
                  f"delay {args.delay}s) [checkpoint: crawl]")
            print("  2. nmap service/version scan of the target host [checkpoint: port_scan]")
            print("  3. whatweb fingerprinting [checkpoint: fingerprint_tool]")
            print("  4. nuclei with local templates only, if present [checkpoint: vuln_scan]")
            for category, desc in [("crawl", f"crawl {args.target}"),
                                   ("port_scan", "nmap scan"),
                                   ("fingerprint_tool", "whatweb"),
                                   ("vuln_scan", "nuclei")]:
                checkpointer.approve(category, desc)
            audit.log("run_complete", dry_run=True)
            print(f"Audit log: {run_dir / 'audit.jsonl'}")
            return 0

        if checkpointer.approve("crawl", f"Polite same-host crawl of {args.target} "
                                          f"(max {args.max_pages} pages, {args.delay}s delay)"):
            crawler = Crawler(scope, audit, max_pages=args.max_pages, delay=args.delay)
            run["crawl"] = crawler.crawl(args.target)
            print(f"Crawl done: {len(run['crawl']['pages'])} pages, "
                  f"{len(run['crawl']['forms'])} forms, "
                  f"{len(run['crawl']['findings'])} header/config findings.")
        else:
            run["crawl"] = None

        if not args.no_tools:
            run["tools"] = run_all_tools(args.target, scope, audit, checkpointer,
                                         run_dir / "evidence")
            for t in run["tools"]:
                print(f"Tool {t['tool']}: {t['status']}")

        report_path = run_dir / "report.md"
        report_path.write_text(generate_report(run), encoding="utf-8")
        audit.log("report_written", path=str(report_path))
        audit.log("run_complete", dry_run=False)
    print(f"\nReport:    {run_dir / 'report.md'}")
    print(f"Audit log: {run_dir / 'audit.jsonl'}")
    print(f"Evidence:  {run_dir / 'evidence'}")
    return 0


def cmd_burp(args) -> int:
    scope = _load_scope_or_exit(args.scope)
    history = Path(args.file)
    if not history.is_file():
        print(f"Onyx refused: history file not found: {history}", file=sys.stderr)
        return 2
    items = load_history(history)
    result = analyse(items, scope)
    if preflight_item is not None:
        status = replay(preflight_item, cookie_b,
                           getattr(scope, "extra_headers", None))[0]
        if status == 401:
            print("WARNING: account B's session looks dead (preflight "
                  "401). Log in as B again, re-export, and re-run — "
                  "results below would prove nothing.")
        else:
            print(f"Preflight: account B session works ({status}).")
    run_dir = _run_dir(args.out)
    audit = AuditLog(run_dir / "audit.jsonl")
    audit.log("burp_analysis", file=str(history), items=len(items),
              endpoints=len(result["endpoints"]), id_tests=len(result["id_tests"]),
              out_of_scope=result["out_of_scope_hosts"])
    checklist = run_dir / "burp-checklist.md"
    checklist.write_text(render_checklist(result, scope.program), encoding="utf-8")
    print(f"Analysed {len(items)} request(s): {len(result['endpoints'])} in-scope "
          f"endpoint(s), {len(result['id_tests'])} A/B (IDOR) test(s).")
    if result["out_of_scope_hosts"]:
        print(f"Out of scope (do not test): {', '.join(result['out_of_scope_hosts'])}")
    print(f"Checklist: {checklist}")
    return 0


def cmd_ab_swap(args) -> int:
    scope = _load_scope_or_exit(args.scope)
    history = Path(args.file)
    if not history.is_file():
        print(f"Onyx refused: history file not found: {history}", file=sys.stderr)
        return 2
    items = load_history(history)
    preflight_item = None
    if args.auth_file:
        auth_history = Path(args.auth_file)
        if not auth_history.is_file():
            print(f"Onyx refused: auth file not found: {auth_history}",
                  file=sys.stderr)
            return 2
        cookie_b, preflight_item = extract_b_auth(
            load_history(auth_history), scope)
        if not cookie_b:
            print("Onyx refused: no in-scope authenticated request found "
                  "in the auth export. Browse logged in as account B, "
                  "then export again.", file=sys.stderr)
            return 2
        names = ", ".join(line.split(":", 1)[0]
                          for line in cookie_b.splitlines())
        print(f"Account B auth pulled from export ({names}).")
    else:
        cookie_file = Path(args.cookie_file)
        if not cookie_file.is_file():
            print(f"Onyx refused: cookie file not found: {cookie_file}",
                  file=sys.stderr)
            return 2
        cookie_b = cookie_file.read_text(encoding="utf-8").strip()
        if not cookie_b:
            print("Onyx refused: cookie file is empty.", file=sys.stderr)
            return 2
    candidates = select_candidates(items, scope, args.allow_mutating, args.max, cookie_b)
    print_id = fingerprint("ab-swap", {
        "scope": str(Path(args.scope).resolve()),
        "file": str(history.resolve()),
        "auth_file": str(Path(args.auth_file).resolve()) if args.auth_file else "",
        "cookie_file": str(Path(args.cookie_file).resolve()) if args.cookie_file else "",
        "allow_mutating": args.allow_mutating, "max": args.max})
    resume = find_resume(args.out, "ab-swap", print_id) if args.resume else None
    start_index = int(resume.get("completed", 0)) if resume else 0
    initial_results = resume.get("results", []) if resume else []
    if resume:
        print(f"Resuming interrupted A/B run at {start_index} of "
              f"{len(candidates)} request(s).")
    print(f"{len(candidates) - start_index} candidate request(s) from account A will be "
          f"replayed with account B's session against {scope.program}, "
          f"one every {max(0.5, args.delay):.1f}s"
          + ("" if args.allow_mutating else " (GET/HEAD only)") + ".")
    if not candidates:
        print("Nothing to replay. Browse more logged-in, ID-carrying pages "
              "as account A and re-export.")
        return 0
    if not args.yes:
        answer = input("Send these requests now? [y/N] ").strip().lower()
        if answer not in ("y", "yes"):
            print("Aborted. Nothing was sent.")
            return 0
    run_dir = _run_dir(args.out)
    audit = AuditLog(run_dir / "audit.jsonl")
    audit.log("ab_swap_start", program=scope.program, candidates=len(candidates),
              allow_mutating=args.allow_mutating)
    id_map = {}
    for pair in (args.id_map or []):
        old, _, new = pair.partition("=")
        if old and new:
            id_map[old] = new
    if id_map:
        print(f"ID substitution active: {id_map}")
    state_path = run_dir / "resume-state.json"
    save_checkpoint(state_path, command="ab-swap", print_id=print_id,
                    completed=start_index, total=len(candidates),
                    results=initial_results)
    def checkpoint(completed, total, current):
        save_checkpoint(state_path, command="ab-swap", print_id=print_id,
                        completed=completed, total=total, results=current)
    try:
        results = run_swap(items, scope, cookie_b, delay=args.delay,
                           allow_mutating=args.allow_mutating,
                           max_requests=args.max, audit=audit, id_map=id_map,
                           start_index=start_index,
                           initial_results=initial_results,
                           progress_callback=checkpoint)
    except KeyboardInterrupt:
        print("\nInterrupted. Progress was saved.")
        print("Run the same command again with --resume to continue.")
        return 130
    suppress_false_alarms(results, load_false_alarms(args.false_alarms))
    save_checkpoint(state_path, command="ab-swap", print_id=print_id,
                    completed=len(candidates), total=len(candidates),
                    results=results, complete=True)
    report = run_dir / "ab-swap-report.md"
    report.write_text(render_swap_report(results, scope.program),
                      encoding="utf-8")
    evidence = run_dir / "evidence-pack.md"
    evidence.write_text(render_evidence_pack(
        "A/B swap", scope.program,
        [r for r in results if r["verdict"].startswith("CANDIDATE")]),
        encoding="utf-8")
    found = sum(1 for r in results if r["verdict"].startswith("CANDIDATE"))
    print(f"Replayed {len(results)} request(s): {found} candidate(s) "
          f"returned 2xx as account B.")
    print(f"Report: {report}")
    print(f"Evidence pack: {evidence}")
    return 0


def cmd_recon(args) -> int:
    scope = _load_scope_or_exit(args.scope)
    if not scope.check(f"https://{args.domain}")[0]:
        print(f"Onyx refused: {args.domain} is not in scope.", file=sys.stderr)
        return 2
    result = run_recon(args.domain, scope)
    run_dir = _run_dir(args.out)
    report = run_dir / "recon.md"
    report.write_text(render_recon(result, scope.program), encoding="utf-8")
    print(f"{len(result['subdomains_in_scope'])} in-scope subdomain(s), "
          f"{len(result['subdomains_out_of_scope'])} out of scope, "
          f"{len(result['wayback_urls_in_scope'])} in-scope archived URL(s).")
    print(f"Report: {report}")
    return 0


def cmd_probe(args) -> int:
    scope = _load_scope_or_exit(args.scope)
    if not scope.check(args.base)[0]:
        print(f"Onyx refused: {args.base} is not in scope.", file=sys.stderr)
        return 2
    auth, item = extract_b_auth(load_history(Path(args.auth_file)), scope)
    if not auth:
        print("No authenticated in-scope request found in the auth export.",
              file=sys.stderr)
        return 2
    if item is not None:
        status = replay(item, auth, getattr(scope, "extra_headers", None))[0]
        if status == 401:
            print("Warning: account B session looks dead (preflight 401). "
                  "Log in fresh as B and re-export before trusting results.")
    print(f"Probing sensitive endpoints on {args.base} as account B "
          f"(read-only, one every {max(args.delay, 0.5):.1f}s).")
    extra = []
    for hist in (args.history or []):
        extra += discovered_paths(load_history(Path(hist)))
    if extra:
        print(f"Plus {len(extra)} endpoint(s) discovered from history.")
    print_id = fingerprint("probe", {
        "scope": str(Path(args.scope).resolve()), "base": args.base,
        "auth_file": str(Path(args.auth_file).resolve()),
        "history": [str(Path(h).resolve()) for h in (args.history or [])]})
    resume = find_resume(args.out, "probe", print_id) if args.resume else None
    start_index = int(resume.get("completed", 0)) if resume else 0
    initial_results = resume.get("results", []) if resume else []
    if resume:
        print(f"Resuming interrupted probe at endpoint {start_index + 1}.")
    run_dir = _run_dir(args.out)
    state_path = run_dir / "resume-state.json"
    save_checkpoint(state_path, command="probe", print_id=print_id,
                    completed=start_index, total=0,
                    results=initial_results)
    def checkpoint(completed, total, current):
        save_checkpoint(state_path, command="probe", print_id=print_id,
                        completed=completed, total=total, results=current)
    try:
        results = run_probe(args.base, auth, scope,
                            getattr(scope, "extra_headers", None),
                            delay=args.delay, extra_paths=extra,
                            start_index=start_index,
                            initial_results=initial_results,
                            progress_callback=checkpoint)
    except KeyboardInterrupt:
        print("\nInterrupted. Progress was saved.")
        print("Run the same command again with --resume to continue.")
        return 130
    suppress_false_alarms(results, load_false_alarms(args.false_alarms))
    save_checkpoint(state_path, command="probe", print_id=print_id,
                    completed=len(results), total=len(results),
                    results=results, complete=True)
    report = run_dir / "probe-report.md"
    report.write_text(render_probe(results, scope.program, args.base),
                      encoding="utf-8")
    evidence = run_dir / "evidence-pack.md"
    evidence.write_text(render_evidence_pack(
        "Endpoint probe", scope.program,
        [r for r in results if r["verdict"].startswith("CANDIDATE")]),
        encoding="utf-8")
    cands = sum(1 for r in results if r["verdict"].startswith("CANDIDATE"))
    print(f"Probed {len(results)} endpoint(s): {cands} candidate(s) "
          "returned data.")
    print(f"Report: {report}")
    print(f"Evidence pack: {evidence}")
    return 0


def cmd_checks(args) -> int:
    scope = _load_scope_or_exit(args.scope)
    items = load_history(Path(args.file))
    auth, _item = extract_b_auth(load_history(Path(args.auth_file)), scope)
    print("Running CORS / open-redirect / reflected-input / GraphQL checks "
          f"on history URLs (one every {max(args.delay, 0.5):.1f}s).")
    result = run_checks(items, scope, auth, delay=args.delay)
    run_dir = _run_dir(args.out)
    report = run_dir / "checks-report.md"
    report.write_text(render_checks(result, scope.program), encoding="utf-8")
    print(f"Sent {result['requests']} request(s): "
          f"{len(result['findings'])} candidate finding(s).")
    for f in result["findings"]:
        print(f"  {f['check']}: {f['url']}")
    print(f"Report: {report}")
    return 0


def cmd_intel(args) -> int:
    result = fetch_hacktivity(args.handle)
    run_dir = _run_dir(args.out)
    report = run_dir / "intel.md"
    report.write_text(render_intel(result), encoding="utf-8")
    if result["error"]:
        print(f"Intel: {result['error']}")
    else:
        print(f"{len(result['reports'])} disclosed report(s) for {args.handle}.")
    print(f"Report: {report}")
    return 0


def cmd_brief(args) -> int:
    scope = _load_scope_or_exit(args.scope)
    hosts = [t.replace("*.", "") for t in scope.authorized_targets]
    brief = build_brief(args.handle, hosts)
    run_dir = _run_dir(args.out)
    report = run_dir / "brief.md"
    report.write_text(render_brief(brief), encoding="utf-8")
    print(f"Target brief for {args.handle} written.")
    print(f"Report: {report}")
    return 0


def cmd_aggress(args) -> int:
    scope = _load_scope_or_exit(args.scope)
    if not scope.check(args.base)[0]:
        print(f"Onyx refused: {args.base} is not in scope.", file=sys.stderr)
        return 2
    auth, _item = extract_b_auth(load_history(Path(args.auth_file)), scope)
    headers = {}
    for line in (auth or "").splitlines():
        if ":" in line:
            k, v = line.split(":", 1); headers[k.strip()] = v.strip()
    paths = args.path or ["/me"]
    result = run_aggress(args.base, paths, headers, scope, delay=args.delay)
    run_dir = _run_dir(args.out)
    report = run_dir / "aggress-report.md"
    report.write_text(render_aggress(result, scope.program), encoding="utf-8")
    print(f"{result['requests']} request(s): {len(result['findings'])} candidate(s).")
    print(f"Report: {report}")
    return 0


def cmd_snapshot(args) -> int:
    scope = _load_scope_or_exit(args.scope)
    items = load_history(Path(args.file))
    auth, _item = extract_b_auth(load_history(Path(args.auth_file)), scope)
    snap_dir = Path(args.out) / "snapshots"
    snap_dir.mkdir(parents=True, exist_ok=True)
    snap_file = snap_dir / f"{args.name}.json"
    old = None
    if snap_file.exists():
        import json as _json
        old = _json.loads(snap_file.read_text(encoding="utf-8"))
    print(f"Snapshotting surface as '{args.name}' "
          f"(one every {max(args.delay, 0.5):.1f}s).")
    new = take_snapshot(items, scope, auth, delay=args.delay)
    import json as _json
    snap_file.write_text(_json.dumps(new, indent=2), encoding="utf-8")
    if old is None:
        print(render_diff(args.name, {}, first=True))
        print(f"Baseline: {len(new['surface'])} path(s) in {snap_file}")
    else:
        diff = diff_snapshots(old, new)
        run_dir = _run_dir(args.out)
        report = run_dir / "snapshot-diff.md"
        report.write_text(render_diff(args.name, diff, first=False),
                          encoding="utf-8")
        print(f"New: {len(diff['new'])}  Gone: {len(diff['gone'])}  "
              f"Changed: {len(diff['changed'])}")
        for path in diff["new"]:
            print(f"  NEW {path}")
        print(f"Report: {report}")
    return 0


def cmd_enum_local(args) -> int:
    scope = _load_scope_or_exit(args.scope)
    run_dir = _run_dir(args.out)
    started = datetime.now(timezone.utc).isoformat()
    with AuditLog(run_dir / "audit.jsonl") as audit:
        audit.log("run_start", version=__version__, target="localhost (local enumeration)",
                  scope=scope.summary(), dry_run=args.dry_run)
        checkpointer = Checkpointer(scope, audit, dry_run=args.dry_run)
        run = {"target": "localhost (this machine)", "scope": scope.summary(),
               "started_at": started, "audit_log": str(run_dir / "audit.jsonl")}
        if args.dry_run:
            checkpointer.approve("local_enum", "local privilege-escalation enumeration")
            audit.log("run_complete", dry_run=True)
            print("Dry run — nothing collected.")
            return 0
        if not checkpointer.approve(
                "local_enum",
                "Collect local enumeration facts on THIS machine "
                "(enumeration/evidence only, no exploitation)"):
            print("Skipped.")
            return 0
        run["local_enumeration"] = collect_local_enumeration(audit)
        report_path = run_dir / "report.md"
        report_path.write_text(generate_report(run), encoding="utf-8")
        audit.log("report_written", path=str(report_path))
        audit.log("run_complete", dry_run=False)
    print(f"\nReport:    {run_dir / 'report.md'}")
    print(f"Audit log: {run_dir / 'audit.jsonl'}")
    return 0


def cmd_update(args) -> int:
    result = check_and_maybe_update(force=True, check_only=args.check_only)
    status = result["status"]
    if status == "disabled":
        print("Auto-update is off. To enable it, copy update.example.json "
              "to update.json and set manifest_url to your update manifest.")
        return 0
    if status == "up_to_date":
        print(f"Onyx is up to date (v{result['current_version']}).")
    elif status == "error":
        print(f"Update check failed: {result.get('error', 'unknown error')} "
              f"(details in update.log). Still on v{result['current_version']}.")
    elif status == "checksum_mismatch":
        print("Update aborted: checksum mismatch — downloaded file did not "
              "match the manifest. Still on "
              f"v{result['current_version']}. See update.log.")
    # updated / rolled_back / update_available already printed one line.
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="onyx",
        description="Onyx — free, beginner-friendly, authorized "
                    "penetration-testing assistant. Scope-gated, "
                    "checkpointed, fully audit-logged.",
        epilog="Beginner path: 1) python3 -m onyx demo --check  "
               "2) python3 -m onyx demo --check --lesson 2  "
               "3) python3 -m onyx setup  "
               "4) python3 -m onyx doctor  "
               "5) python3 -m onyx start. "
               "For details on one command, type: "
               "python3 -m onyx <command> --help")
    parser.add_argument("--version", action="version", version=f"Onyx {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("start", help="Beginner start menu: pick what you want to do")
    p.set_defaults(func=cmd_start)

    p = sub.add_parser("setup", help="Guided first-run setup: answer plain questions and Onyx writes your scope file")
    p.add_argument("--scope", default="scope.json",
                   help="Where to write the scope file (default: scope.json)")
    p.add_argument("--force", action="store_true",
                   help="Replace the scope file if it already exists")
    p.set_defaults(func=cmd_setup)

    p = sub.add_parser("demo", help="Safe beginner demo on your own computer (127.0.0.1 only)")
    p.add_argument("--check", action="store_true",
                   help="Run the guided lesson and exit")
    p.add_argument("--lesson", type=int, choices=[1, 2, 3, 4], default=1,
                   help="1 A/B access, 2 stored markers/admin, 3 HTTP basics, 4 auth vs authorization")
    p.add_argument("--port", type=int, default=8899,
                   help="Local demo port (default: 8899)")
    p.set_defaults(func=cmd_demo)

    p = sub.add_parser("false-alarm", help="Remember confirmed harmless candidates so Onyx stops flagging them")
    p.add_argument("action", choices=["add", "list", "remove"])
    p.add_argument("--url", help="Candidate URL (required for add/remove)")
    p.add_argument("--method", default="GET")
    p.add_argument("--reason", default="", help="Why this is harmless")
    p.add_argument("--file", default=FALSE_ALARM_PATH)
    p.set_defaults(func=cmd_false_alarm)

    p = sub.add_parser("tools", help="Beginner optional tools: httpx and subfinder")
    p.set_defaults(func=cmd_tools)
    p = sub.add_parser("windows-setup", help="Windows beginner setup")
    p.set_defaults(func=cmd_windows_setup)
    p = sub.add_parser("doctor", help="Check your Onyx setup and explain fixes in plain English")
    p.add_argument("--scope", help="Scope file to check (default: scope.json if present)")
    p.set_defaults(func=cmd_doctor)

    p = sub.add_parser("burp-guide", help="Guided check of account A/B Burp exports before testing")
    p.add_argument("--scope", required=True)
    p.add_argument("--a-file", required=True, help="Burp XML/HAR export captured as account A")
    p.add_argument("--b-file", required=True, help="Burp XML/HAR export captured as account B")
    p.set_defaults(func=cmd_burp_guide)

    p = sub.add_parser("compare", help="Compare two Onyx reports: new, gone, and still-present candidates")
    p.add_argument("--old", required=True, help="Older report or evidence pack")
    p.add_argument("--new", required=True, help="Newer report or evidence pack")
    p.set_defaults(func=cmd_compare)

    p = sub.add_parser("glossary", help="Plain-English security glossary for beginners")
    p.add_argument("term", nargs="?", help="Optional term, for example: idor")
    p.set_defaults(func=cmd_glossary)

    p = sub.add_parser("status", help="Explain HTTP status codes in plain English")
    p.add_argument("code", nargs="?", type=int, help="Optional code, for example: 403")
    p.set_defaults(func=cmd_status)

    p = sub.add_parser("roadmap", help="Free beginner practice roadmap")
    p.set_defaults(func=cmd_roadmap)

    p = sub.add_parser("owasp", help="OWASP coverage map: what Onyx checks and what remains manual")
    p.set_defaults(func=cmd_owasp)

    p = sub.add_parser("crypto", help="Beginner cryptography lesson and local tools")
    p.add_argument("action", choices=["lesson", "encode", "decode", "hash", "identify", "jwt", "cookie"])
    p.add_argument("value", nargs="?", default="", help="Text, hash, JWT, or cookie value to inspect locally")
    p.set_defaults(func=cmd_crypto)

    p = sub.add_parser("plan", help="Build a beginner testing plan before sending requests")
    p.add_argument("--out", default="onyx-plan.md")
    p.set_defaults(func=cmd_plan)

    p = sub.add_parser("note", help="Beginner notes journal")
    p.add_argument("action", choices=["add", "list"])
    p.add_argument("text", nargs="?", help="Note text for add")
    p.add_argument("--file", default="onyx-notes.md")
    p.set_defaults(func=cmd_note)

    p = sub.add_parser("report", help="Turn an evidence pack into a report draft")
    p.add_argument("--evidence", required=True, help="Evidence pack markdown file")
    p.add_argument("--out", default="onyx-report.md")
    p.add_argument("--title", default="")
    p.add_argument("--impact", default="")
    p.add_argument("--fix", default="")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("validate-scope", help="Check a scope file (and optionally a target)")
    p.add_argument("--scope", required=True)
    p.add_argument("--target")
    p.set_defaults(func=cmd_validate_scope)

    p = sub.add_parser("run", help="Crawl/map an in-scope target and run approved tools")
    p.add_argument("--scope", required=True)
    p.add_argument("--target", required=True, help="In-scope URL, e.g. https://example.com")
    p.add_argument("--out", default="onyx-runs")
    p.add_argument("--max-pages", type=int, default=50)
    p.add_argument("--delay", type=float, default=0.5, help="Seconds between requests")
    p.add_argument("--no-tools", action="store_true", help="Skip nmap/whatweb/nuclei wrappers")
    p.add_argument("--dry-run", action="store_true", help="Plan only; no network traffic")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("update", help="Check for and apply an Onyx update now")
    p.add_argument("--check-only", action="store_true",
                   help="Report whether an update exists; do not apply it")
    p.set_defaults(func=cmd_update)

    p = sub.add_parser("burp", help="Analyse a Burp history export (XML/HAR) into an A/B IDOR checklist")
    p.add_argument("--scope", required=True)
    p.add_argument("--file", required=True, help="Burp XML export or HAR file")
    p.add_argument("--out", default="onyx-runs")
    p.set_defaults(func=cmd_burp)

    p = sub.add_parser("ab-swap", help="Replay account A's ID-carrying requests with account B's cookie (scope-checked, rate-limited)")
    p.add_argument("--scope", required=True)
    p.add_argument("--file", required=True, help="Burp XML export or HAR captured as account A")
    p.add_argument("--cookie-file", help="Local file with account B's Cookie/auth header lines")
    p.add_argument("--auth-file", help="Burp export captured as account B; Onyx pulls B's auth headers from it (preferred)")
    p.add_argument("--out", default="onyx-runs")
    p.add_argument("--delay", type=float, default=1.0, help="Seconds between requests (minimum 0.5)")
    p.add_argument("--max", type=int, default=100, help="Maximum requests to replay")
    p.add_argument("--allow-mutating", action="store_true", help="Also replay POST/PUT/PATCH/DELETE (default: GET/HEAD only)")
    p.add_argument("--yes", action="store_true", help="Skip the send confirmation prompt")
    p.add_argument("--resume", action="store_true", help="Resume the newest interrupted run with the same inputs")
    p.add_argument("--false-alarms", default=FALSE_ALARM_PATH, help="Local false-alarm memory file")
    p.add_argument("--id-map", action="append", metavar="OLD=NEW",
                   help="Substitute IDs in URL/body (mass-assignment test); repeatable")
    p.set_defaults(func=cmd_ab_swap)

    p = sub.add_parser("recon", help="Free passive recon: crt.sh subdomains + Wayback URLs (scope-checked)")
    p.add_argument("--scope", required=True)
    p.add_argument("--domain", required=True)
    p.add_argument("--out", default="onyx-runs")
    p.set_defaults(func=cmd_recon)

    p = sub.add_parser("probe", help="Probe sensitive admin endpoints as account B (no menu clicking)")
    p.add_argument("--scope", required=True)
    p.add_argument("--base", required=True)
    p.add_argument("--auth-file", required=True)
    p.add_argument("--delay", type=float, default=1.0)
    p.add_argument("--history", action="append",
                   help="Burp export to mine for extra endpoints (repeatable)")
    p.add_argument("--resume", action="store_true", help="Resume the newest interrupted probe with the same inputs")
    p.add_argument("--false-alarms", default=FALSE_ALARM_PATH, help="Local false-alarm memory file")
    p.add_argument("--out", default="onyx-runs")
    p.set_defaults(func=cmd_probe)

    p = sub.add_parser("checks", help="CORS / open-redirect / reflected-input / GraphQL checks on history URLs")
    p.add_argument("--scope", required=True)
    p.add_argument("--file", required=True, help="Burp export to mine URLs from")
    p.add_argument("--auth-file", required=True, help="Burp export with your session")
    p.add_argument("--delay", type=float, default=1.0)
    p.add_argument("--out", default="onyx-runs")
    p.set_defaults(func=cmd_checks)

    p = sub.add_parser("intel", help="Disclosed HackerOne reports for a program (what paid, where)")
    p.add_argument("--handle", required=True, help="HackerOne program handle, e.g. fronthq")
    p.add_argument("--out", default="onyx-runs")
    p.set_defaults(func=cmd_intel)

    p = sub.add_parser("brief", help="Target brief: intel + archived paths + rich surfaces")
    p.add_argument("--scope", required=True)
    p.add_argument("--handle", required=True)
    p.add_argument("--out", default="onyx-runs")
    p.set_defaults(func=cmd_brief)

    p = sub.add_parser("roles", help="Role-matrix test: A requests as outsider/member/logged-out")
    p.add_argument("--scope", required=True)
    p.add_argument("--file", required=True, help="Burp export captured as A owner")
    p.add_argument("--outsider-file", help="Burp export captured as B outsider")
    p.add_argument("--member-file", help="Burp export captured as C low-privilege member")
    p.add_argument("--delay", type=float, default=1.0)
    p.add_argument("--max", type=int, default=100)
    p.add_argument("--out", default="onyx-runs")
    p.add_argument("--yes", action="store_true", help="Skip send confirmation")
    p.set_defaults(func=cmd_roles)

    p = sub.add_parser("surfaces", help="Map risky workflow surfaces in Burp history (sends nothing)")
    p.add_argument("--scope", required=True)
    p.add_argument("--file", required=True, help="Burp export captured as A owner")
    p.set_defaults(func=cmd_surfaces)

    p = sub.add_parser("session", help="One guided session: surfaces, roles, probe, checks, summary")
    p.add_argument("--scope", required=True)
    p.add_argument("--a-file", required=True, help="Burp export captured as A owner")
    p.add_argument("--b-file", required=True, help="Burp export captured as B outsider")
    p.add_argument("--member-file", help="Burp export captured as C low-privilege member")
    p.add_argument("--base", help="Base URL to probe; defaults to main A host")
    p.add_argument("--delay", type=float, default=1.0)
    p.add_argument("--max", type=int, default=100)
    p.add_argument("--out", default="onyx-runs")
    p.add_argument("--yes", action="store_true", help="Skip send confirmation")
    p.set_defaults(func=cmd_session)

    p = sub.add_parser("selftest", help="Local self-test environment: prove Onyx features work")
    p.set_defaults(func=cmd_selftest)

    p = sub.add_parser("scout", help="Score a bug bounty target for Onyx fit")
    p.set_defaults(func=cmd_scout)

    p = sub.add_parser("checklist", help="Rich A/B/C test-data checklist")
    p.set_defaults(func=cmd_checklist)

    p = sub.add_parser("report-check", help="Check a report draft before submitting")
    p.add_argument("file", help="Report markdown/text file")
    p.set_defaults(func=cmd_report_check)

    p = sub.add_parser("feedback", help="Build beginner feedback for GitHub Issues")
    p.add_argument("--out", default="onyx-feedback.md")
    p.set_defaults(func=cmd_feedback)

    p = sub.add_parser("aggress", help="Aggression pack: ID-format fuzz + header trust as B")
    p.add_argument("--scope", required=True)
    p.add_argument("--base", required=True)
    p.add_argument("--auth-file", required=True)
    p.add_argument("--path", action="append", help="A object path to fuzz (repeatable)")
    p.add_argument("--delay", type=float, default=1.0)
    p.add_argument("--out", default="onyx-runs")
    p.set_defaults(func=cmd_aggress)

    p = sub.add_parser("snapshot", help="Snapshot target surface; re-run to diff changes")
    p.add_argument("--scope", required=True)
    p.add_argument("--file", required=True)
    p.add_argument("--auth-file", required=True)
    p.add_argument("--name", required=True, help="Snapshot name, e.g. basecamp")
    p.add_argument("--delay", type=float, default=1.0)
    p.add_argument("--out", default="onyx-runs")
    p.set_defaults(func=cmd_snapshot)

    p = sub.add_parser("enum-local", help="Local privilege-escalation enumeration (evidence only)")
    p.add_argument("--scope", required=True)
    p.add_argument("--out", default="onyx-runs")
    p.add_argument("--dry-run", action="store_true")
    p.set_defaults(func=cmd_enum_local)

    args = parser.parse_args(argv)
    if args.command in ("run", "validate-scope", "enum-local"):
        # Zero-interaction auto-update: silent unless an update lands or
        # rolls back, and never allowed to break the actual command.
        maybe_auto_update()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
