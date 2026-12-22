# Onyx — Authorized Penetration-Testing Assistant

Onyx is a scope-gated, checkpointed, fully audit-logged assistant for
**authorized** security testing: Bugcrowd programs you're enrolled in,
client engagements, and your own lab. It maps a target's web surface,
checks security headers/cookies, fingerprints technology, optionally runs
standard Kali tools you approve, collects local privilege-escalation
*enumeration* evidence on machines you own, and writes a Markdown report
with a Bugcrowd-style submission outline for you to fill in by hand.

## What Onyx is / isn't

**Is:** recon and mapping, configuration checks, evidence collection,
audit trail, report scaffolding. Python 3 standard library only — no
installs, no API keys, no cloud calls, no telemetry.

**Isn't:** an exploit framework. Onyx contains no exploit payloads, no
credential attacks, no persistence, no evasion, and no CAPTCHA/bot-detection
bypass. It does not submit anything anywhere. Voice control ("hey admin")
is a planned later phase, not in v1. Finding and verifying real
vulnerabilities, and writing the submission, stays your job — Onyx does
the grunt work and keeps the paper trail.

## Authorized use only

Only point Onyx at targets you are explicitly authorized to test: a
bug-bounty program whose scope includes the target, a client who hired
you, or your own machines/lab. The scope file (below) is how you declare
that authorization, and Onyx refuses to run without it — but the file is
only as honest as you make it. Stay inside the program's rules: rate
limits, excluded assets, no social engineering, no denial of service,
stop and report if you hit data that isn't yours. Unauthorized testing
is illegal in Canada (Criminal Code s.342.1) and will get you banned
from bounty platforms even if you find something real.

## Install on Kali

Nothing to install — Python 3 is already there. Unzip and run:

```bash
unzip onyx-pentest-agent.zip
cd onyx-pentest-agent
python3 -m onyx --version
python3 -m unittest discover -s tests -v   # optional self-test
```

Optional tools Onyx will use **if already installed** (it never downloads
anything): `nmap`, `whatweb`, and `nuclei` with templates already present
in `~/nuclei-templates` or `~/.local/nuclei-templates`. Missing tools are
skipped gracefully and noted in the report.

## The scope file

Copy `scope.example.json` to `scope.json` and edit it for each program:

```json
{
  "program": "Example Bugcrowd Program",
  "authorized_targets": ["example.com", "*.example.com", "192.0.2.0/24"],
  "exclusions": ["admin.example.com"],
  "start_date": "2026-12-20",
  "end_date": "2027-01-20",
  "authorization_attestation": "I confirm I am authorized to test these targets under this program, within these dates and its rules.",
  "preapproved_categories": ["crawl"]
}
```

- `authorized_targets`: exact hosts, `*.domain` wildcards (subdomains
  only), IPs, or CIDR ranges.
- `exclusions`: always win over authorized targets.
- `start_date` / `end_date`: Onyx refuses to run outside the window.
- `authorization_attestation`: required, non-empty — your explicit
  statement that you're authorized.
- `preapproved_categories`: step categories that don't need a checkpoint
  prompt (see below). Leave empty to approve everything by hand.

Validate before you run:

```bash
python3 -m onyx validate-scope --scope scope.json --target https://example.com
```

## Running

Plan first, touch nothing (`--dry-run` prints the plan and logs it):

```bash
python3 -m onyx run --scope scope.json --target https://example.com --dry-run
```

Real run:

```bash
python3 -m onyx run --scope scope.json --target https://example.com
```

Useful flags: `--max-pages 50`, `--delay 0.5` (seconds between requests —
keep it polite; raise it if the program asks), `--no-tools` (crawl only),
`--out onyx-runs` (output folder).

Local privilege-escalation enumeration on a machine you own (evidence
only, changes nothing):

```bash
python3 -m onyx enum-local --scope scope.json
```

### Safe practice run (your own machine)

```bash
mkdir -p /tmp/lab && echo '<html><title>Lab</title></html>' > /tmp/lab/index.html
(cd /tmp/lab && python3 -m http.server 8899 --bind 127.0.0.1 &)
# scope.json with "authorized_targets": ["127.0.0.1"] and your attestation
python3 -m onyx run --scope scope.json --target http://127.0.0.1:8899/ --no-tools
```

## Checkpoints

Before each active step Onyx pauses and asks you to type `yes`:

| Category | Step |
|---|---|
| `crawl` | Polite same-host crawl |
| `port_scan` | nmap service/version scan (top 100 ports) |
| `fingerprint_tool` | whatweb |
| `vuln_scan` | nuclei (local templates only) |
| `local_enum` | Local enumeration collection |

Anything other than `yes` skips that step. To stop being asked about a
category you've come to trust, add it to `preapproved_categories` in the
scope file. Every approval, denial, and pre-approval is written to the
audit log either way.

## Output

Each run creates `onyx-runs/<timestamp>/` containing:

- `report.md` — scope summary, mapped surface, forms inventory,
  header/cookie findings with severity + remediation, tool evidence
  table, local enumeration section (when run), and a Bugcrowd submission
  outline to complete by hand.
- `audit.jsonl` — append-only log of every scope decision, fetch,
  checkpoint, and tool invocation, timestamped. This is your proof of
  exactly what Onyx did and when.
- `evidence/` — raw output of each approved tool.

## How the safety gate works

Every network action — each crawled URL, each tool target — is checked
against the scope file first. Out-of-scope or excluded hosts are refused
and the refusal is logged. The crawler stays on the target host, is
rate-limited, and identifies itself honestly:
`User-Agent: Onyx/1.0 (authorized security testing; program: <name>)`.

## Auto-update (zero interaction)

Onyx can update itself so you never have to download/unzip/copy by hand
again. It is **off by default**: with no `update.json` in the project
folder, Onyx makes no update checks at all and behaves exactly as
before.

### Turn it on (one time)

```bash
cp update.example.json update.json
# edit update.json: set manifest_url to YOUR manifest (see below)
```

```json
{
  "manifest_url": "https://raw.githubusercontent.com/Helper-Guy-420/onyx/main/manifest.json",
  "auto_update": true,
  "check_interval_hours": 24
}
```

That's it. From then on, whenever you run any Onyx command
(`run`, `validate-scope`, `enum-local`), Onyx first checks the manifest
— at most once per `check_interval_hours`. If a newer version exists,
it downloads it, verifies it, tests it, and applies it with **no
prompts**. You see one line, e.g.:

```
Onyx updated to v1.2.0 — Playwright browser layer
```

### How an update is applied safely

1. The manifest (JSON at `manifest_url`) names the new version, the
   zip URL, its SHA-256 checksum, and release notes. See
   `manifest.example.json`.
2. The zip is downloaded (https only, 20 MB cap) and its SHA-256 must
   match the manifest exactly, or the update aborts.
3. Current code is backed up to `.onyx-backup/<timestamp>/`.
4. Only code files are replaced: `onyx/`, `tests/`, `README.md`,
   `scope.example.json`. Your `scope*.json`, `update.json`,
   `onyx-runs/` reports and logs are **never** overwritten. Paths
   outside the allowed set (including `../` tricks) are refused.
5. The full unit test suite runs against the new code. Pass = update
   stays. Fail = automatic rollback to the backup, one printed line,
   and you keep running the old version.
6. Every check and outcome is recorded in `.onyx-update-state.json`
   and `update.log`. A failed check (offline, bad manifest, timeout)
   is silent and never blocks the command you actually ran.

Manual control, any time:

```bash
python3 -m onyx update              # check + apply right now
python3 -m onyx update --check-only # report only, change nothing
```

### Turn it off

Delete `update.json`, or set `"auto_update": false` in it (manual
`python3 -m onyx update` still works).

### Trust model — read this

Auto-update trusts whoever controls the manifest URL and the zip it
points to: that person can put new code on your machine. The checksum
protects against corrupted/mismatched downloads, not against a
compromised manifest. **Only point `manifest_url` at a repository you
control** (your own GitHub repo), and keep that account's password and
2FA strong.

### Publishing an update

See `PUBLISHING.md` for the release checklist. Short version: bump
`__version__` in `onyx/__init__.py`, run the tests, zip the project,
compute the checksum with `sha256sum onyx-pentest-agent.zip`, upload
the zip, and update the manifest's `version` / `zip_url` / `sha256` /
`notes`. Every enabled Onyx picks it up within a day, hands-free.

## Limitations

- No JavaScript rendering: JS-heavy single-page apps will map thinly.
  (A Playwright browser layer is the planned upgrade.)
- Same-host crawling only; subdomains need their own run.
- Header/cookie checks are configuration observations, not proof of
  exploitable vulnerabilities — verify manually before submitting.
- No authentication handling: Onyx crawls as an anonymous visitor.
- Tool wrappers are thin: fixed, conservative command lines by design.

## Project layout

```
onyx/
  scope.py        scope/authorization gate
  audit.py        append-only JSONL audit log
  checkpoints.py  approval checkpoints
  crawler.py      polite in-scope crawler + header/cookie checks
  tools.py        nmap / whatweb / nuclei wrappers (if installed)
  privesc.py      local enumeration & evidence only
  report.py       Markdown report generation
  cli.py          command-line interface
  updater.py      zero-interaction auto-update
tests/test_onyx.py
tests/test_updater.py
scope.example.json
update.example.json   copy to update.json to enable auto-update
manifest.example.json sample update manifest
PUBLISHING.md     release checklist
```

## A/B swapper (v1.3.0)

Replay account A's object requests with account B's session, automatically:

1. Browse the target as account A through Burp; export HTTP history (XML).
2. Log in as account B, copy B's `Cookie:` header value from any request
   in Burp history into a local file, e.g. `cookie-b.txt`. Keep it private;
   Onyx never logs it.
3. Run:
   `python3 -m onyx ab-swap --scope scope.json --file ~/Downloads/history.xml --cookie-file cookie-b.txt`
4. Onyx scope-checks every URL, asks before sending, replays GET/HEAD
   requests carrying object IDs at most 2/second, and writes
   `ab-swap-report.md`. 2xx responses are candidates to verify manually.
   Add `--allow-mutating` only when you deliberately want POST/PUT/PATCH/
   DELETE replayed too.
