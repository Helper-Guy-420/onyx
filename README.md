# Onyx — Free Beginner-Friendly Authorized Scanning Tool

Onyx helps beginners learn authorized web scanning and vulnerability
testing step by step.

It is free. It needs no API keys and no paid services. It explains what
is happening in plain English and tells you what to type next.

> **Beta / prototype:** Onyx is being built in the open. It does not
> guarantee a vulnerability on every target. A well-built target may have
> nothing reachable. Candidates still need manual verification.

> **Tested on:** Kali Linux / Debian-based Linux and Windows PowerShell.
> macOS is **not tested yet**.

## Who Onyx is for

- Beginners learning ethical hacking or bug bounty testing
- Younger and older learners who want plain-English steps
- People who learn by doing, with safe local lessons first
- Testers who want honest confidence scores and false-alarm filtering

## Safety first

Only test systems you own or are expressly authorized to test.

Onyx is scope-gated: you create a scope file naming the authorized
targets, exclusions, dates, and your authorization attestation. Onyx
checks targets against that scope before sending test requests.

Onyx contains no exploit payloads, credential attacks, persistence,
evasion, or CAPTCHA/bot bypass. It does not submit reports for you.

## Start here

Open a terminal in the Onyx folder, then run:

```bash
python3 -m onyx start
```

Safe local lesson first:

```bash
python3 -m onyx demo --check
```

Prove the features work on your computer:

```bash
python3 -m onyx selftest
```

Check your setup:

```bash
python3 -m onyx doctor
```

Learn the words:

```bash
python3 -m onyx glossary
python3 -m onyx status 403
python3 -m onyx owasp
python3 -m onyx roadmap
python3 -m onyx crypto lesson
```

## Beginner path

1. Run Lesson 1: `python3 -m onyx demo --check`
2. Run Lesson 2: `python3 -m onyx demo --check --lesson 2`
3. Run Lesson 3: `python3 -m onyx demo --check --lesson 3`
4. Run Lesson 4: `python3 -m onyx demo --check --lesson 4`
5. Read the roadmap: `python3 -m onyx roadmap`
6. Score a target before spending hours: `python3 -m onyx scout`
7. Make a testing plan: `python3 -m onyx plan`
8. Create rich A/B/C test data: `python3 -m onyx checklist`
9. Set up scope: `python3 -m onyx setup`
10. Check Burp exports: `python3 -m onyx burp-guide --scope scope.json --a-file A-history.xml --b-file B-history.xml`
11. Run a guided session: `python3 -m onyx session --scope scope.json --a-file A-history.xml --b-file B-history.xml --member-file C-history.xml`
12. Check your report before submitting: `python3 -m onyx report-check onyx-report.md`

## What Onyx can do

- Safe local demo lessons for IDOR, encoded markers vs XSS, HTTP basics,
  and authentication vs authorization
- Guided setup that explains scope before testing
- Testing-plan builder and notes journal
- Burp A/B guidance and replay
- Role-matrix testing as outsider, member, and logged-out
- Guided session runner: surface map, role matrix, probe, checks, summary
- Workflow surface mapper for admin, export, share, upload, billing,
  webhook, recovery, and API-object surfaces
- Endpoint probing, CORS/open-redirect/reflected-input/GraphQL checks,
  SQLi/SSTI error signals
- Confidence scores, false-positive filtering, false-alarm memory
- Evidence packs, report writer, report quality checker
- OWASP coverage map, glossary, HTTP status decoder, crypto basics
- Target scout, rich test-data checklist, local self-test, feedback builder

## Feedback

Beginner confusion is valuable. If you get stuck, tell us where.

```bash
python3 -m onyx feedback
```

That writes `onyx-feedback.md` and gives a prefilled GitHub Issues link.
Nothing sends automatically. Review it first and remove cookies, tokens,
passwords, API keys, and private target data.

GitHub: https://github.com/Helper-Guy-420/onyx

## Licence

Onyx is source-available under the Onyx Source-Available Licence 1.0.
You may use it for learning, personal use, commercial work, paid security
testing, and bug-bounty work on systems you own or are expressly
authorized to test.

You may not modify, redistribute, publish changed versions, or claim you
created Onyx without separate written permission. See `LICENSE`.

## Install on Kali / Debian-based Linux

Python 3 is already there. Unzip and run:

```bash
unzip onyx-pentest-agent.zip
cd onyx-pentest-agent
python3 -m onyx --version
python3 -m onyx selftest
```

Optional tools Onyx will use if already installed: `nmap`, `whatweb`,
and `nuclei`. Missing tools are skipped gracefully.

## Auto-update

Auto-update is off unless `update.json` exists. Copy
`update.example.json` to `update.json` and point `manifest_url` at a
repository you control. See `PUBLISHING.md` for release steps.

Only point auto-update at a repository you trust: whoever controls the
manifest and zip controls code that can land on your machine.

## Windows install — beginner steps

Tested on a real Windows PC with Python 3.14.11 and PowerShell:
version, self-test 21/21, Doctor, demo, and start menu all worked.
These are the exact beginner steps:

1. Open a browser and go to `python.org/downloads`.
2. Under Stable Releases, click **Download Windows installer (64-bit)**
   for the latest stable Python 3 release.
3. When the download finishes, click the downloaded installer file,
   for example `python-3.14.11-amd64.exe`.
4. In the installer window, tick **Add python.exe to PATH**.
   This is the important checkbox. Do not skip it.
5. Click **Install Now**.
6. Download Onyx from GitHub:
   https://github.com/Helper-Guy-420/onyx
7. Unzip Onyx.
8. Open the unzipped Onyx folder.
9. Right-click in the folder and choose **Open in Terminal**,
   or open PowerShell / Windows Terminal in that folder.
10. Run:

```powershell
py -m onyx --version
py -m onyx selftest
py -m onyx doctor
py -m onyx demo --check
py -m onyx start
```

If `py` is not recognized, Python was probably installed without
**Add python.exe to PATH**. Re-run the Python installer, tick that box,
and try again in a new terminal window.
