# Publishing an Onyx update (release checklist)

For Kali (the assistant) preparing a release Aaron's Onyx will pull
automatically. Aaron does nothing: enabled installs check the manifest
at most once a day, verify, test, and apply or roll back on their own.

## One-time setup (needs Aaron)

1. Aaron creates (or confirms) a GitHub repo he controls, e.g.
   `Helper-Guy-420/onyx`. Auto-update trusts the manifest host, so it
   must be his repo, with a strong password + 2FA.
2. The manifest lives at a stable raw URL, e.g.
   `https://raw.githubusercontent.com/Helper-Guy-420/onyx/main/manifest.json`
3. Release zips are attached to GitHub Releases, e.g.
   `https://github.com/Helper-Guy-420/onyx/releases/download/v1.2.0/onyx-pentest-agent.zip`
4. Aaron enables it once on Kali:
   `cp update.example.json update.json` and set `manifest_url`.

Until that repo exists, updates ship as zips in chat like before —
auto-update stays off (no `update.json` = no checks).

## Every release

1. Make the code changes in `~/workspace/onyx-pentest-agent/`.
2. Bump `__version__` in `onyx/__init__.py` (semver: patch = fix,
   minor = feature, major = breaking).
3. Run the full suite; it must be green — Aaron's machine re-runs it
   after applying, and a failure auto-rolls-back:
   ```bash
   cd ~/workspace/onyx-pentest-agent
   python3 -m unittest discover -s tests -v
   ```
4. Build the zip from the parent folder, excluding run output and
   caches. The updater accepts either a wrapping `onyx-pentest-agent/`
   folder or files at the zip root; it only ever extracts `onyx/`,
   `tests/`, `README.md`, `scope.example.json`:
   ```bash
   cd ~/workspace
   zip -qr onyx-pentest-agent.zip onyx-pentest-agent \
     -x "onyx-pentest-agent/onyx-runs/*" "*/__pycache__/*" \
        "onyx-pentest-agent/update.json" \
        "onyx-pentest-agent/.onyx-*" "onyx-pentest-agent/update.log"
   ```
   Never include Aaron's `scope*.json` (other than the example),
   `update.json`, state, backups, or logs in a release zip — the
   updater would refuse them anyway, but keep releases clean.
5. Compute the checksum:
   ```bash
   sha256sum onyx-pentest-agent.zip
   ```
6. Upload the zip as a GitHub Release asset tagged `v<version>`.
7. Update `manifest.json` in the repo (this is the moment the update
   goes live):
   ```json
   {
     "version": "1.2.0",
     "zip_url": "https://github.com/Helper-Guy-420/onyx/releases/download/v1.2.0/onyx-pentest-agent.zip",
     "sha256": "<output of sha256sum>",
     "notes": "One line Aaron will see: what changed."
   }
   ```
8. Sanity-check the live manifest URL returns the new JSON, and the
   zip URL downloads. A wrong checksum is safe (Aaron's Onyx aborts
   and logs it) but wastes a day until the next check.
9. Tell Aaron in chat what shipped; his Onyx will print
   `Onyx updated to v<version> — <notes>` on its next run after the
   daily check. If he wants it immediately:
   `python3 -m onyx update`.

## Rollback / bad release

- Automatic: if the new code fails Aaron's local test suite, his Onyx
  restores `.onyx-backup/<timestamp>/` itself. Nothing to do.
- Manual: publish a fix as a higher version (never reuse a version
  number), or point the manifest back at the previous zip with its
  version — note installs only move to *higher* versions, so a
  downgrade manifest is ignored; always fix forward.
