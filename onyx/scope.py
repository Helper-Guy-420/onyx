"""Scope / authorization gate — the core safety feature of Onyx.

No network action in Onyx happens without passing through Scope.check().
A scope file is JSON, e.g.:

{
  "program": "Example Bugcrowd Program",
  "authorized_targets": ["example.com", "*.example.com", "192.0.2.0/24"],
  "exclusions": ["admin.example.com"],
  "start_date": "2026-12-20",
  "end_date": "2027-01-20",
  "authorization_attestation": "I confirm I am authorized to test these targets.",
  "preapproved_categories": ["crawl"]
}

Rules enforced here:
- scope file must exist and parse;
- authorization_attestation must be a non-empty string;
- today must be within [start_date, end_date];
- a host must match authorized_targets and must NOT match exclusions.
"""
from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from urllib.parse import urlparse


class ScopeError(Exception):
    """Raised when a scope file is missing, invalid, or not yet/expired."""


def _host_of(target: str) -> str:
    """Extract a bare hostname/IP from a URL or host string."""
    target = target.strip()
    if "://" in target:
        host = urlparse(target).hostname or ""
    else:
        host = target.split("/")[0].split(":")[0]
    return host.lower().rstrip(".")


def _matches(host: str, pattern: str) -> bool:
    """Match host against one pattern: exact host, *.domain, or CIDR/IP."""
    pattern = pattern.strip().lower().rstrip(".")
    if not pattern:
        return False
    # CIDR or bare IP pattern
    try:
        network = ipaddress.ip_network(pattern, strict=False)
        try:
            return ipaddress.ip_address(host) in network
        except ValueError:
            return False
    except ValueError:
        pass
    if pattern.startswith("*."):
        base = pattern[2:]
        return host.endswith("." + base)  # subdomains only, not the apex
    return host == pattern


@dataclass
class Scope:
    program: str
    authorized_targets: list
    exclusions: list = field(default_factory=list)
    start_date: date | None = None
    end_date: date | None = None
    authorization_attestation: str = ""
    preapproved_categories: list = field(default_factory=list)
    extra_headers: dict = field(default_factory=dict)
    excluded_finding_categories: list = field(default_factory=list)
    source_path: str = ""

    @classmethod
    def load(cls, path: str | Path, today: date | None = None) -> "Scope":
        p = Path(path)
        if not p.is_file():
            raise ScopeError(f"Scope file not found: {p}. Onyx will not run without one.")
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ScopeError(f"Scope file {p} is not valid JSON: {exc}") from exc
        if not isinstance(data, dict):
            raise ScopeError("Scope file must contain a JSON object.")

        attestation = str(data.get("authorization_attestation", "")).strip()
        if not attestation:
            raise ScopeError(
                "Scope file has no authorization_attestation. Fill in an explicit "
                "statement that you are authorized to test these targets."
            )
        targets = data.get("authorized_targets") or []
        if not isinstance(targets, list) or not targets:
            raise ScopeError("Scope file lists no authorized_targets.")

        def _parse_date(key):
            raw = data.get(key)
            if not raw:
                return None
            try:
                return date.fromisoformat(str(raw))
            except ValueError as exc:
                raise ScopeError(f"Scope field {key}={raw!r} is not an ISO date (YYYY-MM-DD).") from exc

        scope = cls(
            program=str(data.get("program", "unnamed program")),
            authorized_targets=[str(t) for t in targets],
            exclusions=[str(e) for e in (data.get("exclusions") or [])],
            start_date=_parse_date("start_date"),
            end_date=_parse_date("end_date"),
            authorization_attestation=attestation,
            preapproved_categories=[str(c) for c in (data.get("preapproved_categories") or [])],
            extra_headers={str(k): str(v) for k, v in (data.get("extra_headers") or {}).items()},
            excluded_finding_categories=[str(c) for c in (data.get("excluded_finding_categories") or [])],
            source_path=str(p),
        )
        scope.assert_in_window(today or date.today())
        return scope

    def assert_in_window(self, today: date) -> None:
        if self.start_date and today < self.start_date:
            raise ScopeError(f"Scope window has not started yet (starts {self.start_date}).")
        if self.end_date and today > self.end_date:
            raise ScopeError(f"Scope window expired on {self.end_date}. Renew authorization before testing.")

    def check(self, target: str) -> tuple[bool, str]:
        """Return (allowed, reason) for a URL or host. Exclusions win."""
        host = _host_of(target)
        if not host:
            return False, f"could not parse a host from {target!r}"
        for pattern in self.exclusions:
            if _matches(host, pattern):
                return False, f"{host} matches exclusion {pattern!r}"
        for pattern in self.authorized_targets:
            if _matches(host, pattern):
                return True, f"{host} matches authorized target {pattern!r}"
        return False, f"{host} is not in authorized_targets"

    def is_finding_excluded(self, category: str) -> bool:
        """True if this finding category is intel-only for this program.

        Patterns are fnmatch-style, e.g. "missing-header:*" or "cookie-flags".
        """
        import fnmatch
        return any(fnmatch.fnmatch(category or "", pat)
                   for pat in self.excluded_finding_categories)

    def is_preapproved(self, category: str) -> bool:
        return category in self.preapproved_categories

    def summary(self) -> dict:
        return {
            "program": self.program,
            "authorized_targets": self.authorized_targets,
            "exclusions": self.exclusions,
            "start_date": str(self.start_date) if self.start_date else None,
            "end_date": str(self.end_date) if self.end_date else None,
            "preapproved_categories": self.preapproved_categories,
            "extra_headers": self.extra_headers,
            "excluded_finding_categories": self.excluded_finding_categories,
            "source_path": self.source_path,
        }
