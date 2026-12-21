"""Approval checkpoints.

Before any active/intrusive step, Onyx pauses for Aaron's explicit yes,
unless that step category is listed in the scope file's
preapproved_categories. Every decision is written to the audit log.

Step categories: crawl, port_scan, fingerprint_tool, vuln_scan, local_enum.
"""
from __future__ import annotations


class Checkpointer:
    def __init__(self, scope, audit, input_fn=input, dry_run=False):
        self.scope = scope
        self.audit = audit
        self.input_fn = input_fn
        self.dry_run = dry_run

    def approve(self, category: str, description: str) -> bool:
        if self.dry_run:
            self.audit.log("checkpoint", category=category, description=description,
                           decision="dry_run_planned")
            print(f"[dry-run] would ask approval for {category}: {description}")
            return False  # plan only; never execute in dry-run
        if self.scope.is_preapproved(category):
            self.audit.log("checkpoint", category=category, description=description,
                           decision="preapproved_in_scope")
            print(f"[checkpoint] {category} pre-approved in scope file: {description}")
            return True
        print(f"\n[checkpoint] About to run: {description} (category: {category})")
        answer = self.input_fn("Approve? Type 'yes' to proceed, anything else to skip: ").strip().lower()
        approved = answer == "yes"
        self.audit.log("checkpoint", category=category, description=description,
                       decision="approved" if approved else "denied")
        if not approved:
            print(f"[checkpoint] Skipped {category}.")
        return approved
