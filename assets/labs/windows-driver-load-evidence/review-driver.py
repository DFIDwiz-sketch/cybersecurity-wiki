#!/usr/bin/env python3
"""Offline practice. Each input contains already-scoped synthetic observations."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Evidence:
    registered: bool = False
    audit_decision: bool = False
    enforced_block: bool = False
    verified_load: bool = False
    same_attempt: bool = False
    running_now: bool = False
    telemetry_gap: bool = False


def assess(evidence):
    if evidence.enforced_block and evidence.verified_load:
        if evidence.same_attempt:
            return "reconcile-conflicting-records"
        return "block-and-load-separate-or-unlinked"
    if evidence.verified_load:
        return "historical-load-observed"
    if evidence.running_now:
        return "running-at-inventory-time"
    if evidence.enforced_block:
        return "enforced-attempt-blocked"
    if evidence.audit_decision:
        return "audit-would-block"
    if evidence.telemetry_gap:
        return "coverage-unknown"
    if evidence.registered:
        return "registration-only"
    return "insufficient-evidence"


def main():
    cases = [
        ("registration", Evidence(registered=True), "registration-only"),
        ("audit", Evidence(audit_decision=True), "audit-would-block"),
        ("enforcement", Evidence(enforced_block=True), "enforced-attempt-blocked"),
        ("load-after-audit", Evidence(audit_decision=True, verified_load=True),
         "historical-load-observed"),
        ("inventory", Evidence(running_now=True), "running-at-inventory-time"),
        ("missing-forwarder", Evidence(registered=True, telemetry_gap=True), "coverage-unknown"),
        ("different-or-unlinked-attempts", Evidence(enforced_block=True, verified_load=True),
         "block-and-load-separate-or-unlinked"),
        ("purported-same-attempt", Evidence(enforced_block=True, verified_load=True, same_attempt=True),
         "reconcile-conflicting-records"),
    ]
    for name, evidence, expected in cases:
        actual = assess(evidence)
        if actual != expected:
            raise SystemExit(f"{name}: expected {expected}; got {actual}")
        print(f"{name}: {actual}")


if __name__ == "__main__":
    main()
