#!/usr/bin/env python3
"""Offline joins over synthetic, normalized AWS session records."""

from dataclasses import dataclass, replace

EXPECTED_SUBJECT = "system:serviceaccount:reporting:reader"


@dataclass(frozen=True)
class Issue:
    account: str
    role: str
    session: str
    key_label: str
    issued: int
    expires: int
    subject: str
    success: bool = True


@dataclass(frozen=True)
class Use:
    account: str
    role: str
    session: str
    key_label: str
    time: int
    outcome: str


def review(issues, use):
    context = [
        item for item in issues if item.success
        and (item.account, item.role, item.session) == (use.account, use.role, use.session)
        and item.issued <= use.time < item.expires
    ]
    if not use.key_label:
        if not context:
            return "issuance-unresolved"
        return "session-name-ambiguous" if len(context) > 1 else "session-name-candidate"
    matched = [item for item in context if item.key_label == use.key_label]
    if len(matched) != 1:
        return "issuance-unresolved"
    if matched[0].subject != EXPECTED_SUBJECT:
        return f"linked-unexpected-subject/{use.outcome}"
    return f"linked/{use.outcome}"


def main():
    original = Issue("training-account", "ReportsReader", "batch",
                     "key-label-a", 100, 400, EXPECTED_SUBJECT)
    reused = replace(original, key_label="key-label-b", issued=130,
                     subject="system:serviceaccount:staging:reader")
    denied = replace(original, key_label="key-label-denied", issued=135, success=False)
    issued = [original, reused, denied]
    base = Use("training-account", "ReportsReader", "batch", "key-label-a", 140, "success")

    cases = [
        ("normal-read", base, "linked/success"),
        ("downstream-denied", replace(base, outcome="denied"), "linked/denied"),
        ("different-namespace", replace(base, key_label="key-label-b"),
         "linked-unexpected-subject/success"),
        ("reused-name-only", replace(base, key_label=""), "session-name-ambiguous"),
        ("single-candidate", replace(base, key_label="", time=120), "session-name-candidate"),
        ("different-account", replace(base, account="other-account"), "issuance-unresolved"),
        ("out-of-window", replace(base, time=400), "issuance-unresolved"),
        ("denied-issuance", replace(base, key_label="key-label-denied"), "issuance-unresolved"),
    ]
    for name, use, expected in cases:
        result = review(issued, use)
        print(f"{name}: {result}")
        if result != expected:
            raise SystemExit(f"{name}: expected {expected}, got {result}")


if __name__ == "__main__":
    main()
