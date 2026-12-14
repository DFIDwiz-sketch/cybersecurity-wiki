#!/usr/bin/env python3
"""Evaluate fictional credential migration evidence without Azure access."""

from dataclasses import dataclass, replace


@dataclass(frozen=True)
class SignIn:
    directory: str
    principal: str
    key: str
    minute: int
    outcome: str


def review(events, *, directory, principal, old, new, cutoff):
    scoped = [event for event in events
              if (event.directory, event.principal) == (directory, principal)]
    successes = [event for event in scoped if event.outcome == "Success"]
    new_seen = any(event.key == new for event in successes)
    old_after_cutoff = any(event.key == old and event.minute >= cutoff for event in successes)
    unclassified = any(not event.key for event in successes)
    return new_seen, old_after_cutoff, unclassified


def main():
    new = SignIn("lab-directory", "reporting-principal", "new-key", 12, "Success")
    old = replace(new, key="old-key")
    cases = (
        ("new credential used", [new], (True, False, False)),
        ("old and new after cutoff", [new, old], (True, True, False)),
        ("old only before cutoff", [new, replace(old, minute=9)], (True, False, False)),
        ("old at cutoff", [replace(old, minute=10)], (False, True, False)),
        ("new key failed", [replace(new, outcome="Failure")], (False, False, False)),
        ("key not recorded", [new, replace(new, key="")], (True, False, True)),
        ("other directory", [replace(new, directory="other-directory")], (False, False, False)),
        ("another principal", [replace(new, principal="other-principal")], (False, False, False)),
        ("old key failure", [new, replace(old, outcome="Failure")], (True, False, False)),
        ("no exported events", [], (False, False, False)),
    )
    for case, events, expected in cases:
        actual = review(events, directory=new.directory, principal=new.principal,
                        old=old.key, new=new.key, cutoff=10)
        if actual != expected:
            raise SystemExit(f"FAIL {case}: {actual!r} != {expected!r}")
        print(f"PASS {case}: new_seen={actual[0]}, old_after_cutoff={actual[1]}, missing_key={actual[2]}")


if __name__ == "__main__":
    main()
