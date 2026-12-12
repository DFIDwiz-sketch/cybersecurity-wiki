#!/usr/bin/env python3
"""Review fictional, normalized VSS and backup records offline."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Record:
    host: str
    job: str
    attempt: int
    set_id: str
    step: str
    value: str


def review(records, identity, required_volumes, required_writers):
    """Summarize evidence for one attempt and set, without inferring absence."""
    facts = {(row.step, row.value) for row in records
             if (row.host, row.job, row.attempt, row.set_id) == identity}
    all_volumes = all(("snapshot-volume", volume) in facts for volume in required_volumes)
    all_writers = all(("writer-ok", writer) in facts and ("writer-error", writer) not in facts
                      for writer in required_writers)
    if ("provider", "committed") not in facts:
        return "commit unverified"
    if not all_volumes:
        return "volume coverage unverified"
    if not all_writers:
        return "writer consistency unverified"
    if ("repository", "verified") not in facts:
        return "snapshot supported; repository copy unverified"
    if ("restore", "accepted") not in facts:
        return "repository copy verified; restore unverified"
    return "isolated restore accepted"


def explain_disappearance(before, after, inventory_ok, matching_lifecycle_record):
    """Classify an inventory comparison using a separate lifecycle source."""
    if not inventory_ok:
        return "inventory coverage unverified"
    if not before or after:
        return "disappearance not observed"
    if not matching_lifecycle_record:
        return "absent now; cause unverified"
    return "disappearance has matching lifecycle evidence"


def main():
    identity = ("LAB-DB01", "J17", 2, "SET-B")
    volumes = ("data-volume", "log-volume")
    writers = ("database-writer",)

    def record(step, value):
        return Record(*identity, step, value)

    committed = record("provider", "committed")
    data = record("snapshot-volume", "data-volume")
    logs = record("snapshot-volume", "log-volume")
    writer_ok = record("writer-ok", "database-writer")
    writer_error = record("writer-error", "database-writer")
    repository = record("repository", "verified")
    restore = record("restore", "accepted")
    old_writer = Record("LAB-DB01", "J17", 1, "SET-A", "writer-ok", "database-writer")
    other_host = Record("LAB-DB02", "J17", 2, "SET-B", "snapshot-volume", "log-volume")
    other_set = Record("LAB-DB01", "J17", 2, "SET-C", "repository", "verified")
    complete = [committed, data, logs, writer_ok]

    checks = [
        ("no provider result", review([data, logs], identity, volumes, writers), "commit unverified"),
        ("volume mismatch", review([committed, data, other_host], identity, volumes, writers),
         "volume coverage unverified"),
        ("different attempt", review([committed, data, logs, old_writer], identity, volumes, writers),
         "writer consistency unverified"),
        ("writer conflict", review(complete + [writer_error], identity, volumes, writers),
         "writer consistency unverified"),
        ("other snapshot set", review(complete + [other_set], identity, volumes, writers),
         "snapshot supported; repository copy unverified"),
        ("copy without restore", review(complete + [repository], identity, volumes, writers),
         "repository copy verified; restore unverified"),
        ("isolated acceptance", review(complete + [repository, restore], identity, volumes, writers),
         "isolated restore accepted"),
        ("inventory incomplete", explain_disappearance(True, False, False, False),
         "inventory coverage unverified"),
        ("absence alone", explain_disappearance(True, False, True, False),
         "absent now; cause unverified"),
        ("documented expiry", explain_disappearance(True, False, True, True),
         "disappearance has matching lifecycle evidence"),
    ]

    failures = 0
    for label, result, expected in checks:
        print(f"{label}: {result}")
        if result != expected:
            print(f"  Expected: {expected}")
            failures += 1
    print(f"{len(checks) - failures}/{len(checks)} controls passed.")
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
