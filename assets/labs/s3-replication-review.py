#!/usr/bin/env python3
"""Review fictional S3 replication evidence. No AWS connectivity."""

from dataclasses import dataclass, replace


@dataclass(frozen=True)
class Observation:
    owner: str
    bucket: str
    key: str
    version: str
    head: str
    replication: str = ""


SOURCE = Observation("acct-source", "source", "restore/report.bin", "v2", "ok", "COMPLETED")
WEST = replace(SOURCE, owner="acct-west", bucket="west", replication="REPLICA")
EAST = replace(SOURCE, owner="acct-east", bucket="east", replication="REPLICA")
TARGETS = ((WEST.owner, WEST.bucket), (EAST.owner, EAST.bucket))


def review(source, proof):
    if source.replication == "PENDING":
        return "replication-pending"
    if source.replication == "FAILED":
        return "replication-failed-inspect-rule"
    if source.replication != "COMPLETED":
        return "status-unknown"

    for owner, bucket in TARGETS:
        candidates = [r for r in proof
                      if (r.owner, r.bucket, r.key, r.version) ==
                      (owner, bucket, source.key, source.version)]
        if not candidates:
            return "target-version-unobserved"
        if not any(r.head == "ok" and r.replication == "REPLICA" for r in candidates):
            return "target-replica-unconfirmed"
    return "exact-replica-metadata-at-all-targets"


def main():
    cases = [
        ("R01", SOURCE, [WEST, EAST], "exact-replica-metadata-at-all-targets"),
        ("R02", replace(SOURCE, replication="PENDING"), [WEST], "replication-pending"),
        ("R03", replace(SOURCE, replication="FAILED"), [WEST],
         "replication-failed-inspect-rule"),
        ("R04", SOURCE, [WEST, replace(EAST, version="v1")], "target-version-unobserved"),
        ("R05", SOURCE, [WEST, replace(EAST, head="denied", replication="")],
         "target-replica-unconfirmed"),
        ("R06", replace(SOURCE, replication=""), [WEST, EAST], "status-unknown"),
        ("R07", SOURCE, [WEST, replace(EAST, owner="acct-other")],
         "target-version-unobserved"),
        ("R08", SOURCE, [WEST, replace(EAST, replication="PENDING")],
         "target-replica-unconfirmed"),
    ]
    for label, source, proof, expected in cases:
        found = review(source, proof)
        if found != expected:
            raise SystemExit(f"{label}: expected {expected}, got {found}")
        print(f"{label}: {found}")
    print(f"Passed {len(cases)} fictional observations.")


if __name__ == "__main__":
    main()
