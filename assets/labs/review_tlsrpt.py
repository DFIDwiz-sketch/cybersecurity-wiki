#!/usr/bin/env python3
"""Review synthetic TLS-RPT reports. No network or message ingestion."""
from collections import defaultdict
from copy import deepcopy
import json


def unwrap(records):
    by_key = defaultdict(set)
    for source, report in records:
        period = report["date-range"]
        key = (source, report["report-id"],
               period["start-datetime"], period["end-datetime"])
        by_key[key].add(json.dumps(report, sort_keys=True, separators=(",", ":")))
    valid, conflicts = {}, set()
    for key, versions in by_key.items():
        if len(versions) == 1:
            valid[key] = json.loads(next(iter(versions)))
        else:
            conflicts.add(key)
    return valid, conflicts


def summarize(records):
    valid, conflicts = unwrap(records)
    totals = []
    for key, report in sorted(valid.items()):
        for row in report["policies"]:
            policy = row["policy"]
            summary = row["summary"]
            success = summary["total-successful-session-count"]
            failure = summary["total-failure-session-count"]
            details = sum(d["failed-session-count"]
                          for d in row.get("failure-details", []))
            coverage = "empty-summary" if not success + failure else "measured"
            rate = None if coverage == "empty-summary" else failure / (success + failure)
            totals.append((key[0], key[1], policy["policy-type"],
                           success, failure, details, rate))
    return totals, conflicts


def report(number, success, failure, detail, kind="sts", day="02"):
    # Minimal synthetic schema subset; source is supplied separately.
    return {
        "report-id": number,
        "date-range": {
            "start-datetime": f"2026-10-{day}T00:00:00Z",
            "end-datetime": f"2026-10-{day}T23:59:59Z",
        },
        "policies": [{
            "policy": {"policy-domain": "receiver.example", "policy-type": kind},
            "summary": {"total-successful-session-count": success,
                        "total-failure-session-count": failure},
            "failure-details": [{"result-type": "certificate-expired",
                                 "failed-session-count": detail}] if detail else [],
        }],
    }


def check(label, condition):
    if not condition:
        raise SystemExit(f"Failed: {label}")
    print(label)


def main():
    first = report("r-1", 90, 10, 6)
    conflicting = report("r-2", 17, 3, 3)
    records = [
        ("sender-a", first),
        ("sender-a", deepcopy(first)),
        ("sender-b", report("r-1", 100, 0, 0)),
        ("sender-a", conflicting),
        ("sender-a", report("r-2", 18, 2, 2)),
        ("sender-a", report("r-3", 3, 1, 1, kind="no-policy-found")),
        ("sender-a", report("r-4", 0, 0, 0)),
        ("sender-a", report("r-1", 80, 20, 20, day="03")),
    ]
    rows, conflicts = summarize(records)
    check("duplicate collapsed", sum(r[:2] == ("sender-a", "r-1") for r in rows) == 2)
    check("distinct reporter preserved", ("sender-b", "r-1", "sts", 100, 0, 0, 0) in rows)
    check("conflict held for review", len(conflicts) == 1
          and next(iter(conflicts))[1] == "r-2" and not any(r[1] == "r-2" for r in rows))
    check("summary determines rate", ("sender-a", "r-1", "sts", 90, 10, 6, 0.1) in rows)
    check("policy type retained", any(r[2] == "no-policy-found" for r in rows))
    check("zero denominator remains unknown", any(r[1] == "r-4" and r[-1] is None for r in rows))
    check("different window preserved", ("sender-a", "r-1", "sts", 80, 20, 20, 0.2) in rows)
    print("7 controls passed.")


if __name__ == "__main__":
    main()
