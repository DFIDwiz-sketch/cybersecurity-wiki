#!/usr/bin/env python3
"""Review synthetic CloudTrail record relationships without changing the evidence."""

import json
import sys
from collections import defaultdict
from copy import deepcopy


def record(event_id, *, account="111122223333", request="req-1",
           address=None, addendum=None):
    event = {
        "eventID": event_id,
        "eventSource": "cloudtrail.amazonaws.com",
        "awsRegion": "us-east-1",
        "recipientAccountId": account,
        "requestID": request,
        "eventName": "UpdateTrail",
        "eventTime": "2026-12-14T09:02:00Z",
    }
    if address is not None:
        event["sourceIPAddress"] = address
    if addendum is not None:
        event["addendum"] = addendum
    return event


def correction(event_id="correction-1", *, original="original-1",
               account="111122223333", original_request="req-1",
               address="192.0.2.44"):
    addendum = {
        "reason": "UPDATED_DATA",
        "originalRequestID": original_request,
        "updatedFields": ["sourceIPAddress"],
    }
    if original is not None:
        addendum["originalEventID"] = original
    return record(event_id, account=account, address=address, addendum=addendum)


def scope(event):
    return (event["recipientAccountId"], event["awsRegion"], event["eventSource"])


def review(events):
    """Return decision labels in input order. Keep all inputs intact."""
    by_key = defaultdict(list)
    for index, event in enumerate(events):
        by_key[scope(event) + (event["eventID"],)].append(index)

    decisions = ["review"] * len(events)
    originals = {}
    candidates = defaultdict(list)
    corrections = []
    conflicts = set()
    for key, positions in by_key.items():
        payloads = {json.dumps(events[pos], sort_keys=True) for pos in positions}
        if len(payloads) > 1:
            conflicts.add(key)
            for pos in positions:
                decisions[pos] = "same-id-conflict"
            continue

        first, *duplicates = positions
        for pos in duplicates:
            decisions[pos] = "equivalent-copy"
        event = events[first]
        reason = event.get("addendum", {}).get("reason")
        if reason == "UPDATED_DATA":
            corrections.append(first)
        elif reason == "DELIVERY_DELAY":
            decisions[first] = "check-delivery"
            originals[key] = event
        elif reason == "SERVICE_OUTAGE":
            decisions[first] = "check-coverage"
        elif reason is None:
            decisions[first] = "original"
            originals[key] = event

    visible_original_ids = {key[-1] for key in originals}
    for pos in corrections:
        event = events[pos]
        addendum = event["addendum"]
        original_id = addendum.get("originalEventID")
        if not original_id:
            decisions[pos] = "missing-link"
            continue

        key = scope(event) + (original_id,)
        original = originals.get(key)
        if key in conflicts:
            decisions[pos] = "original-id-conflict"
        elif original is None:
            decisions[pos] = ("scope-mismatch" if original_id in visible_original_ids
                              else "original-pending")
        else:
            prior_id = original.get("requestID")
            claimed_id = addendum.get("originalRequestID")
            if prior_id and claimed_id and prior_id != claimed_id:
                decisions[pos] = "request-mismatch"
            else:
                candidates[key].append(pos)

    for positions in candidates.values():
        for pos in positions:
            decisions[pos] = ("correction-candidate" if len(positions) == 1
                              else "multiple-corrections")
    return decisions


def main():
    original = record("original-1")
    amended = correction()
    replay = dict(reversed(list(original.items())))
    cases = [
        ("original alone", [original], ["original"]),
        ("equivalent JSON copy", [original, replay],
         ["original", "equivalent-copy"]),
        ("equivalent correction copy", [original, amended, deepcopy(amended)],
         ["original", "correction-candidate", "equivalent-copy"]),
        ("correction arrives first", [amended, original],
         ["correction-candidate", "original"]),
        ("missing original event ID", [original, correction(original=None)],
         ["original", "missing-link"]),
        ("original not collected", [amended], ["original-pending"]),
        ("different recipient account", [original, correction(account="444455556666")],
         ["original", "scope-mismatch"]),
        ("different original request", [original, correction(original_request="req-2")],
         ["original", "request-mismatch"]),
        ("competing corrections",
         [original, amended, correction("correction-2", address="192.0.2.45")],
         ["original", "multiple-corrections", "multiple-corrections"]),
        ("same ID with different payload",
         [original, record("original-1", address="192.0.2.44"), amended],
         ["same-id-conflict", "same-id-conflict", "original-id-conflict"]),
        ("delayed event", [record("late", addendum={"reason": "DELIVERY_DELAY"})],
         ["check-delivery"]),
        ("outage indication", [record("gap", addendum={"reason": "SERVICE_OUTAGE"})],
         ["check-coverage"]),
    ]

    passed = 0
    for title, events, expected in cases:
        original_inputs = deepcopy(events)
        actual = review(events)
        if actual != expected or events != original_inputs:
            print(f"FAIL {title}: expected {expected}, got {actual}, "
                  f"preserved inputs: {events == original_inputs}")
        else:
            print(f"PASS {title}: {', '.join(actual)}")
            passed += 1
    print(f"{passed} synthetic cases passed.")
    return 0 if passed == len(cases) else 1


if __name__ == "__main__":
    sys.exit(main())
