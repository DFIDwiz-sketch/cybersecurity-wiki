"""Classify synthetic DNS observations for direct SMTP routing, offline."""

import json
import sys
from pathlib import Path


def address_result(states, prefix):
    if "address" in states:
        return f"{prefix}-candidate"
    if "temporary-error" in states:
        return f"{prefix}-lookup-temporary"
    if not states or "unobserved" in states:
        return f"{prefix}-address-unknown"
    return f"{prefix}-no-usable-address"


def classify(case):
    if case.get("via_relay"):
        return "relay-route-check-next-hop"
    rcode = case["mx_rcode"]
    if rcode == "NXDOMAIN":
        return "domain-not-found"
    if rcode in {"SERVFAIL", "timeout"}:
        return "mx-lookup-temporary"
    if rcode != "NOERROR":
        return "mx-outcome-undetermined"

    records = case["mx_records"]
    if records == [[0, "."]]:
        return "null-mx"
    if any(exchange == "." for _, exchange in records):
        return "invalid-root-exchange"
    if records:
        states = [
            case["addresses"].get(exchange, "unobserved")
            for _, exchange in records
        ]
        return address_result(states, "explicit")
    return address_result(
        [case["addresses"].get(case["recipient_domain"], "unobserved")],
        "implicit",
    )


def main():
    fixtures = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).with_name("mx-cases.json")
    cases = json.loads(fixtures.read_text(encoding="utf-8"))
    if not cases:
        print("No cases to evaluate", file=sys.stderr)
        return 1
    failures = 0
    for case in cases:
        actual = classify(case)
        print(f'{case["id"]}: {actual}')
        if actual != case["expected"]:
            failures += 1
            print(f'  expected {case["expected"]}; got {actual}', file=sys.stderr)
    return int(failures > 0)


if __name__ == "__main__":
    sys.exit(main())
