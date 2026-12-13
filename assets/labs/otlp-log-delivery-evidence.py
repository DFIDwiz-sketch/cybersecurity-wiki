#!/usr/bin/env python3
"""Review synthetic OTLP/HTTP JSON log export responses without network access."""

import json

RETRYABLE_HTTP = {429, 502, 503, 504}
UNVERIFIED = ("unverified-response", None)


def classify(status, body, sent_count):
    """Return the observed hop's outcome and accepted count, if supported."""
    if status is None:
        return "no-acknowledgement", None
    if status in RETRYABLE_HTTP:
        return "retryable-http-error", None
    if 400 <= status < 600:
        return "non-retryable-http-error", None
    if status != 200:
        return UNVERIFIED

    try:
        decoded = json.loads(body)
    except (json.JSONDecodeError, TypeError):
        return UNVERIFIED
    # Limit this exercise to the expected JSON response shape.
    if not isinstance(decoded, dict) or decoded.keys() - {"partialSuccess"}:
        return UNVERIFIED
    partial = decoded.get("partialSuccess", {})
    if not isinstance(partial, dict) or partial.keys() - {
        "rejectedLogRecords", "errorMessage"
    }:
        return UNVERIFIED

    rejected = partial.get("rejectedLogRecords", 0)
    warning = partial.get("errorMessage", "")
    if isinstance(rejected, str) and rejected.isascii() and rejected.isdecimal():
        if len(rejected) > 19:  # Enough digits for an int64.
            return UNVERIFIED
        rejected = int(rejected)
    if (type(rejected) is not int or not 0 <= rejected <= min(sent_count, (1 << 63) - 1)
            or not isinstance(warning, str)):
        return UNVERIFIED
    if rejected:
        return "rejected-records", sent_count - rejected
    if warning:
        return "accepted-with-warning", sent_count
    return "accepted", sent_count


def main():
    cases = [
        ("full acceptance", 200, '{}', ("accepted", 100)),
        ("empty partial message", 200, '{"partialSuccess":{}}', ("accepted", 100)),
        ("three rejected", 200,
         '{"partialSuccess":{"rejectedLogRecords":"3","errorMessage":"Lab validation rejected 3 records"}}',
         ("rejected-records", 97)),
        ("warning only", 200,
         '{"partialSuccess":{"rejectedLogRecords":"0","errorMessage":"Lab warning"}}',
         ("accepted-with-warning", 100)),
        ("rate limit", 429, "synthetic error", ("retryable-http-error", None)),
        ("unavailable", 503, "synthetic error", ("retryable-http-error", None)),
        ("invalid request", 400, "synthetic error", ("non-retryable-http-error", None)),
        ("other HTTP error", 500, "synthetic error", ("non-retryable-http-error", None)),
        ("response lost", None, None, ("no-acknowledgement", None)),
        ("HTTP 200 proxy HTML", 200, "<html>Lab proxy page</html>", UNVERIFIED),
        ("invalid rejected count", 200, '{"partialSuccess":{"rejectedLogRecords":"101"}}',
         UNVERIFIED),
        ("numeric JSON count", 200, '{"partialSuccess":{"rejectedLogRecords":2}}',
         ("rejected-records", 98)),
    ]
    passed = 0
    for name, status, body, expected in cases:
        result = classify(status, body, sent_count=100)
        if result == expected:
            print(f"PASS {name}: {result}")
            passed += 1
        else:
            print(f"FAIL {name}: got {result}, expected {expected}")
    print(f"{passed} synthetic cases passed.")
    return 0 if passed == len(cases) else 1


if __name__ == "__main__":
    raise SystemExit(main())
