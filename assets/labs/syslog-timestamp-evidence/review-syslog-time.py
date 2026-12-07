#!/usr/bin/env python3
"""Offline examples for already-extracted RFC 5424 time fields."""
import re
from datetime import datetime, timedelta, timezone


TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]"
    r"(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)


def utc(value):
    if not TIMESTAMP.fullmatch(value):
        raise ValueError("timestamp outside the demonstrated syntax")
    if value.endswith("-00:00"):
        raise ValueError("unknown-local-offset form is outside this exercise")
    iso = value[:-1] + "+00:00" if value.endswith("Z") else value
    return datetime.fromisoformat(iso).astimezone(timezone.utc)


def review(source, received, tz_known=None, synced=None, accuracy_us=None):
    collector_clock = utc(received)
    if source == "-":
        return "source-missing", None, None
    try:
        source_clock = utc(source)
    except (ValueError, OverflowError):
        return "timestamp-invalid-or-unsupported", None, None

    difference = collector_clock - source_clock
    delta_us = difference // timedelta(microseconds=1)
    if synced == 0 and accuracy_us is not None:
        return "quality-inconsistent", delta_us, None
    if tz_known == 0 or synced == 0:
        return "quality-warning", delta_us, None
    if (tz_known, synced) != (1, 1) or accuracy_us is None:
        return "no-numeric-bound", delta_us, None

    claimed_error = timedelta(microseconds=accuracy_us)
    return "reported-clock-bound", delta_us, (source_clock - claimed_error, source_clock + claimed_error)


def relation(first, second):
    if first[1] < second[0]:
        return "first-clock-interval-before-second"
    return "first-before-second-not-established"


def main():
    received = "2026-12-07T23:20:00.400000Z"
    nominal = "2026-12-08T08:20:00.120000+09:00"
    cases = [
        ("offset", nominal, (1, 1, 50_000), ("reported-clock-bound", 280_000)),
        ("nil", "-", (), ("source-missing", None)),
        ("legacy-header", "Dec  8 08:20:00", (), ("timestamp-invalid-or-unsupported", None)),
        ("too-many-fraction-digits", "2026-12-07T23:20:00.1200000Z", (),
         ("timestamp-invalid-or-unsupported", None)),
        ("unsynced", nominal, (1, 0), ("quality-warning", 280_000)),
        ("contradictory-quality", nominal, (1, 0, 50_000), ("quality-inconsistent", 280_000)),
        ("no-accuracy", nominal, (1, 1), ("no-numeric-bound", 280_000)),
        ("negative-delta", "2026-12-07T23:20:00.550000Z", (), ("no-numeric-bound", -150_000)),
    ]
    for label, source, quality, expected in cases:
        state, delta_us, _ = review(source, received, *quality)
        if (state, delta_us) != expected:
            raise SystemExit(f"{label}: expected {expected}; got {(state, delta_us)}")
        print(f"{label}: {state}, collector_minus_reported_us={delta_us}")

    _, _, first = review(nominal, received, 1, 1, 50_000)
    assert first == (utc("2026-12-07T23:20:00.070000Z"), utc("2026-12-07T23:20:00.170000Z"))
    for label, second_time, expected in [
        ("overlapping", "2026-12-07T23:20:00.140000Z", "first-before-second-not-established"),
        ("disjoint", "2026-12-07T23:20:00.240000Z", "first-clock-interval-before-second"),
    ]:
        _, _, second = review(second_time, received, 1, 1, 50_000)
        outcome = relation(first, second)
        if outcome != expected:
            raise SystemExit(f"{label}: expected {expected}; got {outcome}")
        print(f"{label}: {outcome}")


if __name__ == "__main__":
    main()
