#!/usr/bin/env python3
"""Compare synthetic Linux timestamps and optionally observe this process's clocks."""

import argparse
import os
from pathlib import Path
import time
from typing import NamedTuple, Optional

NS_PER_SECOND = 1_000_000_000


class Sample(NamedTuple):
    host: str
    boot: str
    clock: str
    ns: int
    offset: Optional[tuple]  # Verified (signed seconds, nonnegative nanoseconds).


def offset_ns(seconds, nanoseconds):
    if not 0 <= nanoseconds < NS_PER_SECOND:
        raise ValueError("offset nanoseconds must be in [0, 1000000000)")
    return seconds * NS_PER_SECOND + nanoseconds


def compare(a, b):
    """Order exact synthetic samples with offsets already bound to active views."""
    if not a.host or not a.boot or (a.host, a.boot) != (b.host, b.boot):
        return "different_or_unknown_boot"
    if a.clock != b.clock or a.clock not in ("monotonic", "boottime"):
        return "different_or_unsupported_clock"
    if a.offset is None or b.offset is None:
        return "unverified_active_offset"
    left = a.ns - offset_ns(*a.offset)
    right = b.ns - offset_ns(*b.offset)
    if left < right:
        return "a_before_b"
    if left > right:
        return "b_before_a"
    return "same_normalized_reading"


def check_fixtures():
    host = Sample("lab-a", "boot-1", "monotonic", 410 * NS_PER_SECOND, (0, 0))
    workload = host._replace(ns=712 * NS_PER_SECOND, offset=(300, 0))
    cases = (
        ("01-aligned-order", host, workload, "a_before_b"),
        ("02-raw-order-reverses", host, workload._replace(ns=708 * NS_PER_SECOND), "b_before_a"),
        ("03-negative-fraction", host, host._replace(ns=409_750_000_000, offset=(-1, 750_000_000)),
         "same_normalized_reading"),
        ("04-mixed-clock", host, workload._replace(clock="boottime"), "different_or_unsupported_clock"),
        ("05-reboot", host, workload._replace(boot="boot-2"), "different_or_unknown_boot"),
        ("06-offset-applies-to-children-only", host, workload._replace(offset=None), "unverified_active_offset"),
        ("07-wall-clock", host._replace(clock="realtime"), workload._replace(clock="realtime"),
         "different_or_unsupported_clock"),
        ("08-second-host", host, workload._replace(host="lab-b"), "different_or_unknown_boot"),
    )
    for label, a, b, expected in cases:
        actual = compare(a, b)
        if actual != expected:
            raise SystemExit(f"{label}: expected {expected}, got {actual}")
        print(f"{label}: {actual}")
    print(f"PASS {len(cases)}/{len(cases)} synthetic time evidence cases")


def observe():
    if not all(hasattr(time, name) for name in ("clock_gettime_ns", "CLOCK_REALTIME",
                                               "CLOCK_MONOTONIC", "CLOCK_BOOTTIME")):
        raise SystemExit("Live check requires Linux clock_gettime_ns and CLOCK_BOOTTIME")
    clocks = ("CLOCK_REALTIME", "CLOCK_MONOTONIC", "CLOCK_BOOTTIME")
    before = {name: time.clock_gettime_ns(getattr(time, name)) for name in clocks}
    time.sleep(0.04)
    after = {name: time.clock_gettime_ns(getattr(time, name)) for name in clocks}
    for name in clocks:
        print(f"{name} delta_ns={after[name] - before[name]}")
    for name in ("CLOCK_MONOTONIC", "CLOCK_BOOTTIME"):
        if after[name] < before[name]:
            raise SystemExit(f"{name} went backwards")
    print("PASS local clock reads and nondecreasing elapsed clocks")

    try:
        first = tuple(os.readlink(f"/proc/self/ns/{name}") for name in ("time", "time_for_children"))
        rows = Path("/proc/self/timens_offsets").read_text(encoding="ascii").splitlines()
        second = tuple(os.readlink(f"/proc/self/ns/{name}") for name in ("time", "time_for_children"))
    except OSError as error:
        print(f"SKIP namespace offset observation: {error.strerror}")
        return
    if first != second or first[0] != first[1]:
        print("SKIP active offset interpretation: active and child namespace views differ or changed")
        return
    print(f"Active and child time views agree: {first[0]}")
    for row in rows:
        kind, seconds, nanoseconds = row.split()
        print(f"{kind} offset_ns={offset_ns(int(seconds), int(nanoseconds))}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--observe", action="store_true", help="read only the current process's Linux clocks")
    args = parser.parse_args()
    check_fixtures()
    if args.observe:
        observe()
