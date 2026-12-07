#!/usr/bin/env python3
"""Compare synthetic cgroup v2 CPU snapshots without modifying the system."""

from dataclasses import dataclass, replace
from typing import Optional


@dataclass(frozen=True)
class Snapshot:
    instance: str
    time_us: int
    usage_us: int
    periods: Optional[int]
    throttled: Optional[int]
    ancestor_throttled: Optional[int]
    pressure_some_us: Optional[int]


def review(before, after):
    if before.instance != after.instance or after.time_us <= before.time_us:
        return "invalid-window", None, None
    fields = ("usage_us", "periods", "throttled", "ancestor_throttled", "pressure_some_us")
    delta = {}
    for name in fields:
        old, new = getattr(before, name), getattr(after, name)
        if old is None or new is None:
            delta[name] = None
        elif new < old:
            return "counter-reset", None, None
        else:
            delta[name] = new - old
    elapsed = after.time_us - before.time_us
    cores = delta["usage_us"] / elapsed
    pressure = delta["pressure_some_us"]
    percent = None if pressure is None else pressure * 100 / elapsed
    local, ancestor = delta["throttled"], delta["ancestor_throttled"]
    if local is None or ancestor is None or pressure is None:
        result = "incomplete-coverage"
    elif local and ancestor:
        result = "local-and-ancestor"
    elif local:
        result = "local-throttle"
    elif ancestor:
        result = "ancestor-throttle-candidate"
    elif pressure:
        result = "pressure-without-observed-throttle"
    else:
        result = "no-observed-cpu-stall"
    return result, cores, percent


def main():
    old = Snapshot("host-a:boot-a:unit-1", 0, 500_000, 100, 20, 10, 60_000)
    baseline = replace(old, time_us=2_000_000, usage_us=1_500_000, periods=120)
    cases = [
        ("quiet", old, baseline, "no-observed-cpu-stall"),
        ("local", old, replace(baseline, throttled=32, pressure_some_us=460_000), "local-throttle"),
        ("ancestor", old, replace(baseline, ancestor_throttled=23), "ancestor-throttle-candidate"),
        ("both", old, replace(baseline, throttled=21, ancestor_throttled=11), "local-and-ancestor"),
        ("contention", old, replace(baseline, pressure_some_us=260_000), "pressure-without-observed-throttle"),
        ("missing-controller", old, replace(baseline, throttled=None), "incomplete-coverage"),
        ("reset", old, replace(baseline, throttled=2), "counter-reset"),
        ("recreated", old, replace(baseline, instance="host-a:boot-a:unit-2"), "invalid-window"),
    ]
    for name, before, after, expected in cases:
        result, cores, pressure = review(before, after)
        if result != expected:
            raise SystemExit(f"{name}: expected {expected}, got {result}")
        detail = "" if cores is None else f" | mean cores={cores:.2f}"
        if pressure is not None:
            detail += f" | PSI some={pressure:.1f}%"
        print(f"{name}: {result}{detail}")
    assert review(old, replace(baseline, pressure_some_us=460_000)) == (
        "pressure-without-observed-throttle", 0.5, 20.0
    )


if __name__ == "__main__":
    main()
