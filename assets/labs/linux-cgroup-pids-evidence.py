#!/usr/bin/env python3
"""Compare fictional cgroup v2 PID snapshots. No cgroup access or task creation."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Sample:
    identity: str
    total: int | None
    local: int | None


def delta(before: int | None, after: int | None) -> int | None:
    """Return a usable counter change, leaving gaps and decreases unknown."""
    if before is None or after is None or after < before:
        return None
    return after - before


def compare(before: Sample, after: Sample, *, mode: str) -> str:
    if before.identity != after.identity:
        return "identity changed"
    if mode == "unknown":
        return "counter mode unknown"
    for earlier, later in ((before.total, after.total), (before.local, after.local)):
        if earlier is not None and later is not None and later < earlier:
            return "incomplete interval"

    total = delta(before.total, after.total)
    local = delta(before.local, after.local)
    if mode == "caller-local":
        if total is None:
            return "incomplete interval"
        return "caller rejected; boundary unknown" if total else "no recorded increase"

    if local:
        return "this boundary enforced"
    if total:
        if local == 0:
            return "descendant boundary enforced"
        return "subtree enforced; boundary unknown"
    if total == 0 and local == 0:
        return "no recorded increase"
    return "incomplete interval"


def main() -> None:
    cases = (
        ("unit cap", "hierarchical", (7, 7), (9, 9), "this boundary enforced"),
        ("slice cap", "hierarchical", (11, 4), (12, 5), "this boundary enforced"),
        ("child cap", "hierarchical", (11, 4), (12, 4), "descendant boundary enforced"),
        ("missing local", "hierarchical", (11, None), (12, None), "subtree enforced; boundary unknown"),
        ("quiet", "hierarchical", (5, 2), (5, 2), "no recorded increase"),
        ("sample gap", "hierarchical", (5, None), (5, 2), "incomplete interval"),
        ("counter decrease", "hierarchical", (5, 2), (1, 0), "incomplete interval"),
        ("legacy mode", "caller-local", (5, 5), (6, 6), "caller rejected; boundary unknown"),
        ("unconfirmed mode", "unknown", (5, 5), (6, 6), "counter mode unknown"),
        ("recreated scope", "hierarchical", (0, 0), (1, 1), "identity changed"),
    )
    for name, mode, earlier, later, expected in cases:
        before = Sample("boot-A/instance-A", *earlier)
        identity = "boot-A/instance-B" if name == "recreated scope" else before.identity
        after = Sample(identity, *later)
        result = compare(before, after, mode=mode)
        if result != expected:
            raise SystemExit(f"FAIL {name}: got {result!r}, expected {expected!r}")
        print(f"PASS {name}: {result}")


if __name__ == "__main__":
    main()
