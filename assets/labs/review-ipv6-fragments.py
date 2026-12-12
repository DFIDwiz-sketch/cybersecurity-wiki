#!/usr/bin/env python3
"""Review byte ranges in fictional, pre-grouped IPv6 fragment observations."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Fragment:
    offset_units: int
    more: bool
    declared_bytes: int
    captured_bytes: int

    @property
    def start(self):
        return self.offset_units * 8

    @property
    def end(self):
        return self.start + self.declared_bytes

    @property
    def atomic(self):
        return self.offset_units == 0 and not self.more


def assess(fragments):
    """Classify observation coverage without reconstructing any packet."""
    regular = [f for f in fragments if not f.atomic]
    atomic_count = len(fragments) - len(regular)
    if not regular:
        return ("atomic only" if atomic_count else "no records", atomic_count)
    if any(f.declared_bytes <= 0 or (f.more and f.declared_bytes % 8) for f in regular):
        return "length requires review", atomic_count

    tails = [f for f in regular if not f.more]
    if len(tails) != 1:
        return ("last range unobserved" if not tails else "multiple last records"), atomic_count
    tail_end = tails[0].end
    covered_end = 0
    for fragment in sorted(regular, key=lambda f: f.start):
        if fragment.start < covered_end:
            return "overlap or duplicate observation", atomic_count
        if fragment.end > tail_end or (fragment.more and fragment.end == tail_end):
            return "last range inconsistent", atomic_count
        if fragment.start > covered_end:
            return f"gap [{covered_end}, {fragment.start})", atomic_count
        covered_end = fragment.end

    if any(f.captured_bytes < f.declared_bytes for f in regular):
        return "declared coverage; captured bytes truncated", atomic_count
    return f"full captured range [0, {tail_end})", atomic_count


def main():
    first = Fragment(0, True, 1200, 1200)
    middle = Fragment(150, True, 1200, 1200)
    tail = Fragment(300, False, 200, 200)
    atomic = Fragment(0, False, 48, 48)
    short_capture = Fragment(150, True, 1200, 80)
    unusual_length = Fragment(150, True, 1199, 1199)
    late_range = Fragment(330, True, 8, 8)
    checks = [
        ("out of order", [tail, first, middle], ("full captured range [0, 2600)", 0)),
        ("missing middle", [first, tail], ("gap [1200, 2400)", 0)),
        ("missing first", [middle, tail], ("gap [0, 1200)", 0)),
        ("missing last", [first, middle], ("last range unobserved", 0)),
        ("snaplen cut", [first, short_capture, tail],
         ("declared coverage; captured bytes truncated", 0)),
        ("duplicate observation", [first, first, middle, tail],
         ("overlap or duplicate observation", 0)),
        ("atomic only", [atomic], ("atomic only", 1)),
        ("atomic isolated", [first, atomic, tail], ("gap [1200, 2400)", 1)),
        ("non-final length", [first, unusual_length, tail], ("length requires review", 0)),
        ("range past tail", [first, middle, tail, late_range], ("last range inconsistent", 0)),
    ]

    failures = 0
    for name, observations, expected in checks:
        actual = assess(observations)
        coverage, atomic_count = actual
        print(f"{name}: {coverage}; atomic={atomic_count}")
        if actual != expected:
            print(f"  Expected: {expected}")
            failures += 1
    print(f"{len(checks) - failures}/{len(checks)} controls passed.")
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
