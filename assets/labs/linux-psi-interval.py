#!/usr/bin/env python3
"""Compare Linux PSI samples using built-in synthetic cases."""

from dataclasses import dataclass, replace
from typing import Optional, Tuple


@dataclass(frozen=True)
class Sample:
    node: str
    boot: str
    scope: str
    generation: str
    resource: str
    monotonic_us: int
    raw: Optional[str]

    def identity(self):
        return self.node, self.boot, self.scope, self.generation, self.resource


def total(text, state):
    """Read one total. Ignore averages, but reject ambiguous or invalid totals."""
    lines = (line.split() for line in text.splitlines())
    rows = [fields[1:] for fields in lines if fields and fields[0] == state]
    if not rows:
        raise LookupError(state)
    if len(rows) != 1:
        raise ValueError("duplicate state")
    fields = [part[6:] for part in rows[0] if part.startswith("total=")]
    if len(fields) != 1 or not fields[0].isascii() or not fields[0].isdigit():
        raise ValueError("invalid total")
    return int(fields[0])


def compare(before: Sample, after: Sample, state: str) -> Tuple[str, Optional[float]]:
    if before.identity() != after.identity() or not all(before.identity()):
        return "scope changed or unknown", None
    if before.scope == "host" and before.resource == "cpu" and state == "full":
        return "host CPU full unavailable", None
    elapsed = after.monotonic_us - before.monotonic_us
    if elapsed <= 0:
        return "invalid interval", None
    if before.raw is None or after.raw is None:
        return "missing sample", None
    try:
        delta = total(after.raw, state) - total(before.raw, state)
    except LookupError:
        return "missing state", None
    except ValueError:
        return "invalid total field", None
    if delta < 0:
        return "counter decreased", None
    if delta > elapsed:
        return "check interval and sampling skew", None
    return "measured", round(100 * delta / elapsed, 2)


def pressure(some, full=None):
    rows = [f"some avg10=0.00 avg60=0.00 avg300=0.00 total={some}"]
    if full is not None:
        rows.append(f"full avg10=0.00 avg60=0.00 avg300=0.00 total={full}")
    return "\n".join(rows)


def main():
    before = Sample("demo", "boot-1", "/demo.service", "instance-1", "io",
                    10_000_000, pressure(2_000_000, 400_000))
    after = replace(before, monotonic_us=15_000_000, raw=pressure(3_200_000, 650_000))
    host_cpu = replace(before, resource="cpu", scope="host", generation="boot-1")
    cases = [
        ("I/O some", before, after, "some", ("measured", 24.0)),
        ("I/O full", before, after, "full", ("measured", 5.0)),
        ("zero delta", before, replace(after, raw=before.raw), "some", ("measured", 0.0)),
        ("long interval", before, replace(after, monotonic_us=30_000_000), "some", ("measured", 6.0)),
        ("host CPU full", host_cpu, replace(host_cpu, monotonic_us=15_000_000),
         "full", ("host CPU full unavailable", None)),
        ("missing state", before, replace(after, raw=pressure(3_200_000)),
         "full", ("missing state", None)),
        ("missing file", before, replace(after, raw=None), "some", ("missing sample", None)),
        ("new boot", before, replace(after, boot="boot-2"), "some", ("scope changed or unknown", None)),
        ("path reused", before, replace(after, generation="instance-2"),
         "some", ("scope changed or unknown", None)),
        ("counter decline", before, replace(after, raw=pressure(1)), "some", ("counter decreased", None)),
        ("reversed samples", after, before, "some", ("invalid interval", None)),
        ("skew", before, replace(after, raw=pressure(7_100_000)),
         "some", ("check interval and sampling skew", None)),
        ("ambiguous total", before, replace(after, raw="some total=3200000 total=1"),
         "some", ("invalid total field", None)),
    ]
    for label, first, second, state, expected in cases:
        observed = compare(first, second, state)
        if observed != expected:
            raise AssertionError(f"{label}: expected {expected!r}, got {observed!r}")
        result, percent = observed
        print(f"{label}: {result}" if percent is None else f"{label}: {percent:.2f}%")
    print(f"{len(cases)} synthetic controls passed")


if __name__ == "__main__":
    main()
