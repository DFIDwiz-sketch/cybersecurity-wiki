#!/usr/bin/env python3
"""Compare synthetic DKIM key observations on a virtual clock.

This exercise models a fixed DNS timeline. It performs no DNS queries,
reads no mail, and does no cryptographic verification.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Observation:
    second: int
    resolver: str
    selector: str
    expected: tuple[str, str]


def authority(selector: str, second: int) -> str:
    if selector == "b2":
        return "NXDOMAIN" if second < 30 else "key B"
    if selector == "a1":
        return "key A" if second < 180 else "NODATA"
    if selector == "retired":
        return "empty p="
    raise ValueError(f"unknown selector {selector}")


def lookup(row: Observation) -> tuple[str, str]:
    if row.resolver == "A" and row.selector == "b2" and row.second < 90:
        # A observed NXDOMAIN at 00:00 with a 90-second negative TTL.
        return "NXDOMAIN", "cache"
    if row.resolver == "B" and row.selector == "a1" and 160 <= row.second < 280:
        # B observed key A at 02:40 with a 120-second positive TTL.
        return "key A", "cache"
    if row.resolver == "C":
        return "timeout", "no reply"
    return authority(row.selector, row.second), "authority"


def main() -> None:
    checks = (
        Observation(0, "A", "b2", ("NXDOMAIN", "cache")),
        Observation(30, "auth", "b2", ("key B", "authority")),
        Observation(60, "A", "b2", ("NXDOMAIN", "cache")),
        Observation(60, "B", "b2", ("key B", "authority")),
        Observation(90, "A", "b2", ("key B", "authority")),
        Observation(181, "auth", "a1", ("NODATA", "authority")),
        Observation(181, "B", "a1", ("key A", "cache")),
        Observation(280, "B", "a1", ("NODATA", "authority")),
        Observation(281, "B", "retired", ("empty p=", "authority")),
        Observation(281, "C", "b2", ("timeout", "no reply")),
    )
    for row in checks:
        observed = lookup(row)
        minutes, seconds = divmod(row.second, 60)
        label = f"{minutes:02}:{seconds:02} {row.resolver:4} {row.selector:7}"
        if observed != row.expected:
            raise SystemExit(f"{label} expected {row.expected}, got {observed}")
        print(f"{label} {observed[0]:9} via {observed[1]}")
    print(f"{len(checks)} synthetic observations matched")


if __name__ == "__main__":
    main()
