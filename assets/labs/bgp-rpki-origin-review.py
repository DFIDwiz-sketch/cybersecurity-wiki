#!/usr/bin/env python3
"""Offline route-origin matching with fictional, prevalidated VRP rows."""

from ipaddress import ip_network


def validate_origin(route, origin, vrps):
    """Classify a route with a known, nonzero origin against a VRP snapshot."""
    covered = False
    for prefix, max_length, authorized_origin in vrps:
        if route.version != prefix.version or not route.subnet_of(prefix):
            continue
        covered = True
        if route.prefixlen <= max_length and origin == authorized_origin:
            return "Valid"
    return "Invalid" if covered else "NotFound"


def main():
    aggregate = (ip_network("192.0.2.0/24"), 24, 64496)
    specific = (ip_network("192.0.2.128/25"), 25, 64496)
    second_origin = (ip_network("192.0.2.0/24"), 24, 64497)
    ipv6 = (ip_network("2001:db8:10::/48"), 52, 64496)
    before = (aggregate, ipv6)
    after = (*before, specific)

    cases = [
        ("exact", "192.0.2.0/24", 64496, before, "Valid"),
        ("wrong-origin", "192.0.2.0/24", 64497, before, "Invalid"),
        ("before-change", "192.0.2.128/25", 64496, before, "Invalid"),
        ("after-change", "192.0.2.128/25", 64496, after, "Valid"),
        ("outside", "198.51.100.0/24", 64496, after, "NotFound"),
        ("multiple-origins", "192.0.2.0/24", 64497,
         (*after, second_origin), "Valid"),
        ("specific-cannot-cover-aggregate", "192.0.2.0/24", 64496,
         (specific,), "NotFound"),
        ("ipv6-at-limit", "2001:db8:10:1000::/52", 64496, before, "Valid"),
        ("ipv6-over-limit", "2001:db8:10:1800::/53", 64496, before, "Invalid"),
    ]

    failures = 0
    for name, prefix, asn, snapshot, expected in cases:
        actual = validate_origin(ip_network(prefix), asn, snapshot)
        if actual == expected:
            print(f"PASS {name}: {actual}")
        else:
            print(f"FAIL {name}: expected {expected}, got {actual}")
            failures += 1
    return int(failures > 0)


if __name__ == "__main__":
    raise SystemExit(main())
