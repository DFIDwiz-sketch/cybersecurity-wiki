#!/usr/bin/env python3
"""Compare selected destination-ordering rules with fictional address pairs."""

from dataclasses import dataclass
from ipaddress import IPv6Address, IPv6Network


@dataclass(frozen=True)
class Pair:
    name: str
    source: str
    destination: str
    usable: bool = True


KNOWN_LOCAL = ("fd42:1111:1111::/48", "fd42:2222:2222::/48")
GUA = Pair("gua", "2001:db8:11::7", "2001:db8:22::20")
ULA = Pair("ula", "fd42:1111:1111::7", "fd42:2222:2222::20")
OTHER_ULA = Pair("other-ula", ULA.source, "fd42:3333:3333::20")
IPV4 = Pair("ipv4", "::ffff:192.0.2.7", "::ffff:198.51.100.20")


def policy(updated, known_local):
    rows = [
        ("::/0", 40, 1),
        ("::ffff:0:0/96", 20 if updated else 35, 4),
        ("fc00::/7", 30 if updated else 3, 13),
    ]
    if updated:
        rows.extend((prefix, 45, 14) for prefix in known_local)
    return [(IPv6Network(prefix), precedence, label) for prefix, precedence, label in rows]


def lookup(address, rows):
    ip = IPv6Address(address)
    _, precedence, label = max(
        (row for row in rows if ip in row[0]),
        key=lambda row: row[0].prefixlen,
    )
    return precedence, label


def ordered(pairs, updated, known_local=KNOWN_LOCAL):
    rows = policy(updated, known_local)

    def preference(pair):
        _, source_label = lookup(pair.source, rows)
        precedence, destination_label = lookup(pair.destination, rows)
        # Model only destination rules 1, 5 and 6. Other factors are held equal.
        return pair.usable, source_label == destination_label, precedence

    return tuple(pair.name for pair in sorted(pairs, key=preference, reverse=True))


def main():
    cases = (
        ("2012 defaults", (ULA, GUA, IPV4), False, (), ("gua", "ipv4", "ula")),
        ("known-local pair", (ULA, GUA, IPV4), True, KNOWN_LOCAL, ("ula", "gua", "ipv4")),
        ("ordinary ULA pair", (ULA, GUA, IPV4), True, (), ("gua", "ula", "ipv4")),
        ("unfamiliar destination", (GUA, OTHER_ULA, IPV4), True, KNOWN_LOCAL,
         ("gua", "ipv4", "other-ula")),
        ("only IPv4 matches", (OTHER_ULA, IPV4), True, KNOWN_LOCAL, ("ipv4", "other-ula")),
        ("destination entry withdrawn", (ULA, IPV4), True, KNOWN_LOCAL[:1], ("ipv4", "ula")),
        ("known-local route unavailable", (Pair("ula", ULA.source, ULA.destination, False), GUA),
         True, KNOWN_LOCAL, ("gua", "ula")),
        ("equal score preserves input order", (Pair("second-gua", GUA.source, "2001:db8:22::21"), GUA),
         True, KNOWN_LOCAL, ("second-gua", "gua")),
    )
    for name, pairs, updated, known_local, expected in cases:
        result = ordered(pairs, updated, known_local)
        if result != expected:
            raise SystemExit(f"{name}: expected {expected}, got {result}")
        print(f"{name}: {' > '.join(result)}")
    print(f"{len(cases)} checks passed")


if __name__ == "__main__":
    main()
