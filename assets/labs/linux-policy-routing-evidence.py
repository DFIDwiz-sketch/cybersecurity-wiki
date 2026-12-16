#!/usr/bin/env python3
"""Model selected IPv4 routing decisions from fixed offline evidence."""
from ipaddress import IPv4Address, IPv4Network
from typing import NamedTuple


class Route(NamedTuple):
    prefix: IPv4Network
    metric: int
    kind: str
    gateway: str


def route(prefix, gateway="", metric=0, kind="unicast"):
    return Route(IPv4Network(prefix), metric, kind, gateway)


TABLES = {
    "main": (
        route("0.0.0.0/0", "192.0.2.1"),
        route("203.0.113.0/24", "192.0.2.1", 2),
        route("203.0.113.128/25", "192.0.2.2", 200),
        route("203.0.113.128/25", "192.0.2.3", 400),
    ),
    "100": (route("0.0.0.0/0", "198.51.100.1"),),
    "200": (
        route("0.0.0.0/0", "198.51.100.2"),
        route("203.0.113.0/24", kind="throw"),
        route("203.0.113.160/28", kind="blackhole"),
    ),
}


def table_order(source, mark):
    # The fixture omits local destinations and matches mark 0x2a exactly.
    if mark == 0x2a:
        yield "200"
    if source == "198.51.100.10":
        yield "100"
    yield "main"


def lookup(target, source="192.0.2.10", mark=0):
    address = IPv4Address(target)
    visited = []
    for table in table_order(source, mark):
        visited.append(table)
        best = min(
            (entry for entry in TABLES[table] if address in entry.prefix),
            key=lambda entry: (-entry.prefix.prefixlen, entry.metric),
            default=None,
        )
        if best is None or best.kind == "throw":
            continue
        return tuple(visited), str(best.prefix), best.kind, best.gateway
    return tuple(visited), "", "no route", ""


def main():
    # These are fictional requests and expected decisions, not captured packets.
    trials = (
        ("wider prefix", ("203.0.113.20",), (("main",), "203.0.113.0/24", "unicast", "192.0.2.1")),
        ("longer prefix despite higher metric", ("203.0.113.150",), (("main",), "203.0.113.128/25", "unicast", "192.0.2.2")),
        ("same prefix uses lower metric", ("203.0.113.151",), (("main",), "203.0.113.128/25", "unicast", "192.0.2.2")),
        ("main default", ("10.50.0.1",), (("main",), "0.0.0.0/0", "unicast", "192.0.2.1")),
        ("source rule selects table 100 default", ("203.0.113.150", "198.51.100.10"), (("100",), "0.0.0.0/0", "unicast", "198.51.100.1")),
        ("mark rule before source rule", ("10.50.0.1", "198.51.100.10", 0x2a), (("200",), "0.0.0.0/0", "unicast", "198.51.100.2")),
        ("throw falls through to source rule", ("203.0.113.150", "198.51.100.10", 0x2a), (("200", "100"), "0.0.0.0/0", "unicast", "198.51.100.1")),
        ("throw falls through to main", ("203.0.113.150", "192.0.2.10", 0x2a), (("200", "main"), "203.0.113.128/25", "unicast", "192.0.2.2")),
        ("blackhole terminates the marked lookup", ("203.0.113.164", "198.51.100.10", 0x2a), (("200",), "203.0.113.160/28", "blackhole", "")),
        ("the same destination is routable without the mark", ("203.0.113.164", "198.51.100.10"), (("100",), "0.0.0.0/0", "unicast", "198.51.100.1")),
    )
    for index, (label, selectors, expected) in enumerate(trials, 1):
        result = lookup(*selectors)
        if result != expected:
            raise SystemExit(f"{index}. {label}: expected {expected!r}; got {result!r}")
        tables, prefix, kind, gateway = result
        print(f"{index:2}. {label}: {' > '.join(tables)}; {prefix}; {kind} {gateway}".rstrip())
    print(f"{len(trials)}/{len(trials)} offline decisions matched.")


if __name__ == "__main__":
    main()
