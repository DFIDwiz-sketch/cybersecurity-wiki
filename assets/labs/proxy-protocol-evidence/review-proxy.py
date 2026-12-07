#!/usr/bin/env python3
"""Review normalized synthetic observations. This tool does not open sockets."""

import argparse
import csv
from ipaddress import ip_address, ip_network
from pathlib import Path

FIELDS = {"case", "tcp_peer", "header", "announced_source", "edge_observations"}
ADDRESS_HEADERS = {"v1 TCP4", "v2 PROXY"}
NO_ADDRESS_HEADERS = {"v2 LOCAL", "v1 UNKNOWN"}


def endpoint(value):
    """Read an IP:port pair. IPv6 must be bracketed."""
    host, separator, port = value.rpartition(":")
    if not separator or not port.isascii() or not port.isdecimal():
        raise ValueError(f"invalid endpoint {value!r}")
    address = ip_address(host.removeprefix("[").removesuffix("]"))
    if host != (f"[{address}]" if address.version == 6 else str(address)):
        raise ValueError(f"expected canonical endpoint, got {value!r}")
    number = int(port)
    if not 0 <= number <= 65535:
        raise ValueError(f"invalid port {port!r}")
    return address, number


def verdict(row, trusted_network):
    peer = ip_address(row["tcp_peer"])
    header = row["header"]
    if peer not in trusted_network:
        return "unapproved-peer"
    if header in NO_ADDRESS_HEADERS:
        return "no-forwarded-address"
    if header not in ADDRESS_HEADERS or not row["announced_source"]:
        return "prefix-needs-review"
    announced = endpoint(row["announced_source"])
    if header == "v1 TCP4" and announced[0].version != 4:
        raise ValueError("a v1 TCP4 observation requires an IPv4 source")
    edges = [endpoint(item) for item in row["edge_observations"].split("|") if item]
    if not edges:
        return "edge-missing"
    if len(edges) > 1:
        return "edge-ambiguous"
    return "corroborated" if announced == edges[0] else "edge-mismatch"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_path", type=Path)
    parser.add_argument("--approved-network", required=True, type=ip_network)
    args = parser.parse_args()
    try:
        with args.csv_path.open(encoding="utf-8", newline="") as source:
            reader = csv.DictReader(source)
            if reader.fieldnames is None or len(reader.fieldnames) != len(FIELDS) or set(reader.fieldnames) != FIELDS:
                raise ValueError("unexpected CSV columns")
            for row in reader:
                if None in row or None in row.values() or not row["case"]:
                    raise ValueError(f"unexpected CSV row at line {reader.line_num}")
                print(f'{row["case"]}: {verdict(row, args.approved_network)}')
    except (OSError, ValueError) as exc:
        parser.exit(2, f"review failed: {exc}\n")


if __name__ == "__main__":
    main()
