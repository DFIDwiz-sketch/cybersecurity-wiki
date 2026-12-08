#!/usr/bin/env python3
"""Offline model of RFC 4592 matching for one synthetic, unsigned DNS zone."""

from typing import NamedTuple

ZONE = "lab.example."
RECORDS = {
    ZONE: {"SOA": ("fixture-apex",)},
    "*.lab.example.": {"A": ("192.0.2.20",)},
    "api.lab.example.": {"A": ("192.0.2.50",)},
    "health.branch.lab.example.": {"A": ("192.0.2.51",)},
    "*.svc.lab.example.": {"CNAME": ("api.lab.example.",)},
}


def ancestors(name):
    """Yield absolute names from deepest to shallowest, excluding the root."""
    labels = name.rstrip(".").split(".")
    for offset in range(len(labels)):
        yield ".".join(labels[offset:]) + "."


NODES = {node for owner in RECORDS for node in ancestors(owner)}


class Result(NamedTuple):
    status: str
    source: str
    rrtype: str = "-"
    value: str = "-"


def first_answer(qname, qtype):
    """Return a direct answer or first CNAME hop. No wire I/O or validation."""
    suffixes = tuple(ancestors(qname))
    if ZONE not in suffixes:
        raise ValueError("Only the synthetic lab.example. zone is supported")
    if qname in NODES:
        source = qname
    else:
        closest = next(node for node in suffixes[1:] if node in NODES)
        source = "*." + closest
        if source not in NODES:
            return Result("NXDOMAIN", "-")
    records = RECORDS.get(source, {})
    if qtype in records:
        return Result("ANSWER", source, qtype, records[qtype][0])
    if "CNAME" in records:
        return Result("ALIAS", source, "CNAME", records["CNAME"][0])
    return Result("NODATA", source)


def main():
    wildcard = "*.lab.example."
    cases = (
        ("fresh", "A", Result("ANSWER", wildcard, "A", "192.0.2.20")),
        ("deep.fresh", "A", Result("ANSWER", wildcard, "A", "192.0.2.20")),
        ("api", "A", Result("ANSWER", "api.lab.example.", "A", "192.0.2.50")),
        ("api", "AAAA", Result("NODATA", "api.lab.example.")),
        ("branch", "A", Result("NODATA", "branch.lab.example.")),
        ("new.branch", "A", Result("NXDOMAIN", "-")),
        ("fresh", "AAAA", Result("NODATA", wildcard)),
        ("demo.svc", "A", Result("ALIAS", "*.svc.lab.example.", "CNAME", "api.lab.example.")),
        ("svc", "A", Result("NODATA", "svc.lab.example.")),
    )
    for label, qtype, expected in cases:
        qname = f"{label}.{ZONE}"
        result = first_answer(qname, qtype)
        if result != expected:
            raise SystemExit(f"{qname} {qtype}: expected {expected}, got {result}")
        print(f"{qname:<31} {qtype:<4} {result.status:<8} {result.source:<20} {result.rrtype} {result.value}")
    print(f"PASS {len(cases)}/{len(cases)} synthetic DNS cases")


if __name__ == "__main__":
    main()
