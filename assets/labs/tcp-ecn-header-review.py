#!/usr/bin/env python3
"""Inspect fictional ECN header bytes. This lab does not read or send packets."""

from dataclasses import dataclass, replace


SYN, ACK, ECE, CWR = 0x02, 0x10, 0x40, 0x80
# Indexed by the two low bits of the IP DS or Traffic Class octet.
CODEPOINTS = ("Not-ECT", "ECT(1)", "ECT(0)", "CE")


def ip_markings(ds_octet):
    return ds_octet >> 2, CODEPOINTS[ds_octet & 0b11]


def classic_setup(syn_flags, reply_flags, *, ae_flag=False):
    """Classify only a paired, simple handshake in the supplied fixtures."""
    if ae_flag:
        return "outside-classic-scope"
    if (syn_flags & (SYN | ACK)) != SYN or (reply_flags & (SYN | ACK)) != (SYN | ACK):
        return "not-a-setup-pair"
    if (syn_flags & (ECE | CWR)) != (ECE | CWR):
        return "classic-not-offered"
    if reply_flags & (ECE | CWR) == ECE:
        return "classic-accepted"
    if reply_flags & (ECE | CWR) == 0:
        return "classic-not-accepted"
    return "outside-classic-scope"


def classic_flags(flags):
    """Read feedback flags only after classic ECN has been established."""
    if flags & SYN:
        return "setup"
    if flags & ECE and flags & CWR:
        return "ECE and CWR"
    if flags & ECE:
        return "ECE"
    if flags & CWR:
        return "CWR"
    return "no-ECN-feedback-flag"


@dataclass(frozen=True)
class Observation:
    point: str
    connection: str
    direction: str
    transmission: str
    sequence: int
    length: int
    ds_octet: int


def mark_between(before, after):
    """The fixture's transmission ID stands in for an independently verified match."""
    if (before.point != "A" or after.point != "B"
            or before.connection != after.connection
            or before.direction != after.direction
            or before.transmission != after.transmission
            or (before.sequence, before.length) != (after.sequence, after.length)):
        return "unpaired-observations"
    old_dscp, old_ecn = ip_markings(before.ds_octet)
    new_dscp, new_ecn = ip_markings(after.ds_octet)
    if old_ecn in {"ECT(0)", "ECT(1)"} and new_ecn == "CE":
        return "newly-observed-CE", old_dscp == new_dscp
    return "no-new-CE-in-pair", old_dscp == new_dscp


def main():
    left = Observation("A", "flow-a", "client-to-server", "data-3", 1001, 1200, 0xaa)
    right = replace(left, point="B", ds_octet=0xab)
    tests = [
        ("low-two-bits", [ip_markings(n)[1] for n in (0xa8, 0xa9, 0xaa, 0xab)],
         ["Not-ECT", "ECT(1)", "ECT(0)", "CE"]),
        ("classic-handshake", classic_setup(0xc2, 0x52), "classic-accepted"),
        ("offer-not-accepted", classic_setup(0xc2, 0x12), "classic-not-accepted"),
        ("accurate-ecn-outside-scope", classic_setup(0xc2, 0x52, ae_flag=True),
         "outside-classic-scope"),
        ("setup-versus-echo", (classic_flags(0xc2), classic_flags(0x50)), ("setup", "ECE")),
        ("cwr-on-data", classic_flags(0x98), "CWR"),
        ("new-mark-same-dscp", mark_between(left, right), ("newly-observed-CE", True)),
        ("retransmission-is-not-paired", mark_between(left, replace(right, transmission="data-3-retry")),
         "unpaired-observations"),
        ("already-marked-at-a", mark_between(replace(left, ds_octet=0xab), right),
         ("no-new-CE-in-pair", True)),
    ]
    failed = 0
    for label, actual, expected in tests:
        if actual == expected:
            print(f"PASS {label}: {actual}")
        else:
            print(f"FAIL {label}: expected {expected}, got {actual}")
            failed += 1
    return int(failed > 0)


if __name__ == "__main__":
    raise SystemExit(main())
