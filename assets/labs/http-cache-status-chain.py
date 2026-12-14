#!/usr/bin/env python3
"""Inspect scripted HTTP evidence offline, then compare with fictional hop logs."""
from dataclasses import dataclass
from email.parser import BytesHeaderParser


@dataclass(frozen=True)
class Member:
    hop: str
    hit: bool = False
    fwd: str = ""
    status: int | None = None
    ttl: int | None = None
    stored: bool | None = None
    collapsed: bool | None = None


@dataclass(frozen=True)
class HopLog:
    trace: str
    hop: str
    outcome: str


@dataclass(frozen=True)
class Case:
    trace: str
    status: int
    lines: tuple[bytes, ...]
    members: tuple[Member, ...]  # Hand-decoded fixtures, not a Structured Fields parser.
    logs: tuple[HopLog, ...]
    expected: tuple[str, ...]


def read_lines(lines):
    # Inputs are controlled, single-line ASCII fields. No network or file access.
    block = b"\r\n".join(lines) + b"\r\n\r\n"
    return BytesHeaderParser().parsebytes(block).get_all("Cache-Status", [])


def correlate(case):
    header = read_lines(case.lines)
    if not header:
        return ("header absent",)

    findings = []
    for member in case.members:
        matching_logs = [
            row.outcome for row in case.logs
            if row.trace == case.trace and row.hop == member.hop
        ]
        if member.hit and member.fwd:
            findings.append(f"{member.hop}: conflicting report")
            continue
        if member.hit:
            claim = "stale hit" if member.ttl is not None and member.ttl < 0 else "hit"
        elif member.fwd:
            status = case.status if member.status is None else member.status
            claim = f"fwd={member.fwd} status={status}"
            if member.stored is not None:
                claim += f" stored={'yes' if member.stored else 'no'}"
            if member.collapsed is not None:
                claim += f" collapsed={'yes' if member.collapsed else 'no'}"
        else:
            claim = "outcome unspecified"

        # The fixture has at most one event per trace/hop. Production joins
        # need attempts and retries as additional dimensions.
        expected_action = "hit" if member.hit else "forward" if member.fwd else ""
        if not matching_logs or not expected_action:
            confirmation = "unconfirmed"
        elif expected_action in matching_logs:
            confirmation = "action corroborated"
        else:
            confirmation = "action mismatch"
        findings.append(f"{member.hop}: {claim} [{confirmation}]")
    return tuple(findings)


CASES = (
    Case("warm-fill", 200, (
        b'Cache-Status: shield; hit; ttl=75',
        b'cache-status: edge; fwd=uri-miss; stored; detail="fill, lecture"',
    ), (
        Member("shield", hit=True, ttl=75),
        Member("edge", fwd="uri-miss", stored=True),
    ), (HopLog("warm-fill", "shield", "hit"), HopLog("warm-fill", "edge", "forward")), (
        "shield: hit [action corroborated]",
        "edge: fwd=uri-miss status=200 stored=yes [action corroborated]",
    )),
    Case("later-edge-hit", 200, (
        b"Cache-Status: shield; hit; ttl=75, edge; hit; ttl=49",
    ), (Member("shield", hit=True, ttl=75), Member("edge", hit=True, ttl=49)),
        (HopLog("warm-fill", "shield", "hit"), HopLog("later-edge-hit", "edge", "hit")), (
        "shield: hit [unconfirmed]",
        "edge: hit [action corroborated]",
    )),
    Case("stale-revalidated", 200, (
        b"Cache-Status: edge; fwd=stale; fwd-status=304; ttl=90",
    ), (Member("edge", fwd="stale", status=304, ttl=90),),
        (HopLog("stale-revalidated", "edge", "forward"),),
        ("edge: fwd=stale status=304 [action corroborated]",)),
    Case("stale-reused", 200, (b"Cache-Status: edge; hit; ttl=-9",),
        (Member("edge", hit=True, ttl=-9),), (HopLog("stale-reused", "edge", "hit"),),
        ("edge: stale hit [action corroborated]",)),
    Case("collapse-success", 200, (b"Cache-Status: edge; fwd=vary-miss; collapsed",),
        (Member("edge", fwd="vary-miss", collapsed=True),), (),
        ("edge: fwd=vary-miss status=200 collapsed=yes [unconfirmed]",)),
    Case("collapse-failed", 200, (
        b"Cache-Status: edge; fwd=vary-miss; collapsed=?0; stored=?0",
    ), (Member("edge", fwd="vary-miss", stored=False, collapsed=False),), (),
        ("edge: fwd=vary-miss status=200 stored=no collapsed=no [unconfirmed]",)),
    Case("missing-header", 200, (b"Age: 23",), (), (), ("header absent",)),
    Case("bad-member", 200, (b"Cache-Status: edge; hit; fwd=miss",),
        (Member("edge", hit=True, fwd="miss"),), (), ("edge: conflicting report",)),
    Case("unexpected-report", 200, (b"Cache-Status: edge; hit",),
        (Member("edge", hit=True),), (HopLog("unexpected-report", "edge", "forward"),),
        ("edge: hit [action mismatch]",)),
    Case("presence-only", 206, (b"Cache-Status: edge",),
        (Member("edge"),), (), ("edge: outcome unspecified [unconfirmed]",)),
)


def main():
    failures = 0
    for case in CASES:
        observed = correlate(case)
        passed = observed == case.expected
        if case.trace == "warm-fill":
            passed = passed and read_lines(case.lines) == [
                "shield; hit; ttl=75",
                'edge; fwd=uri-miss; stored; detail="fill, lecture"',
            ]
        failures += int(not passed)
        print(f"{'PASS' if passed else 'FAIL'} {case.trace}")
        for finding in observed:
            print(f"  {finding}")
    print(f"{len(CASES) - failures}/{len(CASES)} cases passed")
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
