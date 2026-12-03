#!/usr/bin/env python3
"""Compare synthetic Active Directory member and DC observations, offline."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Probe:
    dc: str
    reachable: bool
    channel: bool | None


def classify(probes, change_correlated=False):
    """Return a next-investigation direction, not a root cause."""
    outcomes = {probe.channel for probe in probes if probe.reachable}
    if True in outcomes and False in outcomes:
        return "compare DC state and network paths"
    if False in outcomes:
        if change_correlated:
            return "investigate account change and channel failure"
        return "confirm account and machine trust state"
    if True in outcomes:
        if any(not probe.reachable for probe in probes):
            return "working channel on one DC; check other path"
        return "working channel at test time"
    if probes and all(not probe.reachable for probe in probes):
        return "check DC discovery and connectivity"
    return "insufficient channel evidence"


def main():
    ok = Probe("dc1.example.test", True, True)
    failed = Probe("dc1.example.test", True, False)
    other_failed = Probe("dc2.example.test", True, False)
    other_unreachable = Probe("dc2.example.test", False, None)
    no_result = Probe("dc1.example.test", True, None)
    cases = [
        ("healthy member", [ok], False, "working channel at test time"),
        ("earlier Netlogon warning, later healthy", [ok], False, "working channel at test time"),
        ("unreachable DC", [other_unreachable], False, "check DC discovery and connectivity"),
        ("reachable but channel test fails", [failed], False, "confirm account and machine trust state"),
        ("fail plus matched account change", [failed], True,
         "investigate account change and channel failure"),
        ("DCs disagree", [ok, other_failed], True, "compare DC state and network paths"),
        ("one healthy, other unreachable", [ok, other_unreachable], False,
         "working channel on one DC; check other path"),
        ("only a warning and no probes", [], False, "insufficient channel evidence"),
        ("probe did not return a result", [no_result], False, "insufficient channel evidence"),
    ]
    for label, probes, account_change, expected in cases:
        result = classify(probes, account_change)
        if result != expected:
            raise AssertionError(f"{label}: expected {expected!r}, got {result!r}")
        print(f"{label}: {result}")
    print(f"{len(cases)} fictional cases passed")


if __name__ == "__main__":
    main()
