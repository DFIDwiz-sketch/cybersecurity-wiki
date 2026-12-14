#!/usr/bin/env python3
"""Correlate fictional Enhanced DAD observations offline. Python 3.9+."""
from dataclasses import dataclass
from ipaddress import IPv6Address


TARGET = IPv6Address("2001:db8:42::12")
OTHER_TARGET = IPv6Address("2001:db8:42:1::12")
LINK = "VLAN-42"
LOCAL_NONCE = "9c3ea56f8120"
PEER_NONCE = "8117882a1db9"


@dataclass(frozen=True)
class Observation:
    ms: int
    point: str
    kind: str
    nonce: str = ""
    link: str = LINK
    target: IPv6Address = TARGET
    validation: str = "valid"


@dataclass(frozen=True)
class Attempt:
    end_ms: int
    local_result: str
    records: tuple[Observation, ...]


def correlate(attempt):
    """Summarize evidence already normalized for one endpoint and interface."""
    signals = set()
    sent_nonces = set()
    for record in sorted(attempt.records, key=lambda item: item.ms):
        if record.link != LINK or record.target != TARGET:
            continue
        if not 0 <= record.ms < attempt.end_ms:
            continue
        if record.point == "local_tx" and record.kind == "DAD_NS" and record.nonce:
            sent_nonces.add(record.nonce)
        elif record.point == "mirror":
            signals.add("mirror_only_observation")
        elif record.point == "local_rx":
            if record.validation != "valid":
                signals.add("invalid_or_incomplete")
            elif record.kind == "NA":
                signals.add("address_claim")
            elif record.kind == "DAD_NS":
                if not record.nonce or not sent_nonces:
                    signals.add("nonce_comparison_unavailable")
                elif record.nonce in sent_nonces:
                    signals.add("matching_nonce_at_endpoint")
                else:
                    signals.add("different_nonce_at_endpoint")

    return attempt.local_result, frozenset(signals)


TX = Observation(5, "local_tx", "DAD_NS", LOCAL_NONCE)
CASES = (
    ("normal", Attempt(1010, "assigned", (TX,)), ()),
    ("reflected", Attempt(3010, "assigned", (
        TX,
        Observation(25, "local_rx", "DAD_NS", LOCAL_NONCE),
        Observation(1005, "local_tx", "DAD_NS", "5e7dc4992fa1"),
    )), ("matching_nonce_at_endpoint",)),
    ("mirror_twice", Attempt(1010, "unknown", (
        TX,
        Observation(8, "mirror", "DAD_NS", LOCAL_NONCE),
        Observation(9, "mirror", "DAD_NS", LOCAL_NONCE),
    )), ("mirror_only_observation",)),
    ("other_claimant", Attempt(35, "dadfailed", (
        TX, Observation(34, "local_rx", "DAD_NS", PEER_NONCE),
    )), ("different_nonce_at_endpoint",)),
    ("existing_claim", Attempt(25, "dadfailed", (
        TX, Observation(24, "local_rx", "NA"),
    )), ("address_claim",)),
    ("legacy_peer", Attempt(45, "dadfailed", (
        TX, Observation(44, "local_rx", "DAD_NS"),
    )), ("nonce_comparison_unavailable",)),
    ("invalid_metadata", Attempt(1010, "assigned", (
        TX,
        Observation(31, "local_rx", "NA", validation="invalid"),
        Observation(32, "local_rx", "DAD_NS", PEER_NONCE, validation="truncated"),
    )), ("invalid_or_incomplete",)),
    ("outside_scope", Attempt(1010, "unknown", (
        TX,
        Observation(25, "local_rx", "DAD_NS", PEER_NONCE, link="VLAN-43"),
        Observation(26, "local_rx", "DAD_NS", PEER_NONCE, target=OTHER_TARGET),
        Observation(1400, "local_rx", "NA"),
    )), ()),
    ("failure_without_packets", Attempt(55, "dadfailed", (TX,)), ()),
    ("missing_local_tx", Attempt(35, "unknown", (
        Observation(34, "local_rx", "DAD_NS", PEER_NONCE),
    )), ("nonce_comparison_unavailable",)),
)

EXPECTED_RESULTS = (
    "assigned", "assigned", "unknown", "dadfailed", "dadfailed",
    "dadfailed", "assigned", "unknown", "dadfailed", "unknown",
)


def main():
    failures = 0
    for (name, attempt, expected_signals), expected_result in zip(CASES, EXPECTED_RESULTS):
        result, signals = correlate(attempt)
        passed = result == expected_result and signals == frozenset(expected_signals)
        failures += int(not passed)
        print(f"{'PASS' if passed else 'FAIL'} {name}: endpoint={result}, "
              f"signals={', '.join(sorted(signals)) or 'none'}")
    print(f"{len(CASES) - failures}/{len(CASES)} cases passed")
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
