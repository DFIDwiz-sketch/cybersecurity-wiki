#!/usr/bin/env python3
"""Review TCP timestamp evidence using synthetic frame summaries."""

from dataclasses import dataclass
from typing import Optional

HALF = 1 << 31
MASK = (1 << 32) - 1


@dataclass(frozen=True)
class Frame:
    number: int
    sender: str
    syn: bool = False
    ack: bool = False
    tsval: Optional[int] = None
    tsecr: Optional[int] = None
    header_complete: bool = True


def negotiation(syn, syn_ack):
    """Assume the inputs, when present, are the matching handshake legs."""
    if syn is None or syn_ack is None:
        return "handshake-unobserved"
    if not (syn.header_complete and syn_ack.header_complete):
        return "options-unobserved"
    if syn.tsval is None and syn_ack.tsval is not None:
        return "unexpected-syn-ack-option"
    if syn.tsval is not None and syn_ack.tsval is not None:
        return "timestamps-negotiated"
    return "not-negotiated"


def echo_candidates(frame, observed):
    """Find earlier matching peer values, without inferring receiver state."""
    if not frame.ack or not frame.header_complete or frame.tsecr is None:
        return []
    return [
        candidate.number
        for candidate in observed
        if candidate.number < frame.number
        and candidate.sender != frame.sender
        and candidate.header_complete
        and candidate.tsval == frame.tsecr
    ]


def compare_ticks(previous, candidate):
    distance = (candidate - previous) & MASK
    if distance == 0:
        return "equal"
    if distance == HALF:
        return "half-space"
    return "forward" if distance < HALF else "older"


def main():
    syn = Frame(1, "client", syn=True, tsval=1000, tsecr=0)
    syn_ack = Frame(2, "server", syn=True, ack=True, tsval=700000, tsecr=1000)
    bare_syn_ack = Frame(2, "server", syn=True, ack=True)
    short_syn_ack = Frame(2, "server", syn=True, ack=True, header_complete=False)
    data = [
        Frame(4, "client", ack=True, tsval=1008, tsecr=700000),
        Frame(5, "client", ack=True, tsval=1009, tsecr=700000),
        Frame(7, "client", ack=True, tsval=1008),  # After frame 6.
    ]
    repeated_tick = Frame(3, "client", ack=True, tsval=1008)
    delayed_ack = Frame(6, "server", ack=True, tsval=700034, tsecr=1008)
    non_ack = Frame(6, "server", tsval=700034, tsecr=1008)
    cases = [
        ("option in both handshake legs", negotiation(syn, syn_ack), "timestamps-negotiated"),
        ("option offered only", negotiation(syn, bare_syn_ack), "not-negotiated"),
        ("missing handshake leg", negotiation(None, syn_ack), "handshake-unobserved"),
        ("options truncated", negotiation(syn, short_syn_ack), "options-unobserved"),
        ("delayed ACK echoes earlier segment", echo_candidates(delayed_ack, data), [4]),
        ("same tick in multiple frames",
         echo_candidates(delayed_ack, [repeated_tick, *data]), [3, 4]),
        ("echo ignored without ACK", echo_candidates(non_ack, data), []),
        ("forward wrap", compare_ticks(4294967294, 2), "forward"),
        ("older replay in modular order", compare_ticks(2, 4294967294), "older"),
        ("exact half-space difference", compare_ticks(0, HALF), "half-space"),
    ]
    passed = 0
    for name, result, expected in cases:
        if result == expected:
            print(f"PASS {name}: {result}")
            passed += 1
        else:
            print(f"FAIL {name}: got {result}, expected {expected}")
    print(f"{passed} synthetic cases passed.")
    return 0 if passed == len(cases) else 1


if __name__ == "__main__":
    raise SystemExit(main())
