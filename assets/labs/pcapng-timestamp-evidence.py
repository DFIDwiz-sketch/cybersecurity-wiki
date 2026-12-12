#!/usr/bin/env python3
"""Decode synthetic PCAPNG timestamp fields and bound cross-sensor order.

There are no packet bytes, capture-file parsing, network calls or clocks here.
All pairings and uncertainty bounds are fixed teaching inputs.
"""
from fractions import Fraction


def decode(high, low, resolution=None, offset_seconds=0):
    """Return exact epoch seconds from the example EPB and IDB fields."""
    resolution = 6 if resolution is None else resolution
    radix = 2 if resolution & 0x80 else 10
    ticks_per_second = radix ** (resolution & 0x7F)
    ticks = (high << 32) | low
    return Fraction(ticks, ticks_per_second) + offset_seconds


def estimate_difference(a, b, correction_a, correction_b, error_a, error_b):
    """Corrections and error bounds are exact fractions of a second."""
    center = (b + correction_b) - (a + correction_a)
    bound = error_a + error_b
    lower, upper = center - bound, center + bound
    if lower > 0:
        order = "B after A"
    elif upper < 0:
        order = "B before A"
    else:
        order = "unresolved"
    return lower, upper, order


def check(label, got, expected):
    if got != expected:
        raise SystemExit(f"{label}: expected {expected}, got {got}")
    print(f"{label}: {got}")


def main():
    check("default microseconds", decode(0, 100_100_000), Fraction("100.100"))
    check("binary resolution", decode(0, 1536, 0x8A), Fraction("1.5"))
    check("signed offset", decode(0, 2_000_000, None, -1), Fraction(1))
    check("two timestamp words", decode(1, 0, 9), Fraction("4.294967296"))

    # B's format offset is part of decoding. Its measured clock correction
    # and residual uncertainty are separate inputs to the comparison.
    a = decode(0, 100_100_000)
    hi, lo = divmod(99_105_000_000, 1 << 32)
    b = decode(hi, lo, 9, 1)
    check("B decoded with format offset", b, Fraction("100.105"))
    check("separated bounds",
          estimate_difference(a, b, 0, Fraction("-0.003"),
                              Fraction("0.00025"), Fraction("0.00035")),
          (Fraction("0.0014"), Fraction("0.0026"), "B after A"))
    check("overlapping bounds",
          estimate_difference(a, b, 0, Fraction("-0.0046"),
                              Fraction("0.0003"), Fraction("0.0005")),
          (Fraction("-0.0004"), Fraction("0.0012"), "unresolved"))
    check("reversed bounds",
          estimate_difference(a, b, 0, Fraction("-0.007"),
                              Fraction("0.00025"), Fraction("0.00035")),
          (Fraction("-0.0026"), Fraction("-0.0014"), "B before A"))
    print("8 synthetic checks matched")


if __name__ == "__main__":
    main()
