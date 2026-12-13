#!/usr/bin/env python3
"""Compare full-byte SHA-256 and multipart composite SHA-256 offline."""

from base64 import b64encode
from hashlib import sha256

PAYLOAD = b"alpha\nbeta\ngamma\n"


def encode(digest):
    return b64encode(digest).decode("ascii")


def fingerprints(parts):
    full = sha256()
    composite = sha256()
    for part in parts:
        full.update(part)
        composite.update(sha256(part).digest())
    return encode(full.digest()), encode(composite.digest())


def main():
    baseline = (PAYLOAD[:6], PAYLOAD[6:])
    cases = [
        ("baseline", baseline, (True, True)),
        ("same bytes, new boundary", (PAYLOAD[:11], PAYLOAD[11:]), (True, False)),
        ("same parts, reversed order", baseline[::-1], (False, False)),
        ("one changed byte", (b"Alpha\n", baseline[1]), (False, False)),
    ]
    reference = fingerprints(baseline)
    for label, parts, expected in cases:
        full, composite = fingerprints(parts)
        flags = (full == reference[0], composite == reference[1])
        print(f"{label}: sizes={tuple(map(len, parts))}")
        print(f"  full={full}")
        print(f"  composite={composite}")
        print(f"  matches baseline: full={flags[0]}, composite={flags[1]}")
        if flags != expected:
            raise SystemExit(f"{label}: expected {expected}, got {flags}")
    print("PASS: 4 cases")


if __name__ == "__main__":
    main()
