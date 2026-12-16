#!/usr/bin/env python3
"""Offline DS matching and cache-overlap exercise. No resolver or network."""

import base64
from dataclasses import dataclass, replace
from hashlib import sha256
import struct


def wire_name(name):
    labels = name.rstrip(".").lower().encode("ascii").split(b".")
    return b"".join(bytes([len(label)]) + label for label in labels) + b"\0"


@dataclass(frozen=True)
class Key:
    owner: str
    flags: int
    algorithm: int
    public: bytes

    @property
    def rdata(self):
        return struct.pack("!HBB", self.flags, 3, self.algorithm) + self.public

    @property
    def tag(self):
        # RFC 4034 Appendix B rule for the algorithms used here.
        value = sum(byte << 8 if i % 2 == 0 else byte
                    for i, byte in enumerate(self.rdata))
        return (value + ((value >> 16) & 0xffff)) & 0xffff

    @property
    def digest(self):
        return sha256(wire_name(self.owner) + self.rdata).hexdigest()


@dataclass(frozen=True)
class DS:
    tag: int
    algorithm: int
    digest: str

    @classmethod
    def from_key(cls, key):
        return cls(key.tag, key.algorithm, key.digest)


def outcome(parent_ds, child_keys, usable_signers):
    if not parent_ds:
        return "no-ds-in-fixture"
    matched = [key for key in child_keys if DS.from_key(key) in parent_ds]
    if not matched:
        return "no-digest-match"
    if any(key in usable_signers for key in matched):
        return "compatible-inputs"
    return "matching-key-no-usable-signature"


def main():
    # Public RFC 4509 section 2.3 test vector, for byte-level verification only.
    vector = Key("DSKEY.Example.Com.", 256, 5, base64.b64decode(
        "AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/"
        "2pHm822aJ5iI9BMzNXxeYCmZDRD99WYwYqUSdjMmmAphXdvx"
        "egXd/M5+X7OrzKBaMbCVdFLUUh6DhweJBjEVv5f2wwjM9Xzc"
        "nOf+EPbtG9DMBmADjFDc2w/rljwvFw==", validate=True))
    expected = DS(60485, 5, "d4b7d520e7bb5f0f67674a0cceb1e3e0614b93c4f9e99b8383f6a1e4469da50a")
    if DS.from_key(vector) != expected:
        raise SystemExit("RFC 4509 known-answer check failed")
    print("RFC 4509: digest and key tag match")

    # These deterministic fixture bytes are not intended for DNS signing.
    old = Key("rollover.example.", 257, 15, sha256(b"training old").digest())
    new = Key("rollover.example.", 257, 15, sha256(b"training new").digest())
    ds_old, ds_new = DS.from_key(old), DS.from_key(new)
    same_tag_wrong_digest = replace(ds_new, digest="00" * 32)
    cases = [
        ("R01", [ds_old], [old], [old], "compatible-inputs"),
        ("R02", [ds_old], [old, new], [old, new], "compatible-inputs"),
        ("R03", [ds_new], [old, new], [old, new], "compatible-inputs"),
        ("R04", [ds_new], [old], [old], "no-digest-match"),
        ("R05", [ds_old], [new], [new], "no-digest-match"),
        ("R06", [ds_new], [old, new], [old], "matching-key-no-usable-signature"),
        ("R07", [same_tag_wrong_digest], [new], [new], "no-digest-match"),
        ("R08", [], [new], [new], "no-ds-in-fixture"),
    ]
    for label, ds, keys, signers, expected in cases:
        actual = outcome(ds, keys, signers)
        if actual != expected:
            raise SystemExit(f"{label}: expected {expected}, got {actual}")
        print(f"{label}: {actual}")
    print(f"Passed {len(cases)} rollover fixtures.")


if __name__ == "__main__":
    main()
