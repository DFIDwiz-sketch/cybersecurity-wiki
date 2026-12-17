"""Synthetic SHA-256 PCR replay. Does not parse IMA records or verify quotes."""

from hashlib import sha256

ZERO = bytes(32)
BOOT = bytes.fromhex("203ca8b63c4e2601dde1c2b01800cd46fc686c160d70486abb8d3d2cda196c0f")
APP = bytes.fromhex("e8de42f3e44d0ab5b39af7d47b4a5b36c686d449b669fddf27aa49f7392dcec1")
CONFIG = bytes.fromhex("e01bd476af5810ef2bd65fd7ca759edb6c0826439f733818ffc0979d958216c8")

# Reference values calculated independently with OpenSSL from the three inputs.
AFTER_TWO = bytes.fromhex("9480a0e36fb946597e99b962064318f2af2cb7e41c82b22fa48965cf2979be64")
AFTER_THREE = bytes.fromhex("c644d16d80721780e0cd103f4e08b0ecc5d557cb3fdc0714b78687f968be62ff")


def compare(digests, checkpoint, *, verified_checkpoint=True):
    """Compare one synthetic bank with an already validated checkpoint."""
    if not verified_checkpoint:
        return "checkpoint-unverified"
    if len(checkpoint) != 32 or any(len(value) != 32 for value in digests):
        return "unexpected-bank-width"
    if ZERO in digests:
        # Real IMA has special violation semantics. This lab stops at such an entry.
        return "unsupported-violation"
    state = ZERO
    if state == checkpoint:
        return "prefix-match" if digests else "full-match"
    for index, value in enumerate(digests, start=1):
        state = sha256(state + value).digest()
        if state == checkpoint:
            return "full-match" if index == len(digests) else "prefix-match"
    return "no-match"


CASES = [
    ("full list", (BOOT, APP, CONFIG), AFTER_THREE, True, "full-match"),
    ("quote before final row", (BOOT, APP, CONFIG), AFTER_TWO, True, "prefix-match"),
    ("dropped early entry", (APP, CONFIG), AFTER_THREE, True, "no-match"),
    ("reordered entries", (APP, BOOT, CONFIG), AFTER_THREE, True, "no-match"),
    ("duplicated entry", (BOOT, APP, APP, CONFIG), AFTER_THREE, True, "no-match"),
    ("other bank width", (BOOT, APP[:20]), AFTER_TWO, True, "unexpected-bank-width"),
    ("zero violation marker", (BOOT, ZERO), AFTER_TWO, True, "unsupported-violation"),
    ("unverified checkpoint", (BOOT, APP), AFTER_TWO, False, "checkpoint-unverified"),
    ("empty log with initial state", (), ZERO, True, "full-match"),
    ("wrong checkpoint width", (BOOT, APP), AFTER_TWO[:20], True, "unexpected-bank-width"),
]


if __name__ == "__main__":
    matches = 0
    for name, digests, checkpoint, verified, expected in CASES:
        outcome = compare(digests, checkpoint, verified_checkpoint=verified)
        matches += outcome == expected
        print(f"{name}: {outcome}")
        if outcome != expected:
            print(f"  expected: {expected}")
    print(f"{matches}/{len(CASES)} matched")
    raise SystemExit(matches != len(CASES))
