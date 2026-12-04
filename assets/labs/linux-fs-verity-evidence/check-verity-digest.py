#!/usr/bin/env python3
"""Check a teaching implementation of the fs-verity SHA-256 digest offline."""

from hashlib import sha256
from struct import pack

BLOCK = 4096
HASH_BYTES = 32
# Expected digests and input pattern from libfsverity's public test vectors.
# Source: https://github.com/ebiggers/fsverity-utils/blob/3b7ac7d54a75cc17a4272cf3b3346561f00af68d/programs/test_compute_digest.c


def hash_blocks(data, prefix):
    return [
        sha256(prefix + data[i:i + BLOCK].ljust(BLOCK, b"\0")).digest()
        for i in range(0, len(data), BLOCK)
    ]


def merkle_root(data, salt=b""):
    prefix = salt.ljust(64, b"\0") if salt else b""
    hashes = hash_blocks(data, prefix)
    while len(hashes) > 1:
        hashes = hash_blocks(b"".join(hashes), prefix)
    return hashes[0] if hashes else bytes(HASH_BYTES)


def verity_digest(data, salt=b""):
    if len(salt) > 32:
        raise ValueError("The descriptor can store at most 32 bytes of salt")
    root = merkle_root(data, salt)
    # Version 1, SHA-256 algorithm ID 1, block size 2**12.
    descriptor = pack("<4BIQ64s32s144x", 1, 1, 12, len(salt), 0, len(data), root, salt)
    return sha256(descriptor).hexdigest()


def check(label, success):
    if not success:
        raise SystemExit(f"FAIL: {label}")
    print(f"PASS: {label}")


def main():
    # Reproduce the upstream unsigned-byte input, including wraparound.
    data = bytes((i % 11 + i % 439 + i % 1103) % 256 for i in range(1_000_000))
    vectors = (
        ("empty", 0, b"", "3d248ca542a24fc62d1c43b916eae5016878e2533c88238480b26128a1f1af95"),
        ("one block", 4096, b"", "6ac39979016e3ddf3d39fff6cb984f7c118acdf1852919f5c100c4b142c1818e"),
        ("one hash-block level", 100_000, b"", "f2096a36c5cdca4fa33ee8852833150bb324992e5417a9d571f1bffff73b9efc"),
        ("multiple hash-block levels", 1_000_000, b"", "48df0c462329cd879661bd05b39aa81b05cc16afd27a7196a559da83531d39d9"),
        ("salted tree", 1_000_000, b"abcd", "917900b0d299454aa304d5debc6f39e4af7b5abe33bdbc568d5d8f1e5c4d8652"),
    )
    for label, size, salt, expected in vectors:
        check(label, verity_digest(data[:size], salt) == expected)

    check("padded root can match while descriptor digests differ",
          merkle_root(b"A") == merkle_root(b"A\0") and verity_digest(b"A") != verity_digest(b"A\0"))
    check("one-byte content change changes the digest", verity_digest(b"A") != verity_digest(b"B"))
    check("plain SHA-256 is a different measurement", sha256(b"A").hexdigest() != verity_digest(b"A"))
    print("8 checks passed (5 upstream vectors, 3 local controls)")


if __name__ == "__main__":
    main()
