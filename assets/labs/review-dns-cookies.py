#!/usr/bin/env python3
"""Review fictional, already matched DNS transactions without network access."""

from dataclasses import dataclass


CLIENT = bytes.fromhex("1122334455667788")
OTHER_CLIENT = bytes.fromhex("8877665544332211")
OLD_SERVER = b"\x01\x00\x00\x00" + bytes.fromhex("0102030405060708090a0b0c")
NEW_SERVER = b"\x01\x00\x00\x00" + bytes.fromhex("02030405060708090a0b0c0d")
NEXT_SERVER = b"\x01\x00\x00\x00" + bytes.fromhex("030405060708090a0b0c0d0e")


@dataclass(frozen=True)
class Exchange:
    request_cookie: bytes
    reply_cookie: bytes | None
    header_rcode: int = 0
    opt_extended_rcode: int = 0


def review(exchange):
    """Label what is visible in a reply, not what a real resolver accepted."""
    rcode = (exchange.opt_extended_rcode << 4) | exchange.header_rcode
    cookie = exchange.reply_cookie
    if cookie is None:
        return f"rcode={rcode} COOKIE missing"
    if not 16 <= len(cookie) <= 40:
        return f"rcode={rcode} invalid reply COOKIE length"
    if cookie[:8] != exchange.request_cookie[:8]:
        return f"rcode={rcode} client echo mismatch"
    if rcode == 23:
        return "rcode=23 replacement offered"
    return f"rcode={rcode} client echo matches"


def review_retry(first, second):
    """Check reuse of the issued option bytes inside one synthetic DNS leg."""
    if review(first) != "rcode=23 replacement offered":
        return "no usable replacement observed"
    if second.request_cookie != first.reply_cookie:
        return "issued replacement was not observed in retry"
    if review(second) == "rcode=23 replacement offered":
        return "BADCOOKIE repeated after replacement reuse"
    if review(second) == "rcode=0 client echo matches":
        return "NOERROR after replacement reuse"
    return "retry outcome needs review"


def main():
    normal_bootstrap = Exchange(CLIENT, CLIENT + OLD_SERVER)
    bootstrap_challenge = Exchange(CLIENT, CLIENT + NEW_SERVER, 7, 1)
    stale_challenge = Exchange(CLIENT + OLD_SERVER, CLIENT + NEW_SERVER, 7, 1)
    fresh_success = Exchange(CLIENT + NEW_SERVER, CLIENT + NEW_SERVER)
    repeated_challenge = Exchange(CLIENT + NEW_SERVER, CLIENT + NEXT_SERVER, 7, 1)
    wrong_echo = Exchange(CLIENT, OTHER_CLIENT + NEW_SERVER, 7, 1)
    invalid_length = Exchange(CLIENT, CLIENT + b"short", 7, 1)
    missing = Exchange(CLIENT, None)
    header_only = Exchange(CLIENT, CLIENT + NEW_SERVER, 7)
    checks = [
        ("ordinary bootstrap", review(normal_bootstrap), "rcode=0 client echo matches"),
        ("bootstrap challenge", review(bootstrap_challenge), "rcode=23 replacement offered"),
        ("stale-cookie challenge", review(stale_challenge), "rcode=23 replacement offered"),
        ("wrong echo", review(wrong_echo), "rcode=23 client echo mismatch"),
        ("invalid length", review(invalid_length), "rcode=23 invalid reply COOKIE length"),
        ("missing COOKIE", review(missing), "rcode=0 COOKIE missing"),
        ("header alone", review(header_only), "rcode=7 client echo matches"),
        ("fresh retry", review_retry(stale_challenge, fresh_success), "NOERROR after replacement reuse"),
        ("repeated rejection", review_retry(stale_challenge, repeated_challenge),
         "BADCOOKIE repeated after replacement reuse"),
        ("wrong retry", review_retry(stale_challenge, normal_bootstrap),
         "issued replacement was not observed in retry"),
    ]
    failures = 0
    for name, actual, expected in checks:
        print(f"{name}: {actual}")
        if actual != expected:
            failures += 1
            print(f"  Expected: {expected}")
    print(f"{len(checks) - failures}/{len(checks)} controls passed.")
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
