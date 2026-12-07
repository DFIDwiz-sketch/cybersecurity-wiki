#!/usr/bin/env python3
"""Review synthetic TLS server-side delegation observations. No TLS or keys."""

from dataclasses import dataclass, replace

DAY = 86_400
DEFAULT_LIMIT = 7 * DAY


@dataclass(frozen=True)
class Observation:
    not_before: int = 0
    not_after: int = 30 * DAY
    observed_at: int = 20 * DAY
    valid_time: int = 22 * DAY
    offered: bool = True
    sent: bool = True
    identity_and_chain_ok: bool = True
    delegation_usage: bool = True
    digital_signature_usage: bool = True
    schemes_ok: bool = True
    dc_signature_ok: bool = True
    handshake_signature_ok: bool = True


def review(record):
    if not record.sent:
        return "no-delegation-observed"
    if not record.offered:
        return "unexpected-delegation"
    if not record.identity_and_chain_ok:
        return "certificate-check-failed"
    expires = record.not_before + record.valid_time
    if record.observed_at > expires:
        return "delegation-expired"
    if expires >= record.not_after:
        return "certificate-expiry-bound"
    if expires > record.observed_at + DEFAULT_LIMIT:
        return "remaining-window-too-long"
    if not (record.delegation_usage and record.digital_signature_usage):
        return "delegation-not-authorized"
    if not record.schemes_ok:
        return "signature-scheme-mismatch"
    if not record.dc_signature_ok:
        return "delegation-signature-failed"
    if not record.handshake_signature_ok:
        return "handshake-signature-failed"
    return "modeled-checks-pass"


def main():
    base = Observation()
    cases = [
        ("normal", base, "modeled-checks-pass"),
        ("exactly-seven-days", replace(base, valid_time=27 * DAY), "modeled-checks-pass"),
        ("one-second-over", replace(base, valid_time=27 * DAY + 1), "remaining-window-too-long"),
        ("expired", replace(base, observed_at=23 * DAY), "delegation-expired"),
        ("same-as-certificate-expiry", replace(base, not_after=22 * DAY), "certificate-expiry-bound"),
        ("unsupported-peer", replace(base, offered=False), "unexpected-delegation"),
        ("certificate-only-path", replace(base, sent=False), "no-delegation-observed"),
        ("wrong-name-or-chain", replace(base, identity_and_chain_ok=False), "certificate-check-failed"),
        ("extension-absent", replace(base, delegation_usage=False), "delegation-not-authorized"),
        ("scheme-mismatch", replace(base, schemes_ok=False), "signature-scheme-mismatch"),
        ("bad-delegation-signature", replace(base, dc_signature_ok=False), "delegation-signature-failed"),
        ("bad-handshake-signature", replace(base, handshake_signature_ok=False), "handshake-signature-failed"),
    ]
    for name, record, expected in cases:
        result = review(record)
        print(f"{name}: {result}")
        if result != expected:
            raise SystemExit(f"{name}: expected {expected}, got {result}")


if __name__ == "__main__":
    main()
