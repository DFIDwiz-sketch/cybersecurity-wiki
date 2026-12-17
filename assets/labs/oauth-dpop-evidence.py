"""Interpret synthetic DPoP verification and application audit decisions."""

from dataclasses import dataclass, replace


@dataclass(frozen=True)
class Observation:
    token_active: bool | None = True
    proof: str = "valid"
    proof_in_window: bool = True
    request_matches: bool = True
    key_matches: bool = True
    token_hash_matches: bool = True
    nonce: str = "accepted"
    seen_proof: bool = False
    policy: str = "allow"
    application: str = "missing"


def interpret(row):
    if row.token_active is None:
        return "token-status-unknown"
    if not row.token_active:
        return "token-inactive"
    checks = [
        (row.proof == "missing", "proof-missing"),
        (row.proof != "valid", "proof-invalid"),
        (not row.request_matches, "request-target-mismatch"),
        (not row.key_matches, "key-binding-mismatch"),
        (not row.token_hash_matches, "access-token-hash-mismatch"),
        (row.nonce == "challenge", "nonce-retry"),
        (not row.proof_in_window, "proof-time-window"),
        (row.seen_proof, "duplicate-proof-rejected"),
        (row.policy == "deny", "authorization-denied"),
        (row.application != "committed", "operation-unconfirmed"),
    ]
    return next((label for matched, label in checks if matched), "operation-confirmed")


NORMAL = Observation()
# Each row describes observations from one synthetic request. Only the last
# row confirms a business operation after all recorded checks have passed.
CASES = [
    ("no token status", replace(NORMAL, token_active=None), "token-status-unknown"),
    ("expired token", replace(NORMAL, token_active=False), "token-inactive"),
    ("no proof", replace(NORMAL, proof="missing"), "proof-missing"),
    ("signature rejected", replace(NORMAL, proof="invalid"), "proof-invalid"),
    ("proxy target disagrees", replace(NORMAL, request_matches=False), "request-target-mismatch"),
    ("key binding disagrees", replace(NORMAL, key_matches=False), "key-binding-mismatch"),
    ("proof belongs to another token", replace(NORMAL, token_hash_matches=False), "access-token-hash-mismatch"),
    ("issuer or API asks for nonce", replace(NORMAL, nonce="challenge"), "nonce-retry"),
    ("clock window check failed", replace(NORMAL, proof_in_window=False), "proof-time-window"),
    ("duplicate rejected", replace(NORMAL, seen_proof=True), "duplicate-proof-rejected"),
    ("proof passes but scope is insufficient", replace(NORMAL, policy="deny"), "authorization-denied"),
    ("proof and policy pass but audit is absent", replace(NORMAL, application="missing"), "operation-unconfirmed"),
    ("normal authorized operation", replace(NORMAL, application="committed"), "operation-confirmed"),
]


def main():
    passed = 0
    for name, row, expected in CASES:
        result = interpret(row)
        print(f"{name}: {result}")
        if result == expected:
            passed += 1
        else:
            print(f"  expected: {expected}")
    print(f"{passed}/{len(CASES)} matched")
    return int(passed != len(CASES))


if __name__ == "__main__":
    raise SystemExit(main())
