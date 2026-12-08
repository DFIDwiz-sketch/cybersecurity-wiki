"""Classify synthetic SMB signing evidence without connecting to a host."""

import argparse
from dataclasses import dataclass


SIGNING_AUDIT = {
    ("Microsoft-Windows-SMBClient/Audit", 31998): "server-signing-capability-audit",
    ("Microsoft-Windows-SMBServer/Audit", 3021): "client-signing-capability-audit",
}


@dataclass(frozen=True)
class Observation:
    signed: bool | None = None
    encrypted: bool | None = None
    wire: str = "unknown"
    requires_signing: bool | None = None
    audit: tuple[str, int] | None = None
    matched_scope: bool = True


def review(item):
    if not item.matched_scope:
        return "scope-mismatch"
    if item.encrypted is True:
        if item.wire in {"signed-data", "unsigned-data"}:
            return "conflicting-observations"
        return "authenticated-encryption"
    if item.wire == "transform":
        if item.encrypted is False:
            return "conflicting-observations"
        return "encryption-frame-observed"
    if item.signed is True or item.wire == "signed-data":
        if item.wire == "unsigned-data" or item.signed is False:
            return "conflicting-observations"
        return "signed-not-encrypted" if item.encrypted is False else "signed-evidence"
    if item.wire == "unsigned-data":
        return "unsigned-request-review"
    if item.signed is False and item.encrypted is False:
        return "unsigned-connection-reported"
    if item.audit in SIGNING_AUDIT:
        return SIGNING_AUDIT[item.audit]
    return "protection-unproven"


CASES = (
    ("policy-only", Observation(requires_signing=True), "protection-unproven"),
    ("signed-share", Observation(signed=True, encrypted=False, wire="signed-data"),
     "signed-not-encrypted"),
    ("encrypted-share", Observation(signed=False, encrypted=True, wire="transform"),
     "authenticated-encryption"),
    ("transform-only", Observation(wire="transform"), "encryption-frame-observed"),
    ("midstream-unsigned-request", Observation(wire="unsigned-data", requires_signing=True),
     "unsigned-request-review"),
    ("unsigned-connection-row", Observation(signed=False, encrypted=False),
     "unsigned-connection-reported"),
    ("negotiate-only", Observation(wire="negotiate"), "protection-unproven"),
    ("missing-provider-property", Observation(signed=False), "protection-unproven"),
    ("support-audit-on-client",
     Observation(audit=("Microsoft-Windows-SMBClient/Audit", 31998)),
     "server-signing-capability-audit"),
    ("support-audit-on-server",
     Observation(audit=("Microsoft-Windows-SMBServer/Audit", 3021)),
     "client-signing-capability-audit"),
    ("wrong-event-channel", Observation(audit=("Security", 31998)), "protection-unproven"),
    ("different-share", Observation(signed=True, wire="unsigned-data", matched_scope=False),
     "scope-mismatch"),
    ("same-request-conflict", Observation(signed=False, encrypted=True, wire="unsigned-data"),
     "conflicting-observations"),
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--negative-control", action="store_true",
                        help="Intentionally expect the wrong result for the policy-only case")
    args = parser.parse_args()
    failures = 0
    for name, observation, expected in CASES:
        if args.negative_control and name == "policy-only":
            expected = "signed-not-encrypted"
        result = review(observation)
        print(f"{name}: {result}")
        if result != expected:
            failures += 1
            print(f"  mismatch: expected {expected}")
    return int(failures > 0)


if __name__ == "__main__":
    raise SystemExit(main())
