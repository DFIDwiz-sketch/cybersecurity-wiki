"""Classify nine synthetic CloudTrail records locally. No AWS calls."""
import re

OWNER = "111122223333"
SIBLING = "222233334444"
UNLISTED = "444455556666"
APPROVED_ACCOUNTS = {OWNER, SIBLING}

BASE = {
    "eventCategory": "NetworkActivity",
    "eventSource": "kms.amazonaws.com",
    "eventName": "ListKeys",
    "awsRegion": "us-east-1",
    "vpcEndpointId": "vpce-0123456789abcdef0",
    "vpcEndpointAccountId": OWNER,
    "recipientAccountId": OWNER,
    "userIdentity": {"accountId": OWNER},
}


def account_id(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9]{12}", value) is not None


def classify(record):
    if record.get("eventCategory") != "NetworkActivity":
        return ("different-category", "not-evaluated")

    error = record.get("errorCode")
    if error == "VpceAccessDenied":
        outcome = "endpoint-denied"
    elif error:
        outcome = "other-error"
    else:
        outcome = "no-error-recorded"

    owner = record.get("vpcEndpointAccountId")
    endpoint_id = record.get("vpcEndpointId") or ""
    if not account_id(owner) or not endpoint_id.startswith("vpce-"):
        return (outcome, "endpoint-context-missing")
    if record.get("recipientAccountId") != owner:
        return (outcome, "verify-recipient")

    identity = record.get("userIdentity") or {}
    caller = identity.get("accountId")
    if not account_id(caller):
        return (outcome, "caller-unknown")
    if caller == owner:
        return (outcome, "same-account")
    if caller in APPROVED_ACCOUNTS:
        return (outcome, "known-other-account")
    return (outcome, "not-in-lab-inventory")


CASES = [
    ("N01", {}, ("no-error-recorded", "same-account")),
    ("N02", {"userIdentity": {"accountId": SIBLING}},
     ("no-error-recorded", "known-other-account")),
    ("N03", {"userIdentity": {"accountId": UNLISTED}, "errorCode": "VpceAccessDenied"},
     ("endpoint-denied", "not-in-lab-inventory")),
    ("N04", {"userIdentity": {"accountId": UNLISTED}},
     ("no-error-recorded", "not-in-lab-inventory")),
    ("N05", {"userIdentity": {}, "errorCode": "VpceAccessDenied"},
     ("endpoint-denied", "caller-unknown")),
    ("N06", {"eventCategory": "Management", "errorCode": "AccessDenied"},
     ("different-category", "not-evaluated")),
    ("N07", {"errorCode": "AccessDenied"},
     ("other-error", "same-account")),
    ("N08", {"vpcEndpointId": None, "errorCode": "VpceAccessDenied"},
     ("endpoint-denied", "endpoint-context-missing")),
    ("N09", {"recipientAccountId": SIBLING, "errorCode": "VpceAccessDenied"},
     ("endpoint-denied", "verify-recipient")),
]


def main():
    for name, fields, expected in CASES:
        observed = classify({**BASE, **fields})
        if observed != expected:
            raise SystemExit(f"{name}: expected {expected}, got {observed}")
        print(f"{name}: {observed[0]} / {observed[1]}")
    print(f"{len(CASES)} controls passed.")


if __name__ == "__main__":
    main()
