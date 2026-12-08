#!/usr/bin/env python3
"""Review fixed, synthetic Workload Identity Federation evidence offline."""

from copy import deepcopy
from dataclasses import dataclass
from typing import Optional

EXCHANGE = "google.identity.sts.v1.SecurityTokenService.ExchangeToken"
PRINCIPAL = ("principal://iam.googleapis.com/projects/111111111111"
             "/locations/global/workloadIdentityPools/build-demo/subject/workload-42")
PROVIDER = "projects/111111111111/locations/global/workloadIdentityPools/build-demo/providers/ci"
LOOKBACK_SECONDS = 120  # Exercise search scope, not a token lifetime.


@dataclass(frozen=True)
class Exchange:
    event_id: str
    second: int
    provider: str
    raw_subject: str
    principal: str
    outcome: str


@dataclass(frozen=True)
class Downstream:
    second: int
    principal: Optional[str]


def read_exchange(entry):
    payload = entry["protoPayload"]
    if payload["methodName"] != EXCHANGE:
        raise ValueError("expected an STS ExchangeToken entry")
    status = payload.get("status", {})
    code = status.get("code", 0)
    if type(code) is not int:
        raise ValueError("expected a numeric status code")
    return Exchange(
        event_id=entry["insertId"],
        second=entry["scenarioSecond"],
        provider=payload["resourceName"],
        raw_subject=payload.get("authenticationInfo", {}).get("principalSubject", ""),
        principal=payload.get("metadata", {}).get("mapped_principal", ""),
        outcome="success" if code == 0 else "error",
    )


def candidates(entries, downstream):
    if not downstream.principal:
        return "unattributed", ()
    matches = [
        event for event in entries
        if event.outcome == "success"
        and event.principal == downstream.principal
        and 0 <= downstream.second - event.second <= LOOKBACK_SECONDS
    ]
    sources = {(event.provider, event.raw_subject) for event in matches if event.raw_subject}
    ids = tuple(event.event_id for event in matches)
    if len(sources) > 1:
        return "multiple observed source identities", ids
    if not ids:
        return "no candidate in sample", ids
    return "candidate exchanges only", ids


def sample(event_id, second, subject="workload-42"):
    return {
        "insertId": event_id,
        "scenarioSecond": second,
        "protoPayload": {
            "methodName": EXCHANGE,
            "resourceName": PROVIDER,
            "authenticationInfo": {"principalSubject": subject},
            "metadata": {"mapped_principal": PRINCIPAL},
            "authorizationInfo": [
                {"permission": "sts.identityProviders.checkLogging", "granted": False}
            ],
        },
    }


def check(label, actual, expected):
    if actual != expected:
        raise AssertionError(f"{label}: expected {expected!r}, got {actual!r}")
    print(f"{label}: {actual}")


def main():
    original = sample("issue-1", 10)
    successful = read_exchange(original)
    explicit_zero = deepcopy(original)
    explicit_zero["protoPayload"]["status"] = {"code": 0}
    failure = sample("issue-error", 9)
    failure["protoPayload"]["status"] = {"code": 13, "message": "synthetic server error"}
    failed = read_exchange(failure)
    later = Downstream(30, PRINCIPAL)

    check("logging check and omitted status", successful.outcome, "success")
    check("explicit zero status", read_exchange(explicit_zero).outcome, "success")
    check("nonzero status", failed.outcome, "error")
    check("one candidate", candidates([failed, successful], later),
          ("candidate exchanges only", ("issue-1",)))
    second = read_exchange(sample("issue-2", 15))
    check("two exchanges for one identity", candidates([successful, second], later),
          ("candidate exchanges only", ("issue-1", "issue-2")))
    collision = read_exchange(sample("issue-3", 20, "other-workload-77"))
    check("distinct external subjects", candidates([successful, collision], later),
          ("multiple observed source identities", ("issue-1", "issue-3")))
    check("missing delegation", candidates([successful], Downstream(30, None)),
          ("unattributed", ()))
    check("only failed exchange", candidates([failed], later), ("no candidate in sample", ()))
    check("outside lookback", candidates([successful], Downstream(131, PRINCIPAL)),
          ("no candidate in sample", ()))
    check("different pool", candidates([successful], Downstream(30, PRINCIPAL.replace(
          "/build-demo/", "/other-pool/"))), ("no candidate in sample", ()))
    print("10 synthetic controls passed")


if __name__ == "__main__":
    main()
