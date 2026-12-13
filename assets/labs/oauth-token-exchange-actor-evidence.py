#!/usr/bin/env python3
"""Review invented post-validation claim dictionaries without handling tokens."""

from copy import deepcopy

TOKEN_ISSUER = "https://login.example.test"
WORKLOAD_ISSUER = "https://workload.example.test"
ALLOWED_ACTOR = (WORKLOAD_ISSUER, "report-worker")


def review(validation_succeeded, claims):
    """Evaluate one fictional delegated route before object-level permissions."""
    if not validation_succeeded:
        return "token-not-validated"
    if claims.get("iss") != TOKEN_ISSUER:
        return "wrong-token-issuer"
    if claims.get("sub") != "user-17":
        return "subject-not-approved"

    audience = claims.get("aud")
    if isinstance(audience, str):
        audience = [audience]
    if not isinstance(audience, list) or "reports-api" not in audience:
        return "wrong-audience"

    scope = claims.get("scope", "")
    if not isinstance(scope, str) or "report.read" not in scope.split():
        return "missing-scope"

    actor = claims.get("act")
    if not isinstance(actor, dict) or not actor.get("iss") or not actor.get("sub"):
        return "current-actor-required"
    if (actor["iss"], actor["sub"]) != ALLOWED_ACTOR:
        return "current-actor-not-approved"
    return "delegated-route-gate-passed"


def principal(subject, issuer=WORKLOAD_ISSUER):
    return {"iss": issuer, "sub": subject}


def main():
    original = {
        "iss": TOKEN_ISSUER,
        "sub": "user-17",
        "aud": "reports-api",
        "scope": "report.read",
        "act": {**principal("report-worker"), "act": principal("frontend")},
    }
    grant = "delegated-route-gate-passed"
    cases = [
        ("approved current actor", True, original, grant),
        ("audience list and historical actor", True,
         {**original, "aud": ["reports-api"],
          "act": {**principal("report-worker"), "act": principal("retired-worker")}},
         grant),
        ("approved actor only in history", True,
         {**original, "act": {**principal("other-worker"), "act": principal("report-worker")}},
         "current-actor-not-approved"),
        ("actor name from wrong issuer", True,
         {**original, "act": principal("report-worker", "https://other.example.test")},
         "current-actor-not-approved"),
        ("credential issued to billing", True, {**original, "aud": "billing-api"},
         "wrong-audience"),
        ("scope substring does not qualify", True, {**original, "scope": "report.read.extra"},
         "missing-scope"),
        ("claims available but validation failed", False, original, "token-not-validated"),
        ("unexpected token issuer", True, {**original, "iss": "https://other.example.test"},
         "wrong-token-issuer"),
        ("may_act without current actor", True,
         {**original, "act": None, "may_act": principal("report-worker")},
         "current-actor-required"),
        ("unknown subject", True, {**original, "sub": "user-20"}, "subject-not-approved"),
    ]
    passed = 0
    for name, validated, claims, expected in cases:
        before = deepcopy(claims)
        actual = review(validated, claims)
        if actual == expected and claims == before:
            print(f"PASS {name}: {actual}")
            passed += 1
        else:
            print(f"FAIL {name}: got {actual}, expected {expected}")
    print(f"{passed} synthetic cases passed.")
    return 0 if passed == len(cases) else 1


if __name__ == "__main__":
    raise SystemExit(main())
