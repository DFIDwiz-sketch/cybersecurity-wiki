"""Review the synthetic OAuth introspection timeline. No network is used."""

import argparse
import json
from pathlib import Path


def classify(case):
    """Apply the fictional ledger API's documented policy."""
    result = case.get("result")
    if case.get("status") != 200 or not isinstance(result, dict):
        return "status-unavailable"
    if result.get("active") is False:
        return "inactive"
    if result.get("active") is not True:
        return "status-unavailable"

    now = case["request_second"]
    expires = result.get("exp")
    cached = case["source"] == "cache"
    if cached:
        deadline = case.get("cache_until")
        filled = case.get("cached_at")
        if None in (deadline, filled, expires) or not filled <= now:
            return "status-unavailable"
        if now >= min(deadline, expires):
            return "cached-result-expired"
    elif expires is not None and now >= expires:
        return "token-expired"

    audience = result.get("aud")
    audiences = [audience] if isinstance(audience, str) else audience or []
    if "ledger-api" not in audiences:
        return "audience-denied"
    if "reports.read" not in result.get("scope", "").split():
        return "scope-denied"

    revoked = case.get("revocation")
    if cached and revoked and revoked["token_ref"] == case["token_ref"]:
        if filled < revoked["confirmed_at"] <= now:
            return "cached-allow-after-revocation"
    return "allow"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cases", type=Path)
    args = parser.parse_args()
    for case in json.loads(args.cases.read_text(encoding="utf-8")):
        finding = classify(case)
        print(f"{case['id']} {finding} | observed={case['observed_api_status']}")


if __name__ == "__main__":
    main()
