#!/usr/bin/env python3
"""Review fictional, pre-evaluated IAM permissions boundary evidence."""

from dataclasses import dataclass, replace
from typing import Optional


@dataclass(frozen=True)
class Review:
    identity_allow: bool = True
    version_at_request: Optional[str] = "v1"
    boundary_allows_in_version: Optional[bool] = True
    explicit_deny: bool = False
    other_layers_checked: bool = True
    same_account_identity_path: bool = True
    service_result: str = "not_observed"


def review(item):
    # Inputs have already been scoped to one action, resource and context.
    if item.explicit_deny:
        policy = "explicit_deny"
    elif not item.same_account_identity_path or not item.other_layers_checked:
        policy = "outside_model"
    elif not item.identity_allow:
        policy = "identity_allow_missing"
    elif item.version_at_request is None or item.boundary_allows_in_version is None:
        policy = "historical_boundary_unknown"
    elif not item.boundary_allows_in_version:
        policy = "boundary_allow_missing"
    else:
        policy = "identity_path_allows"
    return policy, item.service_result


def main():
    base = Review()
    cases = (
        ("01-baseline-read", replace(base, service_result="success"),
         ("identity_path_allows", "success")),
        ("02-boundary-blocks", replace(base, boundary_allows_in_version=False, service_result="denied"),
         ("boundary_allow_missing", "denied")),
        ("03-boundary-is-not-a-grant", replace(base, identity_allow=False),
         ("identity_allow_missing", "not_observed")),
        ("04-same-arn-new-default", replace(base, version_at_request="v2"),
         ("identity_path_allows", "not_observed")),
        ("05-today-version-only", replace(base, version_at_request=None, boundary_allows_in_version=None,
                                          service_result="denied"),
         ("historical_boundary_unknown", "denied")),
        ("06-applicable-explicit-deny", replace(base, explicit_deny=True),
         ("explicit_deny", "not_observed")),
        ("07-resource-policy-path", replace(base, same_account_identity_path=False),
         ("outside_model", "not_observed")),
        ("08-other-controls-unchecked", replace(base, other_layers_checked=False,
                                                service_result="success"),
         ("outside_model", "success")),
    )
    for label, item, expected in cases:
        actual = review(item)
        if actual != expected:
            raise SystemExit(f"{label}: expected {expected}, got {actual}")
        print(f"{label}: {' | '.join(actual)}")
    print(f"PASS {len(cases)}/{len(cases)} synthetic boundary cases")


if __name__ == "__main__":
    main()
