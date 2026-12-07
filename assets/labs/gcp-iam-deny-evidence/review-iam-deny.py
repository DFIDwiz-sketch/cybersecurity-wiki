#!/usr/bin/env python3
"""Offline allow-and-deny evidence exercise; does not evaluate CEL or query Google Cloud."""
from dataclasses import dataclass
from typing import Optional, Tuple


@dataclass(frozen=True)
class Rule:
    attachment_in_path: bool = True
    principal_matches: bool = True
    permission_matches: bool = True
    principal_excepted: bool = False
    permission_excepted: bool = False
    condition: str = "unconditional"

    def blocks(self):
        if self.condition not in {"unconditional", "true", "false", "unevaluable"}:
            raise ValueError(f"Unsupported synthetic condition state: {self.condition}")
        return (
            self.attachment_in_path
            and self.principal_matches
            and self.permission_matches
            and not self.principal_excepted
            and not self.permission_excepted
            and self.condition != "false"
        )


@dataclass(frozen=True)
class Request:
    allow_grant: Optional[bool]
    deny_view_complete: bool = True
    rules: Tuple[Rule, ...] = ()


def review(request):
    if any(rule.blocks() for rule in request.rules):
        return "applicable-deny"
    if not request.deny_view_complete or request.allow_grant is None:
        return "policy-evidence-incomplete"
    if not request.allow_grant:
        return "no-allow-grant"
    return "passes-modeled-iam-checks"


def main():
    cases = [
        ("ancestor-deny", Request(True, rules=(Rule(),)), "applicable-deny"),
        ("scope-other-project", Request(True, rules=(Rule(attachment_in_path=False),)),
         "passes-modeled-iam-checks"),
        ("different-permission", Request(True, rules=(Rule(permission_matches=False),)),
         "passes-modeled-iam-checks"),
        ("exception-without-grant", Request(False, rules=(Rule(principal_excepted=True),)),
         "no-allow-grant"),
        ("exception-other-deny", Request(True, rules=(Rule(principal_excepted=True), Rule())),
         "applicable-deny"),
        ("permission-exception", Request(True, rules=(Rule(permission_excepted=True),)),
         "passes-modeled-iam-checks"),
        ("tag-condition-false", Request(True, rules=(Rule(condition="false"),)),
         "passes-modeled-iam-checks"),
        ("tag-condition-unevaluable", Request(True, rules=(Rule(condition="unevaluable"),)),
         "applicable-deny"),
        ("policy-visibility-gap", Request(True, deny_view_complete=False),
         "policy-evidence-incomplete"),
    ]
    for name, request, expected in cases:
        actual = review(request)
        if actual != expected:
            raise SystemExit(f"{name}: expected {expected}; got {actual}")
        print(f"{name}: {actual}")


if __name__ == "__main__":
    main()
