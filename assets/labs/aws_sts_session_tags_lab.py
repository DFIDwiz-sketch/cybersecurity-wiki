#!/usr/bin/env python3
"""Illustrate staged session-tag evidence with fictional values, offline."""

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Case:
    name: str
    incoming: dict[str, str] = field(default_factory=dict)
    inherited: dict[str, str] = field(default_factory=dict)
    trusted_tag_source: bool = True
    grant_observed: bool = True
    resource_project: str = "atlas"


def assess(case: Case) -> tuple[str, str]:
    """Evaluate only the workshop's fixed rules on normalized evidence."""
    if case.incoming.keys() & case.inherited.keys():
        return "inherited-key conflict", "not evaluated"
    if not case.trusted_tag_source and (case.incoming or case.inherited):
        return "tag provenance rejected", "not evaluated"

    tags = case.inherited | case.incoming
    if tags.keys() != {"Project"}:
        return "tag allowlist or presence failed", "not evaluated"
    if tags["Project"] != "atlas":
        return "project value failed", "not evaluated"
    if not case.grant_observed:
        return "issuance unconfirmed", "unknown"
    outcome = "condition matches" if tags["Project"] == case.resource_project else "condition does not match"
    return "issuance observed", outcome


def main() -> None:
    cases = [
        (Case("direct authorized source", {"Project": "atlas"}),
         ("issuance observed", "condition matches")),
        (Case("source cannot be trusted", {"Project": "atlas"}, trusted_tag_source=False),
         ("tag provenance rejected", "not evaluated")),
        (Case("wrong project at issuance", {"Project": "orbit"}),
         ("project value failed", "not evaluated")),
        (Case("missing required tag"),
         ("tag allowlist or presence failed", "not evaluated")),
        (Case("unexpected extra key", {"Project": "atlas", "Other": "training"}),
         ("tag allowlist or presence failed", "not evaluated")),
        (Case("project inherited at second hop", inherited={"Project": "atlas"}),
         ("issuance observed", "condition matches")),
        (Case("explicit and inherited key collide", {"Project": "atlas"}, {"Project": "atlas"}),
         ("inherited-key conflict", "not evaluated")),
        (Case("resource has different project", {"Project": "atlas"}, resource_project="orbit"),
         ("issuance observed", "condition does not match")),
        (Case("no issuance record collected", {"Project": "atlas"}, grant_observed=False),
         ("issuance unconfirmed", "unknown")),
    ]
    for case, expected in cases:
        observed = assess(case)
        if observed != expected:
            raise AssertionError(f"{case.name}: {observed!r} != {expected!r}")
        print(f"{case.name}: {observed[0]} | {observed[1]}")
    print(f"{len(cases)} fictional cases passed")


if __name__ == "__main__":
    main()
