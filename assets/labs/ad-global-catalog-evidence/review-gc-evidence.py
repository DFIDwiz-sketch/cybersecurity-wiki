#!/usr/bin/env python3
"""Compare synthetic observations from a GC and the object's domain."""
from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class Observation:
    scope_complete: bool = True
    domain_object_found: bool = True
    gc_id: str = "lab-object-17"
    domain_id: str = "lab-object-17"
    pas_member: Optional[bool] = True
    gc_value: Optional[str] = None
    domain_value: Optional[str] = "standard"
    filter_requires_attribute: bool = False


def review(case):
    if not case.scope_complete:
        return "incomplete-search"
    if not case.domain_object_found:
        return "object-not-verified-in-domain"
    if case.gc_id and case.gc_id != case.domain_id:
        return "different-objects"
    if case.pas_member is False:
        if case.filter_requires_attribute and not case.gc_id:
            return "non-pas-filter-can-exclude-object"
        if case.gc_id and case.gc_value is None and case.domain_value is not None:
            return "consistent-with-pas-projection"
    if not case.gc_id:
        return "gc-object-gap-needs-investigation"
    if case.gc_value is None and case.domain_value is not None:
        return "inspect-schema-permissions-and-replication"
    if case.gc_value is None and case.domain_value is None:
        return "attribute-not-observed-in-either-view"
    if case.gc_value != case.domain_value:
        return "values-differ-check-replication-and-query-context"
    return "value-agreement"


def main():
    cases = [
        ("matched", Observation(gc_value="standard"), "value-agreement"),
        ("outside-pas", Observation(pas_member=False), "consistent-with-pas-projection"),
        ("filter-outside-pas", Observation(pas_member=False, gc_id="", filter_requires_attribute=True),
         "non-pas-filter-can-exclude-object"),
        ("incomplete-page", Observation(scope_complete=False), "incomplete-search"),
        ("same-name-different-id", Observation(gc_id="lab-object-29"), "different-objects"),
        ("stale-or-context-mismatch", Observation(gc_value="previous"),
         "values-differ-check-replication-and-query-context"),
        ("pas-member-missing", Observation(), "inspect-schema-permissions-and-replication"),
        ("neither-returned-value", Observation(domain_value=None),
         "attribute-not-observed-in-either-view"),
        ("gc-object-missing", Observation(gc_id=""), "gc-object-gap-needs-investigation"),
    ]
    for name, case, expected in cases:
        actual = review(case)
        if actual != expected:
            raise SystemExit(f"{name}: expected {expected}; got {actual}")
        print(f"{name}: {actual}")


if __name__ == "__main__":
    main()
