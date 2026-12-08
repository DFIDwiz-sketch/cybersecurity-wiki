#!/usr/bin/env python3
"""Offline triage with synthetic, normalized DNS referral observations."""

from dataclasses import dataclass, replace

IN_DOMAIN = "ns1.child.parent.example."
SIBLING = "ns1.sibling.parent.example."
EXTERNAL = "ns.provider.example."
CURRENT = "192.0.2.53"
OLD = "192.0.2.54"


@dataclass(frozen=True)
class Evidence:
    relation: str
    ns_name: str
    glue: tuple
    child_addresses: tuple = ()
    # Outcome of a direct query for the expected child's apex SOA.
    child_soa: str = "not_tested"
    tc: bool = False
    # Fields represent evidence from a trusted follow-up, not parent inventory.
    full_reply: bool = False


def triage(row):
    if row.tc and not row.full_reply:
        return "obtain_complete_referral"
    if not row.glue:
        if row.relation == "in_domain":
            return "check_parent_glue_and_child_addresses"
        if row.relation == "sibling":
            return "resolve_sibling_and_check_dependency"
        return "resolve_external_name_independently"
    if row.relation == "external":
        return "verify_external_address_independently"
    if row.child_addresses and set(row.glue) != set(row.child_addresses):
        return "reconcile_address_sets"
    if row.child_soa == "non_authoritative":
        return "check_wrong_server_or_zone"
    if row.child_soa == "timeout":
        return "check_reachability"
    if row.child_soa == "authoritative":
        return "observed_working_path"
    return "query_child_authority"


def main():
    healthy = Evidence("in_domain", IN_DOMAIN, (CURRENT,), (CURRENT,), "authoritative")
    cases = (
        ("01-full-referral", healthy, "observed_working_path"),
        ("02-truncated-udp", replace(healthy, tc=True, glue=(), full_reply=False),
         "obtain_complete_referral"),
        ("03-tcp-follow-up", replace(healthy, tc=True, full_reply=True),
         "observed_working_path"),
        ("04-missing-in-domain", replace(healthy, glue=(), child_soa="not_tested"),
         "check_parent_glue_and_child_addresses"),
        ("05-outdated-glue", replace(healthy, glue=(OLD,)), "reconcile_address_sets"),
        ("06-sibling-no-glue", Evidence("sibling", SIBLING, ()),
         "resolve_sibling_and_check_dependency"),
        ("07-external-no-glue", Evidence("external", EXTERNAL, ()),
         "resolve_external_name_independently"),
        ("08-wrong-authority", replace(healthy, child_soa="non_authoritative"),
         "check_wrong_server_or_zone"),
        ("09-timeout", replace(healthy, child_soa="timeout"), "check_reachability"),
    )
    for label, observation, expected in cases:
        result = triage(observation)
        if result != expected:
            raise SystemExit(f"{label}: expected {expected}, got {result}")
        print(f"{label:<25} {result}")
    print(f"PASS {len(cases)}/{len(cases)} synthetic DNS delegation cases")


if __name__ == "__main__":
    main()
