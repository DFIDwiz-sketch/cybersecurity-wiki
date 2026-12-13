"""Interpret fictional Kubernetes cascade evidence without connecting to a cluster."""

from dataclasses import dataclass, replace


@dataclass(frozen=True)
class Snapshot:
    policy: str
    original_uid: str
    observed_owner_uid: str | None
    dependent_namespace: str | None = "payments"
    owner_kind_namespaced: bool = True
    resolved_owner_namespace: str | None = "payments"
    dependent_present: bool = True
    reference_to_original_present: bool = True
    alternate_owner_verified: bool = False
    inventory_complete: bool = True
    owner_foreground_deleting: bool = False
    blocks_owner: bool = False
    dependent_tracked_by_gc: bool | None = None


def classify(row):
    """Describe the strongest evidence in one supplied snapshot."""
    if not row.inventory_complete:
        return "inventory-incomplete"

    if row.dependent_present and row.reference_to_original_present:
        if row.owner_kind_namespaced and row.dependent_namespace is None:
            return "cluster-dependent-owner-unresolvable"
        if row.owner_kind_namespaced and row.resolved_owner_namespace != row.dependent_namespace:
            return "cross-namespace-owner-absent"
        if row.alternate_owner_verified:
            return "another-owner-present"

    if row.observed_owner_uid is not None and row.observed_owner_uid != row.original_uid:
        return "same-name-replacement"

    if (row.observed_owner_uid == row.original_uid and row.owner_foreground_deleting
            and row.dependent_present and row.reference_to_original_present and row.blocks_owner):
        if row.dependent_tracked_by_gc is True:
            return "foreground-blocker-observed"
        return "foreground-blocking-unconfirmed"

    if row.observed_owner_uid is None and row.dependent_present:
        if row.policy == "Orphan" and not row.reference_to_original_present:
            return "orphaning-consistent"
        if row.policy == "Background" and row.reference_to_original_present:
            return "background-dependent-remains"

    return "pending-more-evidence"


def main():
    # resolved_owner_namespace is synthetic inventory evidence, not a field
    # stored inside an actual ownerReference.
    foreground = Snapshot(
        "Foreground", "d1", "d1",
        owner_foreground_deleting=True, blocks_owner=True, dependent_tracked_by_gc=True,
    )
    background = Snapshot("Background", "d1", None)
    cases = [
        ("foreground blockers", foreground, "foreground-blocker-observed"),
        ("foreground cache unknown", replace(foreground, dependent_tracked_by_gc=None),
         "foreground-blocking-unconfirmed"),
        ("background owner gone", background, "background-dependent-remains"),
        ("orphan reference removed",
         replace(background, policy="Orphan", reference_to_original_present=False),
         "orphaning-consistent"),
        ("same name, new UID", replace(background, observed_owner_uid="d2"),
         "same-name-replacement"),
        ("another valid owner", replace(background, alternate_owner_verified=True),
         "another-owner-present"),
        ("owner exists only in another namespace",
         replace(background, resolved_owner_namespace="staging"), "cross-namespace-owner-absent"),
        ("cluster-scoped dependent points to namespaced kind",
         replace(background, dependent_namespace=None), "cluster-dependent-owner-unresolvable"),
        ("inventory has authorization gap", replace(background, inventory_complete=False),
         "inventory-incomplete"),
    ]
    for label, row, expected in cases:
        observed = classify(row)
        if observed != expected:
            raise SystemExit(f"{label}: got {observed!r}, expected {expected!r}")
        print(f"{label}: {observed}")
    print(f"{len(cases)}/{len(cases)} cases passed")


if __name__ == "__main__":
    main()
