#!/usr/bin/env python3
"""Practice reading normalized Deployment evidence in fictional snapshots."""

from dataclasses import dataclass, replace


@dataclass(frozen=True)
class Snapshot:
    uid: str = "deployment-a"
    generation: int = 21
    observed_generation: int | None = 21
    revision: int = 9
    desired: int = 3
    active: int = 3
    updated: int = 3
    available: int = 3
    paused: bool = False
    progress_reason: str = "NewReplicaSetAvailable"
    eligible_pods: tuple[str, ...] = ()
    request_pod: str | None = None
    # Owner UID pairs derived from verified controller references.
    pod_owners: tuple[tuple[str, str], ...] = ()
    replica_set_owners: tuple[tuple[str, str], ...] = ()


def review(snapshot, expected_uid, expected_revision, expected_replica_set):
    """Return a rollout assessment and separate request-level evidence."""
    if snapshot.uid != expected_uid:
        return "different-object", "unverified"
    if snapshot.observed_generation != snapshot.generation:
        return "waiting-for-controller", "unverified"
    if snapshot.revision != expected_revision:
        return "different-revision", "unverified"
    if snapshot.paused:
        return "paused", "unverified"
    if snapshot.progress_reason == "ProgressDeadlineExceeded":
        return "deadline-exceeded", "unverified"
    if snapshot.updated != snapshot.desired or snapshot.active != snapshot.updated:
        return "replacing-replicas", "unverified"
    if snapshot.available < snapshot.desired:
        return "awaiting-availability", "unverified"

    replica_set = dict(snapshot.pod_owners).get(snapshot.request_pod)
    owner = dict(snapshot.replica_set_owners).get(replica_set)
    if replica_set == expected_replica_set and owner == expected_uid:
        return "controller-complete", "target-request-observed"
    return "controller-complete", "unverified"


def main():
    ready = Snapshot(
        eligible_pods=("pod-new-a",),
        pod_owners=(("pod-new-a", "rs-new"), ("pod-other", "rs-other")),
        replica_set_owners=(("rs-new", "deployment-a"), ("rs-other", "deployment-b")),
    )
    cases = [
        ("recreated-object", replace(ready, uid="deployment-b"),
         ("different-object", "unverified")),
        ("stale-status", replace(ready, observed_generation=20),
         ("waiting-for-controller", "unverified")),
        ("superseding-revision", replace(ready, revision=10),
         ("different-revision", "unverified")),
        ("healthy-old-capacity", replace(ready, active=4, updated=1),
         ("replacing-replicas", "unverified")),
        ("waiting-for-availability", replace(ready, available=2),
         ("awaiting-availability", "unverified")),
        ("deadline", replace(ready, progress_reason="ProgressDeadlineExceeded"),
         ("deadline-exceeded", "unverified")),
        ("only-endpoint", ready, ("controller-complete", "unverified")),
        ("matching-request", replace(ready, request_pod="pod-new-a"),
         ("controller-complete", "target-request-observed")),
        ("unrelated-replica-set", replace(ready, request_pod="pod-other"),
         ("controller-complete", "unverified")),
    ]
    failures = 0
    for name, snapshot, expected in cases:
        actual = review(snapshot, "deployment-a", 9, "rs-new")
        if actual == expected:
            print(f"PASS {name}: {', '.join(actual)}")
        else:
            print(f"FAIL {name}: expected {expected}, got {actual}")
            failures += 1
    return int(failures > 0)


if __name__ == "__main__":
    raise SystemExit(main())
