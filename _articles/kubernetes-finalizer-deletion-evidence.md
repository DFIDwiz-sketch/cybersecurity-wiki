---
title: "Kubernetes Finalizers · Follow a Deletion to Completion"
description: "Correlate a DELETE response, object UID, finalizers, controller activity and external inventory before calling cleanup complete."
category: cloud
tags: [Kubernetes, Finalizers, Audit Logs, Cloud Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-02"
translation_url: /ko/wiki/kubernetes-finalizer-deletion-evidence/
---

An operator deletes an object and sees a successful response. Minutes later, it still appears in Kubernetes. Later it disappears, but the external allocation it managed still exists. These observations answer separate questions: did the API accept the request, did the original object leave the API, and did the controller clean up the resources it owned? Start with [Kubernetes API audit evidence]({{ '/wiki/kubernetes-audit-evidence/' | relative_url }}) if audit stages are new to you.

## 1. What holds a deletion open?

A **finalizer** is a key in `metadata.finalizers`. It gives a controller a chance to finish cleanup before the API removes an object. The key identifies an obligation. It contains no executable instructions. The API server records deletion intent with `metadata.deletionTimestamp`. A controller can then do its work and remove its key. There can be several finalizers, and the API does not enforce their order. Once deletion is underway, existing keys can be removed but new keys cannot be added. An object may also have other deletion gates, such as a grace period on a resource that supports graceful termination.

| Evidence | What it shows | What else to verify |
|---|---|---|
| `DELETE` response such as 202 Accepted | The API accepted the operation in the finalizer path. | Check whether it was a dry run and whether the same object was marked for deletion. |
| Object UID plus deletion timestamp and finalizers | The same object is still visible, is marked for deletion and has outstanding keys. | Identify which controller owns each key and what work it attempted. |
| `ownerReferences` and propagation policy | How dependent Kubernetes objects relate to their owner and how garbage collection handles deletion. | Check dependent objects separately. These relationships do not by themselves prove that cloud resources were removed. |
| Object lookup and external inventory | Whether the original object was observed and whether a specific external resource remains. | Confirm the cluster, namespace, resource type, UID, external ID and observation time. A 403 leaves object state unknown. |

With foreground cascading deletion, Kubernetes adds the `foregroundDeletion` finalizer while processing applicable blocking dependents. Background cascading deletion allows dependent cleanup after the owner is removed, subject to other deletion gates. A custom finalizer might cover resources entirely outside Kubernetes, such as addresses allocated by a cloud controller. Its removal does not independently demonstrate what an external API did.

## 2. Follow a normal cleanup

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/kubernetes-finalizer-deletion-evidence.svg' | relative_url }}" width="360" height="328" alt="An accepted delete leaves the original UID marked for deletion. The owning controller confirms cleanup and removes its finalizer. Verify that the old object is gone and independently check the external resource.">
  <figcaption>Example for one object and one external allocation. Follow the UID through the API and the allocation ID through the provider inventory.</figcaption>
</figure>

In a fictional namespace, a custom `Allocation` named `example` has UID `uid-a`. Its controller creates external allocation `alloc-17` and registers the finalizer `lab.example/allocation-cleanup`. A non-dry-run DELETE returns 202. A direct GET still returns UID `uid-a` with a deletion timestamp and that key. The controller observes this state, releases `alloc-17`, checks the provider result, and removes its key. A later GET returns 404. An independently authorized provider inventory lookup scoped to `alloc-17` confirms the resource is absent. If the workload is recreated under the name `example`, it has a different UID. Record the old ID before determining whether a later object is related.

On a cluster you own or are authorized to inspect, this read-only example displays three fields. Substitute the approved context and namespace, and a resource that is actually registered. The example assumes a namespaced `allocations.lab.example` resource exists and the identity has GET permission. Preserve the exact error or result rather than treating a failing command as a blank snapshot.

```sh
kubectl --context lab -n sandbox get allocations.lab.example example \
  -o jsonpath='{.metadata.uid}{"\n"}{.metadata.deletionTimestamp}{"\n"}{.metadata.finalizers}{"\n"}'
```

The interval between the first marked snapshot and the first confirmed absence bounds what you observed. It does not give an exact removal time. An authorized watch can narrow it when the collector preserves continuous coverage and handles watch restarts correctly.

## 3. Collect, detect and respond

1. **Record the request and its target.** Preserve the audit ID, actor, request time and URI, verb, resource, namespace, stage, and response code. Join stages of one request by audit ID and look separately for controller updates or patches. `ResponseComplete` ends the response. To see a request body or a response object, the configured audit level and backend must record it. Metadata-level records can support timing and actor comparison while leaving the patch body unknown. Check server-side dry-run markers wherever recorded. Limit access to captured event bodies.
2. **Trace the object and the owning controller.** Collect repeated read-only snapshots of UID, deletion timestamp, finalizers and applicable owner references. Check the controller's readiness and logs, identity, API permissions, retries, and provider errors. Match its reconciliation to the original UID and any provider operation or allocation ID. If a dependency blocks foreground deletion, verify it in the appropriate namespace and resource type. Missing logs can reflect retention, filtering or audit delivery gaps.
3. **Distinguish delay from misuse.** A failing controller, lack of permissions or a provider outage can keep a key in place. A finalizer that disappears without supporting cleanup evidence can warrant investigation, especially alongside an unexpected actor, a relevant write and an external resource that still exists. Check the approved change record and controller identity first. A stale object alone is insufficient to attribute interference. Track time since deletion and group repeated delays by key and controller before setting a rule threshold.
4. **Restore cleanup and verify the outcome.** Prefer restoring the controller, permission or provider path needed for safe reconciliation. An administrative removal of a key can leave data or infrastructure behind if the obligation was not satisfied. Preserve the snapshots and audit records, coordinate any exception with the owner, and verify the old UID and provider item separately. See [Kubernetes admission evidence]({{ '/wiki/kubernetes-admission-webhook-evidence/' | relative_url }}) if a controller write is rejected.

## 4. Offline practice · Nine deletion snapshots

Download <a href="{{ '/assets/labs/kubernetes-finalizer-deletion-evidence/deletion-snapshots.csv' | relative_url }}" download>deletion-snapshots.csv</a> in an authorized Python 3 environment. Each fictional row combines a delete response, later read and independent external check for one case. The 404 cases assume an authorized lookup against the right cluster, namespace, resource and name with an observed original UID. `external` is scoped to one known resource ID. `unknown` includes missing inventory, unconfirmed scope and unavailable access. A blank timestamp on a failed read is not evidence that the object was unmarked.

Save the code as `review_deletion.py` next to the CSV. Run `python3 review_deletion.py deletion-snapshots.csv`.

```python
import csv
import sys


def classify(row):
    delete, read = int(row["delete_code"]), int(row["get_code"])
    finalizers = int(row["finalizer_count"])
    if finalizers < 0 or row["dry_run"] not in {"yes", "no"}:
        raise ValueError("invalid snapshot")
    if delete not in {200, 202}:
        return "inspect-delete-response"
    if row["dry_run"] == "yes":
        return "dry-run-no-persisted-change"
    if read not in {200, 404}:
        return "object-read-inconclusive"
    if read == 404:
        return {
            "unknown": "api-absent-cleanup-unverified",
            "absent": "api-absent-and-cleanup-confirmed",
            "present": "api-absent-external-resource-remains",
        }[row["external"]]
    if not row["old_uid"] or not row["observed_uid"]:
        return "object-identity-inconclusive"
    if row["old_uid"] != row["observed_uid"]:
        return "same-name-different-object"
    if not row["deletion_timestamp"]:
        return "check-request-and-timing"
    if finalizers:
        return "waiting-on-finalizers"
    return "deletion-marked-check-other-gates"


with open(sys.argv[1], newline="", encoding="utf-8") as file:
    results = [(row["case"], classify(row)) for row in csv.DictReader(file)]
for case, result in results:
    print(case, result)
```

| Case | Expected label | Next evidence |
|---|---|---|
| blocked | `waiting-on-finalizers` | Check the owning controller and dependency. |
| grace | `deletion-marked-check-other-gates` | Check grace or state timing. The fixture does not prove which gate applies. |
| gone-unverified | `api-absent-cleanup-unverified` | Check the external inventory. |
| gone-verified | `api-absent-and-cleanup-confirmed` | Preserve both sightings and the checked external ID. |
| recreated | `same-name-different-object` | Trace the old UID's cleanup independently of the replacement. |
| read-denied | `object-read-inconclusive` | Obtain an authorized read. |
| preview | `dry-run-no-persisted-change` | Find a real request before asserting a state change. |
| delete-denied | `inspect-delete-response` | Review the API error and relevant audit stage. |
| gone-residue | `api-absent-external-resource-remains` | Confirm the external ID and escalate to the resource owner. |

If the replacement is classified as the original, compare UIDs before reading finalizers. As a negative control, change the first row's finalizer count to `-1`. The program should exit nonzero before printing labels. All nine rows and the negative control were executed with Python. Kubernetes and kubectl behavior were reviewed against documentation.

## 5. Check your understanding

1. **A 202 DELETE succeeded. Is the object gone?** The response confirms acceptance of the request. Use a subsequent authorized read and the original UID to establish presence or absence.
2. **A later GET returns the same name with another UID. Did deletion roll back?** The new UID identifies another object. Investigate the earlier UID and separately check its external allocations.
3. **The old object returns 404 and the provider lookup was denied. Is cleanup complete?** API absence and provider access are separate observations. External cleanup remains unverified.

Finish when you can reproduce all nine labels and the invalid-input rejection, and can name one source for API acceptance, one for object identity, and one for external cleanup.

## Official references

Reviewed December 2, 2026. These are the upstream Kubernetes documentation pages available at review. Verify provider-specific control-plane collection and controllers against the cluster's installed version.

- Finalization and deletion, including `deletionTimestamp`, 202 and server-side dry-run semantics. [Finalizers](https://kubernetes.io/docs/concepts/overview/working-with-objects/finalizers/), [Kubernetes API concepts](https://kubernetes.io/docs/reference/using-api/api-concepts/)
- Owner references, foreground and background propagation, and blocking dependents. [Garbage collection](https://kubernetes.io/docs/concepts/architecture/garbage-collection/)
- Request stages, audit levels and collection requirements. [Kubernetes auditing](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)
- Object UID and read-only JSONPath output. [Object names and IDs](https://kubernetes.io/docs/concepts/overview/working-with-objects/names/), [kubectl JSONPath support](https://kubernetes.io/docs/reference/kubectl/jsonpath/)

## Trace the deleted owner and its dependents by UID

[Kubernetes owner references and cascading deletion]({{ '/wiki/kubernetes-owner-reference-evidence/' | relative_url }}) compares replacement, foreground waits, background cleanup and orphaning.
