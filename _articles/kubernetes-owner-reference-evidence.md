---
title: "Kubernetes Owner References: Investigate Cascading Deletion"
description: "Follow owner UIDs, propagation policy and dependent snapshots to distinguish a completed cascade from orphaning, replacement and missing evidence."
category: cloud
tags: [Kubernetes, Cloud Security, Garbage Collection, Audit Logs, Blue Team, DFIR]
level: Beginner
updated: "2026-12-13"
translation_url: /ko/wiki/kubernetes-owner-reference-evidence/
---

A Deployment disappears from the API, yet a ReplicaSet and some Pods are still visible. Before treating them as persistence or as a cleanup failure, check which Deployment UID they referred to, which deletion policy was requested, and whether the collector could see the whole graph.

Start with [Kubernetes API audit evidence]({{ '/wiki/kubernetes-audit-evidence/' | relative_url }}) to identify the request. This chapter follows ownership between Kubernetes objects. Use [Kubernetes finalizers]({{ '/wiki/kubernetes-finalizer-deletion-evidence/' | relative_url }}) to investigate a stuck cleanup or an external resource.

## 1. Read the relationship from the dependent

An **owner reference** is a metadata entry on a dependent object. It identifies an owner by API version, kind, name and UID. A Kubernetes **UID** identifies one incarnation of an object within a cluster. A Deployment can be recreated under the same name with a new UID. Its old ReplicaSet may still point at the original UID.

A **controller** reconciles objects toward their desired state. A **garbage collector** uses ownership links to decide which Kubernetes objects are eligible for cleanup. A **label selector** helps find associated objects, while `metadata.ownerReferences` explicitly records ownership. In an ordinary Deployment, the ReplicaSet references the Deployment and each Pod references its ReplicaSet. To identify Pods affected by a deletion, follow both edges and retain each object's UID. Check all owner references because a dependent can have several owners.

<figure>
  <img src="{{ '/assets/diagrams/kubernetes-owner-reference-evidence-en.svg' | relative_url }}" alt="A Pod references a ReplicaSet by UID. The ReplicaSet points to the original Deployment UID d1. A Deployment with the same name and a new UID d2 is separate." width="640" height="402">
  <figcaption>Read the arrows from the dependent toward its owner. A name can stay the same while the identity changes.</figcaption>
</figure>

| Evidence | Meaning | What to verify next |
| --- | --- | --- |
| `ownerReferences[].uid`, `name`, `kind`, `apiVersion` | Identifies the referenced owner. | Resolve the kind's scope and verify the actual object's UID in the same cluster. |
| `ownerReferences[].controller` | Marks the managing controller reference when true. | Read the other references too. A controller flag does not show whether a dependent currently blocks deletion. |
| `ownerReferences[].blockOwnerDeletion` | Can make a dependent block foreground owner deletion. | Confirm the owner is in foreground deletion and consider whether the garbage collector is tracking that dependent. |
| `metadata.deletionTimestamp` and `finalizers` | Describe the observed object and outstanding deletion conditions. | Capture these fields on both owner and dependent. Check the controller responsible for each remaining finalizer. |
| `requestObject.propagationPolicy` in a DELETE audit | Shows the requested policy if the audit policy and stage retained the request body. | Check `dryRun` and the response, then inspect object state. Missing request content does not tell you which policy applied. |

A namespaced dependent can refer to a cluster-scoped owner or to a namespaced owner in the same namespace. An owner reference has no namespace field. A reference that resolves only to an object in another namespace is treated as absent for a namespaced dependent. The dependent becomes eligible for cleanup when all its owners are confirmed absent. A cluster-scoped dependent can refer only to cluster-scoped owners. Since v1.20, a reference from a cluster-scoped dependent to a namespaced kind is unresolvable and prevents garbage collection of that dependent. If the collector detects either invalid case, Kubernetes can emit a warning Event with reason `OwnerRefInvalidNamespace` on the dependent. Event visibility and retention affect whether you can retrieve it.

## 2. Compare three ways of deleting an owner

| Policy | What to expect | Remaining uncertainty |
| --- | --- | --- |
| `Foreground` | The API marks the owner with a deletion timestamp and `foregroundDeletion`. Tracked dependents whose reference sets `blockOwnerDeletion=true` can hold up final removal. | Dependents absent from the collector cache, for example because a kind could not be listed or watched, may escape the foreground wait. |
| `Background` | The owner can disappear before the garbage collector finishes the dependents. Finalizers and grace periods can affect timing. | An owner lookup returning 404 tells you nothing about the current dependent inventory. |
| `Orphan` | The cascade does not delete the dependents. The orphaning operation removes their reference to the deleted owner. | Independent controllers, another remaining owner or later actions can change the retained objects. Check later state and audit history. |

Background is the usual default described by the Kubernetes concepts guide. When the DELETE option is omitted, the API rules choose the default based on existing finalizers and the resource-specific default. Keep “policy unknown” when your only evidence is a metadata-level log.

### A normal foreground deletion

All names and UIDs in this example are synthetic. At 14:00 UTC, a change operator requests a non-dry-run `Foreground` DELETE for Deployment `pay-api`, UID `d1`, in `payments`. The API accepts it. An authorized read still shows `d1` with a deletion timestamp and the `foregroundDeletion` finalizer. ReplicaSet `r1` is present, points to `d1` with `blockOwnerDeletion=true` and has a terminating Pod `p1`.

At 14:02 UTC the investigation snapshots no longer show `r1` or `p1`, and a successful GET of `pay-api` returns UID `d2` after a rollout. Record that `d1` is no longer at that object name and that the listed old dependents were absent from the checked inventory at 14:02. The replacement `d2` has a new ownership graph. A DELETE response or a GET of the replacement alone would not establish the dependent state, and these Kubernetes reads cannot establish that a disk or load balancer was removed.

## 3. Collect evidence and respond

1. **Capture the request and its outcome.** In the API audit backend, match events by cluster and `auditID`. Preserve actor, impersonation when present, user agent, verb, object reference, timestamp, stage and response status. For DELETE requests, collect `DeleteOptions` and UID preconditions when a scoped `Request` or `RequestResponse` audit policy and recorded stage retain them. Verify body availability in the raw backend before querying fields. Omit broad body capture for sensitive resources and use your organization's redaction and retention policy.
2. **Build a UID inventory.** Use read-only GET or LIST in the authorized cluster and namespace. Record time, API resource, namespace, UID, all references and deletion metadata. Match reference UIDs with actual objects. A 403 records an authorization gap, not absence. A 404 may establish absence at a name and point in time after you confirm the API endpoint, namespace and authorized context. Keep permission gaps, unknown kinds and discovery or watch failures explicit.
3. **Compare with the expected controller path.** Look for healthy LIST and WATCH coverage for the implicated kinds and review control-plane or controller logs if available. Compare the first and last observation of a retained UID against expected reconciliation time. Check dependent finalizers and all remaining owners. For managed Kubernetes, record if the control-plane health data is inaccessible. Link the dependent's UID to a warning Event rather than treating any warning with a similar name as proof.
4. **Review abnormal changes and preserve evidence.** Unapproved owner-reference updates or an unexpected orphan policy can change cleanup behavior. Look for CREATE, PATCH, UPDATE and DELETE audits affecting the original UID or its dependents, compare the actor and namespace with planned changes, and retain before-and-after metadata. A retained object might also follow normal background processing, a lengthy grace period, an extra valid owner, or incomplete observation. Use the confirmed cause to restore the appropriate controller or policy and verify state again. Record external cleanup separately.

Examples for an already authorized read-only investigation, after confirming the current kubeconfig context. `get` or `list` rights must cover the API resources and namespace. Scope Events to the affected namespace and corroborate with raw state. These commands are illustrations reviewed against the docs and were not run against a live cluster.

~~~sh
kubectl get deployment pay-api -n payments -o json
kubectl get replicasets,pods -n payments -o json
kubectl get events -n payments --field-selector=reason=OwnerRefInvalidNamespace
~~~

## 4. Offline defense validation

Download the [Python lab file]({{ '/assets/downloads/kubernetes-owner-reference-lab.py' | relative_url }}) and run it with Python 3.10 or later in a directory you control. It classifies nine synthetic snapshots using only the standard library. It has no Kubernetes client and requires no network access.

~~~sh
python3 kubernetes-owner-reference-lab.py
~~~

The output checks foreground wait, incomplete collector coverage, background lag, orphaning, a same-name replacement, another still-present owner, invalid cross-namespace ownership, an unresolvable scope direction and incomplete inventory. The final line is `9/9 cases passed`. The lab provides explicit TRUE/FALSE/unknown observations for its cases. In a real investigation, the corresponding state may require several sources. The lab labels what the snapshots support and does not simulate the garbage collector.

If the file does not open, verify the file name and working directory. If an edited fixture gives the wrong result, print the original and current UIDs, namespace and owner kind scope, other owners, timestamps and read coverage. The Python lab was executed on synthetic data. Kubernetes API server behavior, controller reconciliation and audit collection were reviewed against upstream documentation without running a cluster.

## 5. Review and completion

1. **A Deployment with the same name is visible. Has the old object returned?** Compare UIDs. A different UID identifies another object.
2. **Does a surviving child prove orphaning?** Review the requested policy and post-delete references. Background lag, a second owner or another observation gap may explain the snapshot.
3. **A dependent has `blockOwnerDeletion=true`. Does it always delay the owner?** The flag applies to foreground deletion and the dependent must be in the garbage collector's cache. Check the presence of the owner and the dependent as contemporaneous observations.
4. **Can a 404 on the owner close the incident?** It covers one lookup. Verify dependent UIDs and any required external resources separately.

Complete the chapter by running the nine cases and writing a short finding with the original owner UID, the requested or unknown policy, the remaining dependent UIDs, and one outstanding check. Continue with [finalizer evidence]({{ '/wiki/kubernetes-finalizer-deletion-evidence/' | relative_url }}) when the owner or a dependent has a deletion timestamp and pending cleanup.

## Official references

Reviewed 2026-12-13. The chapter follows upstream Kubernetes documentation current at review. The invalid-namespace behavior described for cluster-scoped dependents and its warning are documented for v1.20 and later. Provider audit retention, controller visibility and configured API behavior must be checked per cluster.

- Identity, scope and reference fields. [Names and IDs](https://kubernetes.io/docs/concepts/overview/working-with-objects/names/) · [Owners and dependents](https://kubernetes.io/docs/concepts/overview/working-with-objects/owners-dependents/) · [OwnerReference API](https://kubernetes.io/docs/reference/kubernetes-api/definitions/owner-reference-v1-meta/)
- Cascades, controller cache and request options. [Garbage collection](https://kubernetes.io/docs/concepts/architecture/garbage-collection/) · [Cascading deletion](https://kubernetes.io/docs/tasks/administer-cluster/use-cascading-deletion/) · [DeleteOptions API](https://kubernetes.io/docs/reference/kubernetes-api/definitions/delete-options-v1-meta/)
- Stages, audit levels and body coverage. [Kubernetes auditing](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)
