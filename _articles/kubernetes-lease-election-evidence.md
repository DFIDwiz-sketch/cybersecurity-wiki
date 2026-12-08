---
title: "Kubernetes Lease · Investigating Leader Handoffs"
description: "Read a leader election Lease, correlate API and workload evidence, and investigate ten offline audit cases."
category: cloud
tags: [Kubernetes, Cloud Security, Audit Logs, RBAC, Blue Team, DFIR]
level: Beginner
updated: "2026-12-08"
translation_url: /ko/wiki/kubernetes-lease-election-evidence/
---

**Learning path** · [Kubernetes API audit logs]({{ '/wiki/kubernetes-audit-evidence/' | relative_url }}) → Lease leader handoffs → [Kubernetes API watch continuity]({{ '/wiki/kubernetes-watch-continuity-evidence/' | relative_url }}).

A controller stops reconciling invoices for 20 seconds. The current Lease names replica B, and one API call returned HTTP 409. To reconstruct the outage, ask three questions. Who wrote to the Lease? Which holder did the API record? When did each replica actually perform work?

## 1. Why a controller needs a Lease

A **controller** repeatedly compares desired and actual state and acts on the difference. Teams may run replicas for availability while assigning some work to one leader. A **Lease** is a namespaced `coordination.k8s.io/v1` API object that the participants use as a shared record. Kubernetes also uses Lease objects for node heartbeats and API-server identities. First identify the component that owns the Lease and the purpose of its namespace and name.

This chapter covers classic Lease-based leader election using the Kubernetes 1.36 documentation and a client-go 0.36.x implementation example. Different applications can choose different timeouts, release behavior and lock identities. Check the installed component and its settings before applying observations to coordinated leader election or other Lease uses.

<figure>
  <img src="{{ '/assets/diagrams/kubernetes-lease-election-en.svg' | relative_url }}" alt="Trace a Lease incident by checking the API writer and result, the object UID and holder, and finally the replicas' logs and task outcomes." width="490" height="400">
  <figcaption>Figure 1. API responses, Lease state and workload effects answer different questions. An incident timeline needs all three where available.</figcaption>
</figure>

| Evidence | What it tells you | What to compare |
| --- | --- | --- |
| `metadata.uid` and `resourceVersion` | UID identifies an object instance. The version identifies its observed revision. | A new UID under the same name starts a new object history. Treat versions as opaque tokens. |
| `spec.holderIdentity` | Identifier recorded by the participating client. | Map it to deployment and replica records. Use the audit identity to identify the API writer. |
| `acquireTime` and `renewTime` | Acquisition and last renewal timestamps supplied through the Lease. | Compare with API timestamps and replica logs. Client-go observes changes and uses elapsed time on the observing client. |
| `leaseDurationSeconds` and `leaseTransitions` | Wait duration for takeover and a client-maintained transition count. | Compare with the component's configuration and prior values for the same UID. A counter delta cannot identify intermediate holders. |
| Audit `user`, `impersonatedUser`, response and stage | The request's actor, any impersonated identity and how the API handled the operation. | Several replicas may share a service account. Correlate with runtime evidence before identifying a particular process. |

## 2. What a normal handoff looks like

1. Replica A records ownership and regularly renews it. Replica B reads the Lease and observes the record changing. A refresh can change the object revision and `renewTime` while the holder and transition counter stay the same.
2. A stops renewing. In classic client-go, a contender uses its local elapsed time since it last observed the record change to decide when it can attempt acquisition. The leader's renewal deadline, the lease duration and the retry period serve different purposes. The API does not automatically remove an expired Lease.
3. B updates the Lease. If two contenders update from the same old version, the API can accept one update and return 409 Conflict for the stale one. A successful update by B gives you an observed holder change after comparing the same UID before and after.
4. B starts processing. Compare A's last completed task and B's first completed task using the same task ID space. Many clients coordinate through the Lease, but client-go does not enforce fencing. Fencing means that the downstream system rejects operations from a former leader. Investigate overlapping writes using application logs and downstream transaction records.

**Fictional UTC timeline.** At 10:00:00 the Lease for `lab-ops/invoice-reconciler` shows replica A and transition count 2. A rollout stops A. At 10:00:20 a successful write records B and count 3 for the same UID. Another contender's update returns 409 around the same time. The last committed invoice by A is at 10:00:01 and the first by B at 10:00:23. The Lease and audit records support a handoff. The task records bound the observed processing gap. For certainty about duplicate work, compare transaction IDs and assess what the task logging covers.

## 3. Investigate unexpected changes and failure to renew

A controller service account normally has write access to its election record. Overbroad access or a compromised authorized identity can also write it. The effects may include interrupted progress, unexpected holder values or two replicas doing work concurrently. A rolling restart, lost API connectivity, large API latency, or an RBAC regression can produce some of the same signals.

| Trigger for review | Evidence to collect and action |
| --- | --- |
| Successful write by an unexpected identity, including impersonation | Preserve the audit record, object copies and relevant RoleBinding changes. Compare the actor and effective identity with the controller deployment and approved change records. Confirm scope before revoking unauthorized grants or replacing compromised credentials. |
| Repeated 403 for the normal writer or an unusual gap in renewals | Check authorization details, recent role changes, pod restarts and API latency. Confirm collector health and coverage before treating missing records as a stopped workload. |
| 409 near a handoff | Find the successful update and correlate replica logs. Repeated conflicts outside the normal baseline justify checking lock sharing, replica churn and API health. |
| Delete or a new UID under the same name | Save both histories and check rollout, uninstall or recovery activity. Avoid resetting the Lease during diagnosis while the old replicas can still act. Check external side effects and involve the controller owner. |

For audit collection, begin with `Metadata` at `ResponseComplete` for `create`, `update`, `patch`, `delete` and `deletecollection` on API group `coordination.k8s.io`, resource `leases`, in the relevant namespaces. Retain UTC timestamps, `auditID`, `objectRef`, `requestURI`, actor fields and response code. Keep creation and collection deletion in a scoped first pass even when the name is absent from `objectRef`. Count each request once per cluster. Inspect `requestURI` for server dry-run and use `RequestResponse` only where permitted and scoped if you need returned Lease fields. Where audit bodies are unavailable, preserve timestamped Lease responses and component logs. A patch request may contain only the attempted change. A delete response can precede disappearance. Check provider support, audit rule precedence, retention and delivery before interpreting a gap.

In an approved environment you can take a read-only snapshot using `kubectl -n lab-ops get lease invoice-reconciler -o yaml`. This requires the correct context and `get` access to that named Lease. Substitute the namespace and name from your runbook. Retain collection time and the object UID along with the response. A single snapshot gives one observed state. Follow the watch continuity chapter to assess gaps between snapshots.

## 4. Offline practice with synthetic evidence

Download [kubernetes-lease-evidence.py]({{ '/assets/labs/kubernetes-lease-evidence.py' | relative_url }}){: download="kubernetes-lease-evidence.py"}. Use Python 3.8+ in your own training workspace. The script reads only embedded fixtures, needs no packages or cluster access, and makes no network requests.

```bash
python3 kubernetes-lease-evidence.py
```

Before running it, predict the classifications for the 409, the successful Metadata-only write and the same name with a new UID. Expect `PASS 10/10 synthetic audit cases`. Cases 03 and 09 both carry a new holder in the response. Check their request URI and explain why the dry-run result cannot establish persistence. Case 06 has an allowed original actor paired with an unexpected impersonated identity. Ask what independent evidence would identify the workload and establish whether it acted.

If the command fails to open a file, check that your terminal is in the download directory and that the file kept its `.py` extension. If an assertion reports a different classification, compare the fixture's stage, status, request URI, effective writer, UID and holder in that order. The script is a training exercise on a single Lease with a prior object supplied by the fixture. A production detector needs approved per-Lease baselines, missing-field handling, a time window and coverage checks.

**Validation.** The original offline exercise ran on Python 3.12. The cluster examples are fictional and the kubectl command was reviewed against upstream documentation. The lesson does not report a live Kubernetes, managed audit backend or controller failover test.

## 5. Check your understanding

1. **Holder changes under the same UID and the API reports a successful non-dry-run update. Has B handled an invoice?** You have evidence that the API recorded B. Check B's processing logs and the invoice transaction to establish work.
2. **A 409 and a successful update arrive within one second. Which record proves that the rejected contender took over?** The 409 records a conflict. Compare the successful response with the prior object, and then correlate workload logs.
3. **The transition counter drops from 3 to 0 under a new UID. Did the old object roll back?** The name refers to a new object instance. Reconstruct the deletion and creation separately, and determine whether they were authorized.

You have completed the lesson when you can label all ten records, distinguish writer from holder, separate recreation from renewal using UID and name, and explain what evidence is needed to confirm a processing gap or overlap.

## Official references

Reviewed on 2026-12-08. The scope is Kubernetes 1.36 and client-go 0.36.x for the implementation example. Match sources and configuration to the version your component runs.

- [Kubernetes 1.36 · Lease uses and leader election](https://v1-36.docs.kubernetes.io/docs/concepts/architecture/leases/)
- [Kubernetes API · Lease v1 fields and operations](https://kubernetes.io/docs/reference/kubernetes-api/coordination/lease-v1/)
- [Kubernetes API concepts · Update conflicts and dry-run](https://kubernetes.io/docs/reference/using-api/api-concepts/)
- [Kubernetes client-go v0.36.0 · Leader election implementation](https://github.com/kubernetes/client-go/blob/v0.36.0/tools/leaderelection/leaderelection.go)
- [Kubernetes · Audit policy, stages and levels](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)
