---
title: "Kubernetes PodDisruptionBudget · Investigate a Blocked Eviction"
description: "Separate eviction admission, Pod termination and service recovery, then distinguish budget rejections from other HTTP 429 responses using offline evidence."
category: cloud
tags: [Kubernetes, PodDisruptionBudget, Audit Logs, Availability, Blue Team, DFIR]
level: Beginner
updated: "2026-12-04"
translation_url: /ko/wiki/kubernetes-pdb-eviction-evidence/
---

A node upgrade stalls after the first Pod leaves. The next Eviction API call returns HTTP 429. Should the team wait for a replacement, investigate API overload, or stop an unexpected maintenance job? The answer depends on the recorded cause, what the budget controller had observed, and whether the service was actually recovering.

## 1. What the budget protects

A **Pod** is the unit Kubernetes schedules and runs. A **replica** is one copy of an application workload. A **node drain** prepares a node for work such as an upgrade by making it unschedulable and removing eligible Pods. When drain uses the **Eviction API**, each request asks the API server to begin graceful termination of a Pod if policy permits. The audit action is normally `create` on the core `pods/eviction` subresource. The request body uses the `policy/v1` Eviction kind.

A **PodDisruptionBudget (PDB)** is a namespaced policy. Its label selector chooses Pods in that namespace. Different workloads can share incidental labels, so verify that the selector picks the intended Pods and inspect their owner references. Use either `minAvailable` (how many healthy Pods should remain) or `maxUnavailable` (how many of the intended replicas may be unavailable, with the supported controller and selector setup). Percentages round up. With one intended replica, `maxUnavailable: "30%"` can therefore permit loss of that one replica. Budget design starts with the application's capacity or quorum requirements.

| Event or operation | How the PDB applies | Evidence to collect |
|---|---|---|
| API eviction during planned maintenance | API checks applicable budgets for the target Pod. | Eviction audit result and cause, selected Pods and budget status. |
| Direct Pod or workload deletion | This path can proceed independently of the budget. | Delete audit records, target UID, owner references and change approval. |
| Controller-driven rollout | Unavailable Pods count toward the budget. The workload's own rollout strategy governs its updates. | Workload revision and strategy, owner chain, replica readiness. |
| Node crash or resource pressure | The PDB cannot prevent these disruptions. Resulting unavailability reduces later headroom. | Node conditions, kubelet or provider evidence, affected UIDs and readiness. |

## 2. Follow a normal maintenance sequence

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/kubernetes-pdb-eviction-evidence.svg' | relative_url }}" width="336" height="316" alt="An eviction request reaches the API server. A budget-related 429 leads to checking the reported cause and budget state. After an accepted request, track the old Pod UID, replacement readiness and service telemetry.">
  <figcaption>Follow the API response, the Pod lifecycle and the service outcome separately.</figcaption>
</figure>

Consider a fictional Deployment with three Ready replicas of `checkout` in `store`, and a PDB with `minAvailable: 2`. The disruption controller uses the selected Pods and their state to report `expectedPods: 3`, `currentHealthy: 3`, `desiredHealthy: 2`, and `disruptionsAllowed: 1`. A normal live eviction for a healthy Pod receives HTTP 200. The old Pod is marked for deletion and the kubelet begins termination. An entry in `status.disruptedPods` can indicate an accepted eviction that the budget controller has yet to observe as marked for deletion. It uses the Pod's name, so correlate it to the UID separately.

A second request for a healthy Pod can be refused while only two replicas are Ready. When a replacement becomes Ready and the controller updates the budget, another eviction may be allowed. Observe the replacement's UID even if it has the same name as a previous Pod. Verify EndpointSlice readiness and service success rate within the same time window to evaluate recovery. HTTP 200 on the first request gives evidence of the API decision. Dry-run success changes no persisted state. Neither form of success establishes that termination, replacement scheduling, endpoint convergence or service recovery finished.

## 3. Read the 429 and check status freshness

- **Start with the API response.** Upstream Kubernetes v1.36.0 can report `DisruptionBudget` in the structured Status cause under `details.causes[].reason`. Preserve the cause's message and the response time. A budget still being processed and a reconciled budget with insufficient healthy Pods can both produce this cause. Other 429s may come from API rate limiting. If the cause is unavailable, keep the source of the 429 unresolved and check control-plane or gateway telemetry before assigning it.
- **Locate the matching budget as it existed then.** Compare Pod labels and namespace with all candidate selectors. Compare `status.observedGeneration` with `metadata.generation` before trusting `disruptionsAllowed`. Also inspect `DisruptionAllowed` conditions and collection time. Equal generations establish that the spec generation was observed. Pod state can still change after a snapshot, and a sync failure can invalidate health counts. Overlapping budgets for one Pod can produce an HTTP 500, which calls for evidence of overlap rather than inference from the status code.
- **Check the target Pod's state and unhealthy Pod policy.** A running Pod without Ready=True is handled according to `unhealthyPodEvictionPolicy`. The default `IfHealthyBudget` allows that Pod's eviction if the application meets its healthy count. `AlwaysAllow` allows eviction of that unhealthy running Pod even when the budget's health target is unmet. Evaluate this policy with the application owner. A snapshot of `disruptionsAllowed: 0` alone does not predict every eviction result.
- **Follow the replacement.** Failed scheduling, readiness-probe failure, a long grace period or reduced node capacity can explain why headroom did not return. Correlate scheduler or kubelet evidence with the old and new UIDs and the workload revision. See [Pod probe evidence]({{ '/wiki/kubernetes-probe-evidence/' | relative_url }}) and [EndpointSlice routing evidence]({{ '/wiki/kubernetes-endpointslice-routing-evidence/' | relative_url }}).

For legacy investigations, `policy/v1beta1` PDBs stopped being served in v1.25. An empty selector `{}` under `policy/v1` matches all Pods in the namespace. The same empty selector under `v1beta1` matched none. A missing selector matches none in either version. Confirm the submitted version before interpreting a historical manifest.

## 4. Collect and respond

1. Preserve the complete audit record for `ResponseComplete` when available. Preserve cluster and namespace, audit ID, server time, caller and any impersonation, request URI, verb, top-level resource and subresource, response code and structured causes, and dry-run indicators. An authorized auditor should verify that audit rules include core `pods/eviction` separately from `pods`, and include relevant budget and workload changes. Metadata-level collection does not preserve the full response body. Upstream audit events can carry structured Status in `responseStatus`. A managed export may omit details, and dry-run settings can also be in the request body. Preserve approved client/API response evidence when these details are missing. See [Kubernetes API audit logs]({{ '/wiki/kubernetes-audit-evidence/' | relative_url }}).
2. Group recurring rejections by cluster, namespace, workload, maintenance identity and time. Link to the change ticket, compare health across the maintenance window, and check whether readiness recovers between retries. Investigate unexpected identities or direct deletions alongside budget edits, label changes, deployment updates and service degradation. A valid credential can be misused to disrupt availability, and a bad selector can delay unrelated maintenance even without misuse. A source IP, User-Agent, unexpected timing, or HTTP status alone cannot establish a compromise.
3. If replicas are being lost or the origin of maintenance is unclear, coordinate with the workload and platform owners to pause the operation. Preserve audit records and snapshots before changing policy. Validate recovery from Ready Pods, endpoint membership and service telemetry, then confirm the approved maintenance conditions before resuming. Review who can create evictions, delete Pods and change budget policy as distinct capabilities. The [finalizer guide]({{ '/wiki/kubernetes-finalizer-deletion-evidence/' | relative_url }}) covers what to check if a Pod accepted for termination remains visible.

## 5. Authorized offline exercise

Download [pdb-eviction-cases.json]({{ '/assets/labs/kubernetes-pdb-eviction-evidence/pdb-eviction-cases.json' | relative_url }}) and [review-pdb-evictions.py]({{ '/assets/labs/kubernetes-pdb-eviction-evidence/review-pdb-evictions.py' | relative_url }}). Use Python 3.9 or newer. The supplied JSON contains **fictional audit excerpts and normalized snapshots**. Each case is independent. For dry run the fixture uses a URI query parameter. In production check the request body and any approved client record as well. The script reads a local file and neither contacts a cluster nor simulates an actual Kubernetes server.

~~~sh
python3 review-pdb-evictions.py pdb-eviction-cases.json
~~~

Before running it, write down the API outcome, what the budget snapshot can support, and what still needs independent evidence.

| Case | Expected API classification | Defensible conclusion |
|---|---|---|
| A | `accepted` | Live eviction accepted. A terminating target and unready replacement do not yet establish recovery. |
| B | `pdb-rejected` | Cause identifies the budget. The snapshot also shows zero headroom at the observed generation. |
| C | `429-unresolved` | Response details are absent. Look for throttling telemetry or a preserved response. |
| D | `pdb-rejected` | Cause identifies the budget. Generation mismatch prevents using the snapshot count as current headroom. |
| E | `dry-run-accepted` | API accepted a dry run. No persisted change follows from that request. |
| F | `direct-delete` | Different API path. Inspect workload health and authorization evidence separately. |
| G | `api-error` | 500 alone does not prove overlapping selectors. Collect policy and response details. |
| H | `outcome-unobserved` | RequestReceived does not establish a result. Find the completion stage or another source. |

Python 3.12 ran the script against the supplied fixture. Check that it prints eight distinct case IDs and the classifications above. If Python cannot locate the input, use the directory containing both downloads and verify the names. If the editor saved the JSON as HTML, download it again and check that it begins with `[`. A live cluster, managed audit pipeline, and workload recovery were not exercised.

## 6. Check your reasoning

1. **Two 429s occurred minutes apart. Do they have the same cause?** Check each structured response and its time. Matching status codes do not join two causes.
2. **A PDB shows two healthy Pods, a desired count of two and one allowed disruption. Its observed generation is behind the object's generation. Can you trust the allowance?** Wait for a reconciled snapshot and verify the request's actual result separately.
3. **An accepted live eviction now shows as terminating. Is the service back to capacity?** Check the replacement UID and Ready condition, EndpointSlice state and service success or latency. Termination alone establishes only one phase.

**Completion criterion.** Classify all eight rows, identify the additional evidence needed for C and H, and write a two-sentence handoff for D that states the confirmed API outcome and why the budget snapshot needs refreshing.

## Official references

Reviewed 2026-12-04. This chapter uses upstream `policy/v1` behavior, with Kubernetes v1.36.0 source for the specific structured Status cause and audit serialization. Confirm provider and version specifics for your cluster.

- [Kubernetes API-initiated Eviction](https://kubernetes.io/docs/concepts/scheduling-eviction/api-eviction/) · eviction response codes and termination.
- [Kubernetes Disruptions](https://kubernetes.io/docs/concepts/workloads/pods/disruptions/) and [PDB configuration](https://kubernetes.io/docs/tasks/run-application/configure-pdb/) · budget scope, selectors, rounding and unhealthy Pod policy.
- [PDB v1 API reference](https://kubernetes.io/docs/reference/kubernetes-api/policy/pod-disruption-budget-v1/) and [v1.25 migration guide](https://kubernetes.io/docs/reference/using-api/deprecation-guide/#poddisruptionbudget-v125) · status field meanings and historical selector behavior.
- [Eviction implementation, v1.36.0](https://github.com/kubernetes/kubernetes/blob/v1.36.0/pkg/registry/core/pod/storage/eviction.go#L413-L456), [audit implementation, v1.36.0](https://github.com/kubernetes/kubernetes/blob/v1.36.0/staging/src/k8s.io/apiserver/pkg/audit/request.go), and [Kubernetes auditing](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/) · evidence collection and version-specific response shape.

## Identify what stopped

[Investigate Kubernetes container termination]({{ '/wiki/kubernetes-container-termination-evidence/' | relative_url }}). Compare container termination with node-pressure eviction and check whether a new Pod UID appeared.
