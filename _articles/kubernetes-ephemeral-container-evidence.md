---
title: "Kubernetes Ephemeral Containers · From API Request to Runtime Evidence"
description: "Follow an ephemeral container request through audit logs, Pod configuration and runtime status. Classify thirteen fictional cases offline."
category: cloud
tags: [Kubernetes, Cloud Security, Audit Logs, RBAC, Blue Team, DFIR]
level: Beginner
updated: "2026-12-12"
translation_url: /ko/wiki/kubernetes-ephemeral-container-evidence/
---

When a minimal application image has no diagnostic tools, an operator can request an **ephemeral container** for temporary troubleshooting inside an existing **Pod**, the unit Kubernetes schedules onto a node. As an analyst, ask three questions in order. What did the API server report? What configuration was recorded for that Pod? What did the node report about execution?

[Previous · Kubernetes API Audit Logs]({{ '/wiki/kubernetes-audit-evidence/' | relative_url }}) · [Related · Pod Security Admission]({{ '/wiki/kubernetes-pod-security-admission-evidence/' | relative_url }}) · [Next · Trace Kubernetes RBAC grants]({{ '/wiki/kubernetes-rbac-evidence/' | relative_url }})

## 1. What changes when an ephemeral container is added?

A Pod **spec** describes the desired configuration. Its **status** reports what Kubernetes has observed. Kubernetes exposes a **subresource**, a dedicated API operation on an existing object, for adding an ephemeral container. The API accepts PATCH or PUT for this subresource, which authorization identifies as `patch` or `update` on `pods/ephemeralcontainers`. Kubernetes does not restart ephemeral containers when they exit. After they are added, they cannot be changed or removed from that Pod's spec.

| Operation or container | Purpose | Where to look |
| --- | --- | --- |
| App container | Runs the application's workload | `spec.containers` and `status.containerStatuses` |
| Ordinary init container | Completes setup before app containers start | `spec.initContainers` and `status.initContainerStatuses` |
| Ephemeral container | Adds a temporary diagnostic container to an existing Pod | `pods/ephemeralcontainers`, `spec.ephemeralContainers` and `status.ephemeralContainerStatuses` |
| Exec | Requests a process in an existing container | `pods/exec` audit records and separate process telemetry if collected |

<figure>
  <img src="{{ '/assets/diagrams/kubernetes-ephemeral-container-en.svg' | relative_url }}" alt="Start with the completed API audit event and check dry run. Match the Pod UID and container name in the spec and status. Consult node records to establish activity.">
  <figcaption>The API outcome, configured container, reported execution and actual activity each need their own evidence. <a href="{{ '/assets/diagrams/kubernetes-ephemeral-container-en.svg' | relative_url }}">Open the full-size diagram</a>.</figcaption>
</figure>

## 2. Follow a normal request

Consider a fictional on-call operator approved under ticket OPS-172 to diagnose `report-0` in the `reports` namespace. The approved plan specifies the time window and diagnostic image digest.

1. **Request and decision.** Authentication identifies the caller. Authorization evaluates the specific verb, resource and namespace. Admission evaluates the resulting change. A `ResponseComplete` audit record shows HTTP 200 and the original URI has no `dryRun=All`. This establishes an API success. If the URI includes `dryRun=All`, a 2xx response may contain the Pod that would have been written, with no change persisted.
2. **Pod configuration.** A captured Pod with `metadata.uid=pod-A` lists `inspect-01` in `spec.ephemeralContainers`. If a trusted snapshot immediately before the request lacks that entry and the response or immediate subsequent snapshot contains it, the chronology supports an addition. A single later snapshot proves only that the entry was observed in that snapshot.
3. **Reported start.** A newer snapshot for `pod-A` reports the same name in `status.ephemeralContainerStatuses` with `state.running.startedAt=06:14:09Z`. The status supports a reported start. Preserve the capture time, node name, runtime `containerID` and reported `imageID` if available. The runtime's image ID representation can differ from the image reference requested in the spec.
4. **Observed activity.** Use independent runtime process, file or network records, where collected, to describe what happened. Correlate by cluster, node, container ID and time. The API caller and the person or process responsible for later activity may differ. The audit event alone cannot identify everything the container did.

## 3. What can go wrong?

A broad troubleshooting grant can let a compromised identity request additional containers in sensitive Pods. The consequences depend on namespace policy, the container's effective privileges, mounts, and runtime configuration. The use of a diagnostic image is normal during incident work, so an image name or user agent by itself has little diagnostic value. An unused permission can still warrant review.

Upstream Pod Security Standards list restrictions for ephemeral container fields. For example, Baseline prohibits a privileged ephemeral container. Before drawing conclusions about enforcement, check the namespace's admission mode, policy version and exemptions at the time of the event. An audit-mode annotation or warning can accompany a successful request. A 403 can come from authorization or an admission policy. Read the reason and decision annotations where available before assigning a cause.

## 4. Collect, detect and respond

| Question | Required source | Interpretation |
| --- | --- | --- |
| Who requested what and when? | Audit records with cluster scope, `auditID`, timestamps, `verb`, `requestURI`, `user.username`, `impersonatedUser` if present, and `objectRef` | Join stages within cluster plus audit ID. Preserve the original and effective identity when impersonation is recorded. |
| Did the requested change succeed? | `ResponseComplete`, `responseStatus.code`, original URI and policy annotations where present | Group failed, successful dry-run and successful non-dry-run requests. If the URI or final stage is missing, leave that part of the outcome open. |
| Which instance and container? | Captured response Pod or trusted Pod snapshots, Pod UID, namespace, name, and container name | Compare the UID as well as the Pod name. A replacement Pod can reuse the name. `objectRef.uid` may be absent, so seek an authoritative response or contemporaneous record. |
| What ran or changed? | Timestamped Pod status and, when collected, node or runtime telemetry | A `waiting` state or missing status leaves execution unconfirmed. A `terminated` state needs its reason, start time and corroboration, especially for startup failures. |

Start with a detection that selects `objectRef.resource=pods`, `objectRef.subresource=ephemeralcontainers` and `verb` in `patch, update` at `ResponseComplete`. Require the audit policy and exporter to retain these fields, the URI, status codes and timestamps. Investigate successful non-dry-run requests from unexpected principals, namespaces or time windows by comparing them with approved work and the authorized image list. Review repeated failures separately. In managed Kubernetes, confirm the available audit categories, stage coverage, delivery latency and retention with the provider before treating silence as evidence.

An audit level of `Metadata` omits bodies. `Request` adds the request body, and `RequestResponse` can also capture the response body for this resource operation. A PATCH body can be an array of operations or an object, depending on its format. Avoid expecting the same JSON path in all requests. Scope body logging to approved routes and preserve access controls and retention. Pod bodies can contain commands, arguments or literal environment values.

When a request lacks matching approval, preserve time-stamped audit, Pod and runtime records before remediation when possible. Ask the workload owner to confirm the change and check bindings active at the time. If compromise is supported, coordinate credential and RBAC containment with the platform team, evaluate other affected workloads, and agree on Pod replacement and service continuity. Preserve the identity of the old Pod alongside its replacement.

## 5. Offline defensive validation

Use a workstation or sandbox you control. The [Python lab file]({{ '/assets/labs/kubernetes-ephemeral-container-lab.py' | relative_url }}){: download="kubernetes-ephemeral-container-lab.py" } uses only the Python 3.10+ standard library. It processes fictional, in-memory records for one cluster and a known container name. It makes no network requests and does not create or change Kubernetes objects. Save it and run it from its download directory.

```bash
python3 kubernetes-ephemeral-container-lab.py
```

Cloud execution with Python 3.12.16 produced `13/13 fictional cases matched`. The exercise verifies the evidence classification on synthetic inputs. Kubernetes API, admission, provider logging and node runtime behavior are covered by the documentation review.

| Compare these fixtures | Expected result | What to check if it differs |
| --- | --- | --- |
| Initial stage and HTTP 403 | `outcome-unknown` and `request-failed` | Look for a completed stage and the status code before evaluating a Pod snapshot. |
| Dry run and same-name replacement | `dry-run` and `pod-identity-mismatch` | Parse the original URI's query parameters and compare Pod UIDs. |
| Matching spec, waiting and running | `spec-only`, `waiting`, `running` | Match status to the exact configured name in the same Pod. |
| Terminated without and with start time | `terminated-start-unknown` and `terminated` | Check the termination reason and start time before describing execution. |

For a negative control, copy the file and change the replacement fixture's UID to `fictional-pod-01` while keeping its expected label. The replacement case should fail and the script should exit with status 1. Restore the original and verify that it passes. If Python cannot find the file, check the download directory and filename. If the command is unavailable, check that Python 3.10 or newer is installed.

## 6. Check your understanding

1. **A 200 response includes a new entry and `dryRun=All`. What can you conclude?** The API returned a successful simulation. Neither the entry in the response nor its success proves storage or execution.
2. **A snapshot has the right name but a different UID. Can you attach its status to the request?** No. Retrieve a contemporaneous snapshot or runtime records keyed to the original Pod UID.
3. **A matching status says running. What would support a claim about commands or network activity?** Time-aligned process or network telemetry tied to the container and its node. Record the data coverage and any gaps.
4. **A 403 appears during an approved maintenance window. What should you check?** Inspect the authorization decision and denial reason, then check admission policy and namespace scope. The maintenance approval and the API's decision describe different things.

**Completion criterion.** Run all thirteen fixtures and explain, using one fictional request, how your conclusion changes as you add the response status, Pod UID and runtime evidence.

## Official references

Reviewed 2026-12-12. The scope is the upstream Kubernetes feature stable since v1.25 (2022), the core v1 Pod API and the upstream auditing and policy documentation available on the review date.

- [Ephemeral Containers · lifecycle and access control](https://kubernetes.io/docs/concepts/workloads/pods/ephemeral-containers/)
- [Pod v1 API · schema, status and subresource operations](https://kubernetes.io/docs/reference/kubernetes-api/core/pod-v1/)
- [Auditing · stages, levels and policy](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)
- [Kubernetes API Concepts · dry run](https://kubernetes.io/docs/reference/using-api/api-concepts/#dry-run)
- [Pod Security Standards · privilege restrictions](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
