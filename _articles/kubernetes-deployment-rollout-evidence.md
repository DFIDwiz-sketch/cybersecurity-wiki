---
title: "Kubernetes Deployment Rollout · Verify the Revision and the Serving Pods"
description: "Trace a pod template through ReplicaSets, generation-aware status and request evidence. Diagnose a stalled rollout without mistaking old capacity for a new release."
category: cloud
tags: [Kubernetes, Kubernetes Deployments, Cloud Security, Audit Logs, Blue Team, DFIR]
level: Beginner
updated: "2026-12-16"
translation_url: /ko/wiki/kubernetes-deployment-rollout-evidence/
---

A release pipeline says its update succeeded. The Deployment is still marked Available, yet users sometimes get the previous version. To establish what shipped, answer three questions in order. Did the API accept the intended template? Did the controller finish rolling out that revision? Which Pods served the requests you observed?

Start with [Pod readiness and probes]({{ '/wiki/kubernetes-probe-evidence/' | relative_url }}) if the difference between Running, Ready and Available is unfamiliar.

## 1. Follow the controller chain

A **Deployment** records the desired state for a replicated application. Its Pod template (`.spec.template`) describes the Pods it wants. It manages **ReplicaSets**, which in turn maintain Pods. In a RollingUpdate, the controller usually increases the new ReplicaSet and decreases old ones in stages. `maxSurge` limits temporary extra replicas and `maxUnavailable` limits how much availability may be lost during the update. An overlap between two revisions can be expected. A template change triggers a rollout. A change to the desired replica count alone does not.

A **generation** identifies a version of the Deployment's desired state for controller observation. Compare `metadata.generation` with `status.observedGeneration` from the same object. If the observed generation is missing or behind, its status cannot settle the current change. A **revision** is the Deployment's rollout history number for a Pod template. A scaling update can advance generation without creating a new revision. A rollback restores an earlier Pod template as the current desired template, and its new rollout can have a later revision number. Historical ReplicaSets can be cleaned up according to `revisionHistoryLimit`. A revision number cannot identify the application artifact by itself.

Use the Deployment's **UID** to identify the object lifetime. Join the ReplicaSet's controller owner reference to that UID and the Pod's controller owner reference to the ReplicaSet UID. A recreated Deployment can have the same namespace and name with a different UID. Labels help find candidates, but ownership and runtime image identity must be checked separately.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/kubernetes-deployment-rollout-evidence-en.svg' | relative_url }}" alt="An API template write leads to controller observation, then a ReplicaSet and Pods. Readiness and endpoint observations are combined with request evidence before concluding which revision served traffic.">
  <figcaption>The API write, controller result, eligible endpoints and observed request are separate checkpoints. Record the cluster, namespace, UIDs and time as you move between them.</figcaption>
</figure>

## 2. Read status in the right order

| Evidence | What it establishes | Next check |
| --- | --- | --- |
| Deployment spec and API audit | The intended template and, if fields were captured, the accepted write | Verify object UID, template or digest, and approval |
| Observed generation | Whether controller status covers the desired state in this snapshot | Compare revision and replica counters |
| Updated and available replicas | Updated counts Pods with the desired template; Available counts qualifying Pods across the Deployment | Check old replicas and confirm new Pods link to the target ReplicaSet |
| Progressing condition | The reason can distinguish current progress, completion or deadline failure | Check the observed generation, revision, condition reason and time |
| EndpointSlice plus request observation | Eligible backends at a point in time, and which revision handled an instrumented request | Verify target UID, time and route coverage |

An Available replica has stayed Ready for at least `minReadySeconds`. Total `availableReplicas` can include old Pods during an update. `Available=True` represents the strategy's minimum availability, while `Progressing=True` can mean progress is underway or the rollout completed. Read its reason. `NewReplicaSetAvailable` indicates completion when current; the condition can remain True even if availability later gets worse. For a steady, non-paused rollout to a positive replica target, corroborate completion with fresh generation, updated and available counts at the desired size, and no old active replicas. Old terminating Pods can still be visible. An EndpointSlice candidate can lag or differ from the path a request actually took.

## 3. Work through a normal release and a stalled release

In this fictional example the `web` Deployment has three replicas, a strategy of `maxSurge=1` and `maxUnavailable=0`, and revision 8 serving traffic. A write at 11:02 UTC requests a new image digest. Until the status reflects its new generation, retain the previous status as historical evidence. Once revision 9 is progressing, a snapshot can legitimately show four active replicas, one updated and three available. Those three could all be revision 8. At 11:05, the controller sees three active, updated and available replicas, with revision 8 scaled to zero active replicas. Read the Pod image IDs and correlate a tagged, permitted test request with an application log containing the Pod UID. This gives evidence about that request, even when another zone or client path has yet to be tested.

In a stalled rollout, quota can prevent new Pod creation, or a new Pod can fail scheduling, image pull, startup or readiness. Find the first stage that failed by inspecting the new ReplicaSet's events, then the Pod conditions and container status if a Pod exists. `ProgressDeadlineExceeded` reports a lack of rollout progress when the deadline applies. The built-in controller reports the condition and keeps reconciling. Any automatic recovery needs a separate controller or pipeline. A paused Deployment is not checked against the progress deadline while paused.

## 4. Collect and respond

1. **Establish intent and the API result.** Save the approved change ID, expected digest, cluster and namespace. For audit, look for successful create, update or patch on `apps/deployments` around the window. Match time, audit ID, authenticated principal, object and response status. A metadata-only policy cannot show the template diff; correlate trusted object snapshots or audit request/response bodies if authorized and actually collected. Capture only necessary fields and honor log retention and access controls.
2. **Trace current rollout state.** Save generation, observed generation, revision, strategy, pause flag, counters and condition timestamps. Join Deployment → ReplicaSet → Pod by controller owner UID. Compare each approved image reference with the corresponding runtime container's `imageID`; retain the full identifier and interpret it using the container runtime and registry metadata. A pull failure or pending rollout has different evidence from an unexpected serving version.
3. **Check the request path.** Save the matching Service's EndpointSlices and endpoint target UIDs. Examine application, proxy or mesh telemetry with request ID, time and Pod identity where available. An authorization event or image reference does not establish which Pods received traffic. Inspect the paths that matter, and separate untested paths from those tested and found healthy.
4. **Triage and recover.** Treat an unexpected successful template change as a candidate for review. Match it to approved automation, the desired digest and later runtime evidence. A concurrent HPA scale operation or controller status write is a separate action. Preserve pre-rollback spec and status, then use the approved deployment workflow to restore the intended template if needed. Re-check the resulting revision, old and new Pod populations, and permitted functional requests after recovery. A rollback of the Deployment template does not roll back database changes or separate objects.

### Optional read-only collection in an approved namespace

The example assumes your current context points at the approved cluster and that `web` in `demo` is the Deployment and Service you intend to review. Replace these names and `9` with the verified target. You need authorized get/list access to these objects and watch on the Deployment for the last command. Save each timestamp independently; multiple API reads are not one atomic snapshot. Commands were checked against Kubernetes documentation and were not executed against a cluster for this chapter.

```sh
kubectl config current-context
kubectl -n demo get deployment web -o json
kubectl -n demo get rs,pods -o json
kubectl -n demo get endpointslices -l kubernetes.io/service-name=web -o json
kubectl -n demo rollout status deployment/web --revision=9 --timeout=90s
```

Ordinary `rollout status` follows the latest rollout if one starts during the watch. The pin reports when another revision supersedes the one being watched. A watch error, timeout or missing RBAC permission needs separate interpretation from a recorded progress deadline failure. Use narrow selectors in larger namespaces, then confirm UID membership instead of trusting labels alone.

## 5. Offline exercise · read nine evidence snapshots

<a href="{{ '/assets/labs/kubernetes-deployment-rollout-review.py' | relative_url }}" download>Download the Python exercise</a>

Run `python3 kubernetes-deployment-rollout-review.py` with Python 3.10 or later. The bundled normalized fixtures use invented values. The exercise needs no cluster connection, credentials or third-party libraries. Expect nine `PASS` lines and exit status 0. In `healthy-old-capacity`, an Available Deployment still has old replicas. In `only-endpoint`, controller completion and eligibility leave serving unverified. In `matching-request`, a known application request ties a Pod to the desired ReplicaSet UID. If a result differs, first check UID, generation and revision, then old replicas, availability and whether a request was actually observed. The exercise is a teaching classifier for rolling updates with a positive target. It models selected checks and does not implement the Kubernetes controller or ingest Kubernetes JSON directly.

## 6. Review questions and completion

- **Generation advances and revision does not. Is that contradictory?** No. A scale-only change can change the desired state without changing the Pod template.
- **Available is True with three ready old Pods and one updated Pod. Did the new version finish?** The old Pods can satisfy minimum availability. Check the observed generation, revision and counts for the new template.
- **Pinned rollout succeeds but only EndpointSlices were saved. Can you name a Pod that served a user's request?** Use request-level evidence to make that claim. EndpointSlices show backends that the control plane knows about, not an individual delivery.

You are done when you can identify the target object lifetime, explain which phase produced each record, reproduce the nine cases, and state the request paths that remain unverified. Continue with [EndpointSlice backend and port evidence]({{ '/wiki/kubernetes-endpointslice-routing-evidence/' | relative_url }}) for a closer look at Service routing.

## Official sources

Reviewed 2026-12-16. Scope: current Kubernetes documentation for `apps/v1`, the generated kubectl reference and opt-in API auditing. Product behavior was reviewed from these sources and the invented lab was executed offline.

- [Deployments](https://kubernetes.io/docs/concepts/workloads/controllers/deployment/) covers template updates, availability, progress deadlines and history.
- [Deployment apps/v1 API](https://kubernetes.io/docs/reference/kubernetes-api/apps/deployment-v1/) defines the status fields used here.
- [kubectl rollout status](https://kubernetes.io/docs/reference/kubectl/generated/kubectl_rollout/kubectl_rollout_status/) documents default tracking, revision pinning and timeout.
- [Auditing](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/) and [object names and UIDs](https://kubernetes.io/docs/concepts/overview/working-with-objects/names/) describe what API evidence can identify.
