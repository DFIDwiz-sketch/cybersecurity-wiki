---
title: "Kubernetes HPA · Trace a Scaling Decision to Ready Pods"
description: "Explain an autoscaler's recommendation, distinguish controller and manual scale writes, and locate capacity gaps between the API and serving replicas."
category: cloud
tags: [Kubernetes, Autoscaling, Audit Logs, Cloud Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-14"
translation_url: /ko/wiki/kubernetes-hpa-scale-evidence/
---

A deployment has six desired replicas but only three available. The HorizontalPodAutoscaler (HPA) may have changed the target correctly while Pod creation, scheduling, or startup failed downstream. In another case, a deployment pipeline may have overwritten the HPA's desired count. A useful incident timeline separates the metric decision, the write that changed the target, and the capacity that actually became available.

This chapter uses an `autoscaling/v2` HPA targeting a Deployment. The HPA is a control loop: it periodically reads configured metrics and the target's scale, then may update the target through its `scale` subresource. The Deployment and ReplicaSet controllers reconcile the declared target into Pods. Those Pods still need admission, scheduling, startup and a ready state.

<figure>
  <img src="{{ '/assets/diagrams/kubernetes-hpa-scale-en.svg' | relative_url }}" width="640" height="420" alt="Metrics feed the HPA recommendation, policy limits apply, then the scale request changes the Deployment target. The workload path continues through Pod creation, scheduling and readiness. A separate audit trail records who submitted a scale change.">
  <figcaption>Identify the first incomplete stage before attributing a capacity gap to the autoscaler.</figcaption>
</figure>

## Read each value at its own boundary

| Source | What it says | What to compare |
| --- | --- | --- |
| HPA specs and `status.currentMetrics` | Configured targets and the latest metric observations reported by HPA. CPU utilization expressed as a percentage uses the requested CPU as its denominator. | The actual metric type, related resource requests, metric age, completeness and adapter health. |
| HPA `status.desiredReplicas` and `status.currentReplicas` | The last desired count calculated and the scale of the target as last observed by the autoscaler. | The target's current replica request and resource history. Neither HPA field measures serving Pods. |
| HPA `status.conditions` | `AbleToScale` describes ability to work with the target scale and conditions that may delay it. `ScalingActive` describes whether scaling can be calculated and is active. `ScalingLimited` indicates a constrained recommendation. | Read `reason`, `message` and timestamps. If provided, compare `status.observedGeneration` to `metadata.generation` before treating status as current for the spec. A condition's last transition time is not a history of replica writes. |
| Deployment `spec.replicas` or Scale `spec.replicas` | The requested replica count at the time read. | An API audit write or retained object versions to attribute the change. |
| Deployment `status.readyReplicas` and `status.availableReplicas` | Ready Pods and Pods that meet the Deployment's availability threshold, including `minReadySeconds` when configured. | ReplicaSet and Pod state. Ready counts do not directly measure successful end-user requests. |

## Follow a healthy scale-up and an incomplete rollout

Suppose the target has three replicas and the HPA's CPU target is 60% of requested CPU. In a synthetic example, each eligible Pod uses 120m CPU against a 100m request, so observed utilization is 120%. With complete metrics and no applicable constraints, the base recommendation is `ceil(3 × 120 ÷ 60) = 6`. If `maxReplicas` is five, that recommendation cannot produce a desired scale above five. The Kubernetes controller also considers tolerance, missing and not-yet-ready Pods, scaling policies, and stabilization. The formula alone does not predict every observed decision.

If a second metric cannot be read and the readable metrics suggest scaling down, Kubernetes documents that it skips the scale-down. It can still scale up when an available metric calls for an increase, subject to the normal rules and limits. A missing metric does not equal zero load. A CPU utilization target can be undefined for Pods without the required CPU requests.

1. At 09:00 UTC, the fictional HPA reports six desired replicas. An audit event records a successful write to the Deployment's `scale` subresource from the configured controller identity. A retained response or object observation shows `spec.replicas=6`. This establishes a target change.
2. At 09:01, the Deployment still shows three ready replicas. The ReplicaSet shows Pod creation errors and the cluster's audit and Event data support a resource quota rejection for attempted creates. Investigate the admission constraint and resource use. Increasing the HPA cap will not make these rejected Pods appear.
3. In a separate example, the same count returns to three after a successful write to the Deployment itself from an automation identity. An applied manifest with `spec.replicas` or a manual scale update can contend with the autoscaler. Match the actor, write contents, time and workload identity before concluding that this happened. The latest HPA snapshot cannot attribute that other write.

## Collect and investigate defensively

Use only an approved cluster context and read access appropriate for the namespace. These example commands display live objects and a recent Event view. They do not retrieve historical audit records. The account needs the corresponding read permissions, including separate `get` access to `deployments/scale` for the raw request.

```bash
kubectl -n demo get hpa report-hpa -o yaml
kubectl -n demo describe hpa report-hpa
kubectl -n demo get deployment reports -o yaml
kubectl -n demo get --raw /apis/apps/v1/namespaces/demo/deployments/reports/scale
kubectl -n demo get events --sort-by=.metadata.creationTimestamp
```

1. **Establish the target and sample times.** Keep cluster, namespace, workload name and UID, the HPA `scaleTargetRef`, and observation timestamps in UTC. Correlate ReplicaSets to the Deployment and Pods to their ReplicaSet. During a rollout, Pods from old and new ReplicaSets can coexist. Do not count matching names across UIDs or assume snapshots were atomic.
2. **Read metric and controller evidence.** Record metric type, target, last value and time, relevant resource requests, HPA limits and behaviour, reasons, and any condition or API read error. For resource metrics check the `metrics.k8s.io` API if deployed; custom and external metric APIs require the corresponding adapters. Compare with the expected load and configured requests. Unexpected metric or target changes can move the decision, but an odd value is not proof of manipulation.
3. **Attribute writes on both paths.** With API auditing enabled and retained, look at successful `update` and `patch` operations on `deployments/scale` and on `deployments` itself. Review `objectRef`, `user`, any impersonation information, audit stage, `auditID` and `responseStatus.code`. Where `ResponseComplete` was retained, distinguish a completed response from a received request. Metadata-level audits can identify the request and outcome but cannot establish the replica value from a missing body. Request bodies require appropriate `Request` or `RequestResponse` coverage. If authorised and available, correlate with retained object versions and deployment logs. An audit identity identifies a credential, which may belong to a controller or pipeline.
4. **Follow capacity below the target.** If the target increased, check Deployment and ReplicaSet conditions, Pod creation, scheduler decisions, image pulls and readiness. Events can expire or be aggregated. For a proven anomaly, preserve audit and metric evidence and coordinate corrections with workload, metric or admission owners based on the stage that failed. [ResourceQuota]({{ '/wiki/kubernetes-quota-evidence/' | relative_url }}) and [probe evidence]({{ '/wiki/kubernetes-probe-evidence/' | relative_url }}) cover two common downstream boundaries.

[Kubernetes API audit evidence]({{ '/wiki/kubernetes-audit-evidence/' | relative_url }}) explains audit policy, stage and the distinction between authorization and outcomes.

## Run the offline evidence exercise

Use Python 3.9+ on a self-owned or explicitly approved system. [Download the Python exercise]({{ '/assets/labs/kubernetes-hpa-scale-evidence.py' | relative_url }}) and run it from the download folder.

```bash
python3 kubernetes-hpa-scale-evidence.py
```

Expect 10 `PASS` lines and `10 synthetic cases passed.` The fixtures cover base calculation, caps, handling incomplete metric inputs for direction, stale or unreported HPA generation, conflicting writes and the desired-to-available gap. The review uses synthetic observations and an intentionally narrow calculation. It does not simulate the full HPA controller, call a cluster or test `kubectl`. Real controller and audit behaviour is covered by the official documentation.

If a result differs, first check current count, metric units and positivity of the target, then the generation, source and time of each evidence item. For a capacity gap, check that the desired and available counts come from the same workload snapshot. A missing audit body is not a replica value of zero.

## Check your understanding

1. **Can six desired replicas prove that the service has six available Pods?** No. Follow the target through Pod creation, scheduling, startup and availability.
2. **The known metric recommends scale-down and another configured metric is unavailable. Should you expect the lower value to be applied?** No. Under the documented multi-metric rule, the error prevents that scale-down.
3. **A `deployments/scale` request succeeded. Can you identify the human who changed the replica count?** The audit record identifies the credential and any recorded impersonation context. Trace a controller, service account or pipeline to its own records for further attribution.
4. **What does HPA status with an older observed generation establish?** It describes a reconciliation of an older spec. Compare it with the current generation before using it to explain a new policy.

Finish when you can reproduce ten checks and write a timeline distinguishing the HPA result, the API write and the evidence of serving capacity.

## Official references

Reviewed 2026-12-14. Scope covers `autoscaling/v2` and the current Kubernetes upstream HPA, Deployment and audit documentation. Managed distributions can differ in configuration and logging coverage.

- Control loop, metric handling, limits and manifest interactions. [Kubernetes HPA concepts](https://kubernetes.io/docs/concepts/workloads/autoscaling/horizontal-pod-autoscale/)
- Status conditions and their interpretation. [HPA walkthrough](https://kubernetes.io/docs/tasks/run-application/horizontal-pod-autoscale-walkthrough/)
- Deployment and readiness lifecycle. [Kubernetes Deployments](https://kubernetes.io/docs/concepts/workloads/controllers/deployment/)
- Audit stages and levels. [Kubernetes Auditing](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)

## Continue from capacity to a release

[Verify the Deployment rollout revision and serving Pods]({{ '/wiki/kubernetes-deployment-rollout-evidence/' | relative_url }}).
