---
title: "Kubernetes Container Termination · Investigate Exit Code 137"
description: "Use Pod UIDs, previous container status and node evidence to distinguish restarts, OOM kills and evictions."
category: cloud
tags: [Kubernetes, Cloud Security, Linux, Blue Team, DFIR]
level: Beginner
updated: "2026-12-13"
translation_url: /ko/wiki/kubernetes-container-termination-evidence/
---

A checkout workload reports exit code `137`. One replica is healthy again and another has disappeared. Before raising a memory limit or opening an intrusion case, determine what ended: one process, a container instance, or the whole Pod. Then look for the evidence that explains why.

## 1. Read the identity before the exit code

A **Pod** is the Kubernetes unit scheduled to one node. It can have several **containers**. The **kubelet**, the agent on that node, asks the **container runtime** to start and stop them. A replacement **container instance** can run inside the same Pod. When a workload controller replaces the Pod itself, the new object has a different **UID**, even if its name is reused.

An **exit code** is a numeric completion result. A **signal** is a notification sent to a process by the operating system or another process. A typical graceful stop asks the runtime to send a stop signal, often `SIGTERM`, so the application can finish work and clean up. With a graceful Pod termination, the runtime can send `SIGKILL` to remaining processes after the grace period. Bash represents death by signal 9 as 128 + 9, or 137. A program can also explicitly return 137. Check what the runtime or reporter actually captured before interpreting the number.

<figure>
  <img src="{{ '/assets/diagrams/kubernetes-container-termination-en.svg' | relative_url }}" alt="Compare Pod UIDs first. The same UID with a changed container ID shows a new instance. A different UID shows Pod replacement. Correlate runtime, kubelet, kernel or audit evidence to find the cause." width="620" height="320">
  <figcaption>Pod identity defines the scope of the change. The records around the termination explain the cause.</figcaption>
</figure>

| Observation | What it answers | What to check next |
| --- | --- | --- |
| Same Pod UID, same container name, different container IDs | The container ran as another instance inside that Pod. | Compare termination time, current start time and restart policy. |
| Different Pod UID | A different Pod object was observed. | Check owner references, controller revision, and evidence for the old UID. |
| `state.terminated` or `lastState.terminated` | Captured details for a terminated current instance or a previous instance, respectively. | Read `containerID`, `reason`, `exitCode`, optional `signal`, `startedAt` and `finishedAt`. |
| Pod phase `Running` and container reason `CrashLoopBackOff` | A Pod's high-level phase can coexist with an individual container waiting between restart attempts. | Read the previous termination and logs. The backoff describes a delay. |
| Increasing `restartCount` | The kubelet reports restarts for that container. | Compare samples for the same Pod UID and container name. The count can reset after state loss, including some node restarts. |

For ordinary application containers start with `status.containerStatuses`. If a named container is missing, check `initContainerStatuses` (which also holds native sidecars defined as restartable init containers) and `ephemeralContainerStatuses`. Use the applicable restart policy. The examples below use ordinary Linux application containers in a Deployment. Container-level rules and feature availability vary with version and configuration.

## 2. Follow a normal restart and a replacement

These UTC records are **synthetic**. IDs are shortened here. Preserve full values in an investigation.

| Time | Recorded observation | Interpretation |
| --- | --- | --- |
| 02:14:04 | Pod UID `u-a`, container `checkout` instance `c-1` finished with code 1 and logged a configuration parse error. | Application failure is supported for that instance. |
| 02:14:17 | UID `u-a` reports instance `c-2` running and `lastState.terminated.containerID=c-1`. | The kubelet started another instance in the same Pod. Under `Always`, even exit 0 can lead to restart. |
| 03:01:00 | Approved rollout audit shows a Deployment change, and the old Pod has a deletion timestamp. Its application logs completion of graceful shutdown. | This is consistent with an intended workload change. The audit request and shutdown are separate records. |
| 03:01:24 | Same Deployment lineage, new replica UID `u-b`, a healthy backend and normal request error rates. | The controller supplied a new Pod. Serving health is corroborated by traffic data. |

## 3. Separate memory pressure, probes and unauthorized changes

| Hypothesis | Evidence that strengthens it | What the evidence leaves open |
| --- | --- | --- |
| Kernel out-of-memory (OOM) kill | Runtime reports `OOMKilled`. At the same time, a kernel record identifies the victim and its cgroup, or correctly scoped cgroup v2 `oom_kill` increases. | A memory limit, an ancestor limit and node-wide OOM can involve different constraints. A counter alone does not identify the victim. |
| Kubelet node-pressure eviction | Old Pod reaches `Failed`; its status/message and kubelet events indicate eviction on a specific signal such as memory or disk. Compare node conditions and resource telemetry from the incident time. | One affected Pod can have a replacement with a new UID. The new Pod's healthy status tells little about that eviction. |
| Probe-driven restart or stop after the grace period | Kubelet reports a startup or liveness failure followed by a stop for the same instance, or runtime logs show the stop request and a subsequent forced stop. | A readiness failure explains traffic eligibility, without triggering a container restart by itself. Check application logs for the source of probe failures. |
| Unauthorized change | Audit identifies an unexpected caller or configuration change near the failure. The stored spec revision, rollout and node evidence link it to the affected instance. | A service account identifies a credential or workload identity. Further evidence is needed to attribute its use to a person. |

On cgroup v2 Linux nodes, a **cgroup** is a kernel resource-control group for processes. `memory.events` usually includes descendant events. `memory.events.local` confines the counters to that cgroup. `oom_kill` can count victims of different kinds of OOM killer, so confirm the effective constraint with the kernel record, cgroup path and limits at the time. Track counter deltas for the same cgroup lifetime. Paths and counters may disappear or reset when the container is removed. A slow memory scrape can miss a short peak. A contemporaneous `MemoryPressure` condition supports a node-level investigation without identifying who stopped the process.

A privileged, unapproved change to workload memory limits or probe settings can cause outages that resemble ordinary misconfiguration. Compare the exact spec change and audit stage to the approval record, then establish how the new spec reached the affected Pod. Kubelet node-pressure eviction can happen without an Eviction API request. For an authorized drain or a blocked voluntary eviction, use the [PodDisruptionBudget investigation]({{ '/wiki/kubernetes-pdb-eviction-evidence/' | relative_url }}).

## 4. Collect, detect and respond

Capture the old object and previous logs early. The node typically retains logs from only one previous container instance. Rotation, another restart, eviction or Pod deletion can remove the evidence. Use read-only access to the approved cluster and namespace, with `get` for `pods` and `pods/log`. Fill the example names with the approved context and actual objects. These commands are documentation-reviewed collection examples.

```sh
kubectl --context training -n shop get pod checkout-abc -o json
kubectl --context training -n shop logs checkout-abc \
  -c checkout --previous --timestamps
kubectl --context training -n shop describe pod checkout-abc
```

`describe` also needs access to list Events to show their details. Compare the object UID again after collection if a name can be reused. API audit collection requires configured policies and retention. Kernel and runtime evidence require node access or a collector that has those records. Managed services may expose only a subset. Save the UTC observation window, cluster, namespace, Pod UID, container name, old and new runtime IDs, node, and owning workload/revision. Note the clock offset and collection gaps. Keep raw records in the incident workspace and redact sensitive log data before sharing.

For a first detection, group status samples by **cluster + Pod UID + container name**. Look for a fresh terminated instance or a positive restart-count delta, then deduplicate using terminated container ID and finish time where available. Give each event a reason such as runtime-reported OOM, probe-triggered stop or unknown. Separately look for **multiple old UIDs evicted on the same node** and correlate the interval with node pressure and kubelet evidence. Join audit changes by time, namespace and workload revision. Keep an approved rollout as context, and use readiness plus actual error rate or traffic for impact.

For a corroborated memory-limit case, check the application memory profile and release or configuration change with the owner before adjusting resources. For node-pressure eviction, investigate the specific constrained resource and look for other affected workloads on that node. For an unexpected spec change, preserve the audit and versioned config, review credential use, and restore an approved configuration through your change process. Record `cause unknown` when the required evidence is unavailable.

## 5. Authorized offline exercise

On a Linux environment you own or have approval to use, run the <a href="{{ '/assets/labs/kubernetes-termination-lab.py' | relative_url }}" download>Python lab file</a> with Python 3. It starts three short-lived child processes and signals only a child it creates. It uses no cluster, network or induced memory pressure.

```sh
python3 kubernetes-termination-lab.py
```

The verified Linux/Python 3.12 run returned `0` for normal completion, `137` for explicit exit and `-9` for the child killed by signal 9. The script calculates the Bash-style representation of `-9` as `137` and ends with `PASS`. The direct wait results are actual observations. The Bash mapping is calculated. If it fails, check the platform and Python version, then inspect the unexpected tuple or timeout before interpreting it. Kubernetes, runtime and cgroup scenarios above were reviewed against documentation.

Now compare three **synthetic** records. (A) UID stays the same, the instance changes, the runtime reports `OOMKilled` and a kernel entry matches its victim cgroup. (B) The terminated Pod has `Failed`, kubelet reports eviction at a disk threshold and the replacement has a new UID. (C) The only saved field is `exitCode=137`. Classify each and write one follow-up evidence request.

## 6. Check your reasoning

- **A, B and C.** A supports an OOM kill within a Pod followed by a container restart. Ask which constraint triggered it. B supports a node-pressure eviction followed by Pod replacement. Ask for disk and inode telemetry and scope other workloads. C has an unknown cause. Ask for the old UID, terminated container ID and runtime or kubelet records.
- **Why can `kubectl logs --previous` return nothing?** The previous logs might have rotated, belonged to a deleted Pod, or already been replaced. Read access and the specified container also matter. Consult the centralized log retention and join on the original UID.
- **What proves service recovery?** A new start establishes process availability. Use readiness and service telemetry across the affected interval to establish whether requests recovered.

You have completed the chapter when you can match the old instance to the right Pod UID, explain both paths to numeric 137, and state a cause with corroboration or leave it explicitly unresolved.

## Official references

Reviewed 2026-12-13. The Kubernetes links describe upstream v1.37 documentation as reviewed. Check your cluster version, runtime and provider before applying the field and logging assumptions.

- Kubernetes upstream, [Pod lifecycle](https://kubernetes.io/docs/concepts/workloads/pods/pod-lifecycle/) and [v1.37 API reference for terminated container state](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#containerstateterminated-v1-core).
- Kubernetes upstream, [node-pressure eviction](https://kubernetes.io/docs/concepts/scheduling-eviction/node-pressure-eviction/), [logging architecture](https://kubernetes.io/docs/concepts/cluster-administration/logging/) and [kubectl logs](https://kubernetes.io/docs/reference/kubectl/generated/kubectl_logs/).
- Linux kernel documentation, [cgroup v2 memory controller](https://docs.kernel.org/admin-guide/cgroup-v2.html#memory), scoped to v2.
- Python 3.12, [subprocess wait results](https://docs.python.org/3.12/library/subprocess.html#subprocess.CompletedProcess.returncode), and GNU Bash, [Reference Manual §3.7.5](https://www.gnu.org/software/bash/manual/bash.pdf), for two different exit status representations.

## Continue the investigation

- [Kubernetes probe evidence]({{ '/wiki/kubernetes-probe-evidence/' | relative_url }}) traces probe decisions and traffic changes.
- [Kubernetes API audit evidence]({{ '/wiki/kubernetes-audit-evidence/' | relative_url }}) explains how to establish who requested a configuration change.
