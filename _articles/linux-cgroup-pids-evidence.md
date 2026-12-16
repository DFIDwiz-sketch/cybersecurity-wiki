---
title: "Linux cgroup v2 PID Limits · Find What Blocked Task Creation"
description: "Trace a failed fork or thread start to the right cgroup, distinguish task pressure from enforcement, and practice with ten offline evidence cases."
category: blue-team
tags: [Linux, cgroup, systemd, PID, Blue Team, DFIR]
level: Beginner
updated: "2026-12-14"
translation_url: /ko/wiki/linux-cgroup-pids-evidence/
---

**Learning path** · [Linux process identity]({{ '/wiki/linux-process-evidence/' | relative_url }}) → [cgroup CPU limits and pressure]({{ '/wiki/linux-cgroup-cpu-evidence/' | relative_url }}) → task creation limits → [cgroup memory and OOM evidence]({{ '/wiki/linux-cgroup-memory-evidence/' | relative_url }}).

A service has sixteen worker processes. Everything looks healthy until a request needs a new thread and fails with `EAGAIN`. Its own task limit says `max`. The service can still be blocked by a cap on a parent slice shared with another unit. To work out what happened, keep three facts separate: who tried to create a task, which cgroup enforced the cap, and what drove demand or changed the policy.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/linux-cgroup-pids-evidence.en.svg' | relative_url }}" width="640" height="431" style="max-width:100%;height:auto" alt="Confirm the caller and time of a creation failure, walk the cgroup ancestors, locate the enforcing boundary using the local event counter in default v2 mode, then verify the workload and configuration timeline.">
  <figcaption>The unit reporting an error can be below the cgroup that enforced the limit.</figcaption>
</figure>

## What the PID controller counts

A **control group**, or cgroup, is a node in a Linux resource-management hierarchy. A systemd **unit** such as a service can have a cgroup of its own, and a **slice** groups units underneath it. The cgroup v2 `pids` controller counts kernel tasks: each thread uses a slot. A process with eight threads can use eight slots even though a process listing shows a single process for it. A PID namespace changes which identifiers an observer can see, while the cgroup governs the resource budget.

When a workload creates a child or a new thread, the kernel checks the task charge for the destination cgroup and its ancestors. An enforcing cap makes the creation fail with `EAGAIN`. Existing tasks can keep working, so a running daemon or a passing health check can coexist with failed worker starts. A parent counts its descendants together. In systemd, `TasksMax=` sets the unit's `pids.max` and `TasksAccounting=` controls task accounting. Even an effective configuration value is a limit, and the slice's current headroom depends on its other units too.

## Read the files in context

The counter meanings below apply to upstream Linux v6.19 on cgroup v2. Confirm the kernel and mount options on the examined host and check the equivalent vendor source if it backports changes.

| File or signal | What it supports | What to compare |
|---|---|---|
| `pids.current` and `pids.max` | Observed tree occupancy and the cap configured here. `max` means no finite cap at this node. | Read both at every visible ancestor. Sibling units can consume the shared headroom. |
| `pids.peak` | Task high-water mark, where exposed. | Compare with collection history. A peak has no per-attempt timestamp and cannot recover a past policy. |
| `pids.events`, key `max` | In default v2 mode, rejections enforced at this cgroup or below it. | Compare two samples from the same lifetime. A higher ancestor can enforce a rejection without raising this leaf's counter. |
| `pids.events.local`, key `max` | In default v2 mode, rejections enforced by this cgroup's cap, including attempts from descendants. | Pair with the hierarchical counter. A parent increment can reflect a child cap or its own cap, depending on which field changed. |
| Application or runtime `EAGAIN` | A task creation attempt failed if the recorded operation is known. | Join caller, executable, boot, cgroup and time. Other limits can return the same errno. |

With the `pids_localevents` mount option, `pids.events:max` instead counts failures attributed to the cgroup where the attempt originated. In the reviewed v6.19 implementation the local file, if present, also reports the caller-local counter in this mode. A rise can therefore be recorded for the leaf when a parent enforces the limit. Confirm the mode before using the same field to name an enforcing boundary. Root cgroups, disabled controllers, restricted mount views and version differences can leave files unavailable. Record absence explicitly.

## A normal burst and a failed burst

Consider a fictional service with 16 worker processes, each with two threads, for 32 tasks. Its leaf has `pids.max=max`. The parent `batch.slice` has `pids.max=64`, and a sibling uses 31 slots, bringing the slice to 63. A first new thread brings the total to 64. A second attempt fails. In default v2 mode the slice's hierarchical and local `max` counters can both increase by one, while the leaf's counters stay flat. A later sample of 61 after workers exit is consistent with this timeline.

If a finite cap on a child of that slice blocked creation instead, the slice's hierarchical counter would increase without a corresponding slice-local increase for that attempt. Shared ancestors can aggregate unrelated incidents. Even a single increment in the same second as an application error requires caller and scope evidence before you join the two.

A retry storm, a worker-pool size change, and deliberate task exhaustion can all produce similar symptoms. Lowering a cap below existing usage or moving existing tasks can leave `pids.current > pids.max` without proving that the kernel accepted a forbidden creation. Check configuration and membership history before attributing intent.

## Collect and respond

1. **Anchor the failed action.** Save the original error and what the service attempted, with UTC time, host, boot ID, unit or container ID, process start time and PID from the collector's namespace. A process-start feed generally sees successful starts. Use application or runtime failure logs, or preconfigured telemetry that includes failed task creation, if you need negative evidence. Account for log or tracing gaps.
2. **Inspect the hierarchy.** Identify the caller's cgroup and sample its files and each visible ancestor. Keep timestamps, stable workload identity, mount mode, file availability and sampling intervals. Recreated cgroups can reuse paths. Drop deltas across reboot, cgroup recreation, counter decrease or a mode change. Keep the nearest enforcing boundary and the reporting caller as separate fields.
3. **Compare alternatives.** For `fork()`, `RLIMIT_NPROC` can limit tasks for a real UID, `threads-max` is system-wide, and PID allocation can hit `pid_max`. `SCHED_DEADLINE` without reset-on-fork is another documented cause of `EAGAIN`. Collect the actual caller's limits and scheduling context if relevant, plus UID and host task counts or PID allocation evidence as available. Numeric maxima alone cannot identify what happened. Use [memory evidence]({{ '/wiki/linux-cgroup-memory-evidence/' | relative_url }}) for suspected OOM kills rather than inferring one from a task cap.
4. **Respond at the confirmed scope.** Preserve snapshots and compare service, slice and runtime configuration with deployment history. Verify whether worker growth, retries or an unauthorized policy change fits the evidence. Coordinate rollbacks or load reduction with the affected service owners. If the cap was intentional, keep it while resolving abnormal demand. If it needs adjustment, review capacity and sibling impact and check that both task creation and service health recover.

In a permitted Linux environment with systemd and unified cgroup v2, the following reads can locate a unit and establish the collector's view. Replace the illustrative unit name. The manager output is a snapshot, and mount information must be matched to the namespace and mount root before mapping the returned path to files. Read `pids.current`, `pids.max`, `pids.peak`, `pids.events` and `pids.events.local` at the mapped cgroup and its visible ancestors.

```sh
systemctl show worker.service -p MainPID -p ControlGroup -p TasksCurrent -p TasksMax -p EffectiveTasksMax
findmnt -t cgroup2 -o TARGET,FSROOT,OPTIONS
```

An empty `ControlGroup`, a dead PID or `0::/` in a container can be inconclusive. Confirm placement from an authorized host-side collector; if you only have a subtree view, report unobserved ancestors. These live commands were reviewed against documentation. They were not used to verify service behavior on a systemd host.

## Authorized offline exercise

[Download the Python exercise]({{ '/assets/labs/linux-cgroup-pids-evidence.py' | relative_url }}). Run it in a working directory you control with Python 3.10 or later. It compares hard-coded fictional snapshots and uses no network, cgroup writes or induced task pressure.

```sh
python3 linux-cgroup-pids-evidence.py
```

The cloud execution of this exercise returned ten `PASS` lines. In the `child cap` case, the subtree count grows while the same slice's local count remains flat. In `missing local`, enforcement somewhere in the subtree is supported but the boundary is undetermined. In `legacy mode`, the result identifies a rejected caller rather than the enforcing cap. A changed identity or a decreased counter must not be treated as a continuous interval.

If Python rejects the type annotations, check the Python version. If the file fails to run, check that the download is a Python source file and that your working directory is correct. If you change a fictional case, write down the expected conclusion first. The exercise checks evidence interpretation, not live kernel enforcement or the causes of a workload spike.

## Check your understanding

1. **The leaf says `max` and reports `EAGAIN`. Can the cgroup limit still be involved?** Yes. Inspect ancestors and sibling consumption, then correlate an enforcement delta with the failed call.
2. **A slice's hierarchical counter rises by two and its local counter is unchanged. Is its cap the source?** In default v2 mode and within one lifetime, the two recorded rejections were enforced by descendant boundaries. Identify the relevant child and connect it to the affected workload.
3. **A recreated unit has the same cgroup path. Can you subtract its old count from its new count?** No. Establish a new baseline even if the later value exceeds the earlier one.
4. **Task usage recovered after restart. Can you close the incident as malicious exhaustion?** Recovery says nothing about intent. Use changes, caller evidence and workload history to distinguish planned load, a software problem and deliberate activity.

You have completed the chapter when you can mark the caller and boundary separately, explain the counter mode and missing evidence, and state one alternative cause of `EAGAIN` you would check.

## Official references

Reviewed 2026-12-14. The pinned Linux version is the reference for counter behavior. Use your deployed kernel and systemd release for operational decisions.

- Linux kernel documentation, cgroup v2 and PID interfaces, Linux 6.19. [Control Group v2](https://docs.kernel.org/6.19/admin-guide/cgroup-v2.html#pid)
- Upstream Linux 6.19 implementation of charge failure and the local and hierarchical counters. [kernel/cgroup/pids.c](https://github.com/torvalds/linux/blob/v6.19/kernel/cgroup/pids.c)
- systemd resource control, online manual displaying systemd 262 at review. [TasksAccounting and TasksMax](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html)
- Linux man-pages 6.20, `fork(2)` errors and caller context. [Errors](https://www.man7.org/linux/man-pages/man2/fork.2.html#ERRORS)

## Compare file descriptor limits

[Linux file descriptor limits]({{ '/wiki/linux-file-descriptor-limit-evidence/' | relative_url }}) follows failures opening files and allocating file descriptors. Compare those symptoms with failed task creation.
