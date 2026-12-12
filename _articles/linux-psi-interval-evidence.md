---
title: "Linux PSI · Compare CPU, Memory and I/O Stalls"
description: "Measure Linux pressure over the incident window, separate missing telemetry from zero, and corroborate CPU, memory and I/O stalls."
category: blue-team
tags: [Linux, PSI, cgroup, Blue Team, DFIR]
level: Beginner
updated: "2026-12-09"
translation_url: /ko/wiki/linux-psi-interval-evidence/
---

At 14:03 UTC, a service’s p95 latency triples while its CPU utilization stays close to normal. A dashboard shows `io some` rising. Is the service waiting on storage, reaching a configured limit, or sharing a node with a busy backup? **Pressure Stall Information (PSI)** tells you how much work was stalled on a resource. The resource and location help narrow the investigation. To explain the slowdown, line up PSI with the service timeline and the counters that describe what each resource was doing.

**Learning path** · [CPU quota and throttling]({{ '/wiki/linux-cgroup-cpu-evidence/' | relative_url }}) → Compare stalled intervals → [Memory limits and OOM evidence]({{ '/wiki/linux-cgroup-memory-evidence/' | relative_url }})

## 1. What the kernel measures

A **stall** is time in which work is delayed because a measured resource is unavailable. For CPU, runnable work waits to be scheduled. Memory pressure can stall work during reclaim or other memory allocation activity. I/O pressure includes work waiting on I/O. These are accounting states the kernel tracks, so application time spent waiting for a remote request or a lock may need different telemetry.

The kernel exposes system PSI through `/proc/pressure/{cpu,memory,io}` when PSI is available and enabled. With cgroup v2, corresponding `cpu.pressure`, `memory.pressure`, and `io.pressure` files report pressure for a control group. A **control group (cgroup)** is a kernel grouping for tasks, such as those serving one unit or container. Use the per-group interface for the workload and the system interface as context. Resolve the cgroup from the monitored process and mount view instead of assuming a dashboard name identifies the accounting scope.

| Field | Meaning | Investigative use |
| --- | --- | --- |
| `some` | At least part of the work is stalled on this resource | Show whether the resource delayed work during the interval |
| `full` | All non-idle work in scope is stalled on this resource at the same time | Distinguish partial from more widespread stalls. System-wide CPU `full` is undefined and is reported as zero for compatibility where present |
| `avg10`, `avg60`, `avg300` | Kernel trend percentages over 10, 60 and 300 seconds | Read recent and sustained trends at a glance |
| `total` | Cumulative stall time in microseconds for this resource and state | Subtract two samples to measure the actual interval chosen for the investigation |

The `full` state is a subset of `some`. Keep the two percentages separate. Different resources or scopes can overlap in time, so keep them separate too. I/O PSI describes work that stalled. Device busy time describes activity at a device. High throughput by itself can be consistent with responsive work, and a rise in PSI does not identify the device or which process created the demand.

<figure>
  <img src="{{ '/assets/diagrams/linux-psi-interval-en.svg' | relative_url }}" width="440" height="340" alt="Match two snapshots from the same scope, subtract total using actual elapsed time, then corroborate CPU, memory and I/O pressure with independent evidence.">
  <figcaption>First establish a comparable interval. Then use each resource’s own counters and the application timeline to investigate the cause.</figcaption>
</figure>

## 2. Measure an interval

1. Preserve the raw file at both ends. Record UTC for correlation and use a monotonic clock, which is unaffected by changes to the wall clock, for elapsed time. Associate each sample with node, boot, resource, scope and workload lifetime. PID and cgroup path can be reused. A process can also move to a new cgroup. The identity should come from your collector, service manager or container runtime.
2. Compute `100 × (end total − start total) / elapsed microseconds` for each available resource and state. For sequential file reads, record timestamps near each read and account for scrape skew. Use actual elapsed time, even if you configured a five-second scrape period. An apparent interval percentage outside the expected range calls for checking sample identity, timing and accounting before using it.
3. Keep missing, incomparable and zero observations separate. If a file disappeared, a boot or workload identity changed, a counter dropped, or the interval is invalid, keep the pair as a collection gap and start a new baseline as appropriate. Missing files can reflect kernel configuration, boot settings, cgroup version or mount and permission differences. Where `cgroup.pressure` is provided, check its value and change history when pressure accounting appears unavailable. That setting is per cgroup and does not turn off accounting for its descendants.

### A planned backup overlaps a service slowdown

The following numbers are synthetic. Two reads from the same cgroup lifetime are 5.00 seconds apart. The service’s p95 rose from 40 to 120 ms. In the I/O file, `some total` moved from 2,000,000 to 3,200,000 μs and `full total` moved from 400,000 to 650,000 μs. The interval shows **24% some** (1.20 s) and **5% full** (0.25 s). The observation gives you a time window to investigate. It does not mean that 24% of requests were slow or that each request waited 1.20 seconds.

In this example, CPU and memory PSI remain near their normal levels. The backup starts just before the spike, the workload and backup map to the same backing device, and that device’s queue and request times also rise. Check `io.stat` deltas for both cgroups, map major/minor numbers to the correct device layer, and consult service and backup logs. Similar timing and a shared device support a contention hypothesis. A later comparable interval after the backup, with similar service traffic and pressure near baseline, strengthens the explanation. A single co-occurring increase is insufficient to name the cause.

## 3. Collect, detect and respond

| Signal | Pair with evidence from the same window | Interpretation limit |
| --- | --- | --- |
| CPU `some` rises | `cpu.stat`, `cpu.max` in the visible hierarchy and runnable workload or scheduler evidence | PSI shows delay. Throttle counters and ancestor settings help distinguish bandwidth enforcement from runnable competition |
| Memory `some` or `full` rises | `memory.events`, `memory.stat`, configured limits and kernel or runtime events | Memory stall time alone does not identify an OOM kill or its victim |
| I/O `some` or `full` rises | `io.stat` by device, configured I/O controls, device queue and latency, error or timeout logs | Byte and operation counts establish activity. Delay, errors and configuration help distinguish contention, policy and faults |
| Several resources rise together | Application timing, process or job activity, memory reclaim and backing-device mapping | Reclaim and writeback can overlap with I/O stalls. Sequence and independent records matter more than correlation alone |

- **Scope first.** Record which collector and mount view produced the observation and distinguish host, workload and peer groups. Keep the raw resource files, timing, accounting coverage, and the service p95, rate and error series. A low system-level figure can coexist with significant pressure in one cgroup. Per-group and host pressure percentages are not shares of one simple total.
- **Alert on impact and continuity.** Compare a service with its own normal traffic and batch windows. A useful starting condition is sustained pressure above the service’s baseline across consecutive comparable intervals, together with an SLO breach or a fall in throughput at comparable demand. Surface missing samples as a separate telemetry alert. Native PSI threshold notifications can provide early leads when supported and configured, but the notifications report a threshold crossing rather than an application error.
- **Investigate unexpected demand or change.** An unauthorized job or an unexpected limit change can degrade availability, and a planned backup or rollout can produce the same PSI pattern. Inspect process and job provenance, deployment approvals, scheduled tasks and configuration history before attributing intent. Correlate the timeline with [Linux process evidence]({{ '/wiki/linux-process-evidence/' | relative_url }}). Coordinate any mitigation with the service owner, preserve before-and-after evidence, and verify recovery in a comparable interval.

## 4. Practice with safe snapshots

In your own or explicitly approved environment, download <a href="{{ '/assets/labs/linux-psi-interval.py' | relative_url }}" download>linux-psi-interval.py</a> into an empty working directory. Run it using Python 3.8 or later. It parses embedded samples, checks intervals, and reports a percentage or the reason the pair is unsuitable. It uses the standard library, makes no network requests, and generates no workload or kernel configuration changes.

```bash
python3 --version
python3 linux-psi-interval.py
```

| Compare these controls | Expected result |
| --- | --- |
| `I/O some`, `I/O full`, `long interval` | 24%, 5% and 6% respectively. The longer interval contains the same some delta |
| `zero delta`, `missing state`, `missing file` | A measured 0% for the first case, unavailable for the others |
| `new boot`, `path reused`, `counter decline` | Reject the comparison and identify the discontinuity |
| `host CPU full`, `reversed samples`, `skew`, `ambiguous total` | Explain what makes each pair unsuitable |

All 13 synthetic controls passed in cloud Python 3.12.16. The cloud execution environment did not expose the PSI files, so live kernel collection was reviewed against Linux kernel documentation. If the script will not open, check the working directory and exact filename. If a modified fixture fails an assertion, inspect the expected and observed outputs. Start with units, scope and timestamp order before changing the formula.

For optional observation on an approved Linux host, collect two read-only snapshots from the same node and workload and make the comparison offline. Check availability of the relevant files and a stable workload identity first. Keep a missing interface as a coverage observation, and use normal application activity for this exercise.

## 5. Knowledge check and completion

1. **What does 24% I/O some over five seconds mean?** The difference in the kernel’s reported some total was 1.20 seconds of stall time. Request counts and per-request latency require application evidence.
2. **The cgroup path is the same but the runtime instance changed. Can you subtract the counters?** Start a new series. A reused path does not establish continuity across workload lifetimes.
3. **Can a host CPU full of zero rule out CPU pressure?** Use host CPU some, service scope and corroborating scheduler or throttle evidence. The host CPU full value, when present, is a compatibility value.
4. **What would strengthen a storage contention explanation?** Map the cgroups to the same backing device and align their activity, device queue and latency, and the service impact. Compare with a similar interval after the suspected contributor ends.

Complete the chapter when you can reproduce the I/O some and full percentages by hand, explain one missing-data case and name the independent evidence you would seek for each resource.

## Official references

Reviewed 2026-12-09. These are maintained upstream Linux documents. The PSI page is dated April 2018 and includes subsequent interface behavior, including the system CPU full compatibility note for Linux 5.13 onward. Check the installed kernel and distribution configuration before relying on a feature.

- PSI files, percentages, totals and threshold notifications. [Linux kernel PSI documentation](https://docs.kernel.org/accounting/psi.html)
- Per-cgroup accounting, controller files and I/O device identifiers. [Linux kernel cgroup v2 documentation](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- Boot-time PSI tracking option. [Linux kernel command-line parameters](https://docs.kernel.org/admin-guide/kernel-parameters.html)
- Per-device request and queue statistics, including change in busy-time accounting in Linux 5.0. [Linux kernel I/O statistics fields](https://docs.kernel.org/admin-guide/iostats.html)

[Follow Linux cgroup v2 I/O evidence]({{ '/wiki/linux-cgroup-io-evidence/' | relative_url }}) to compare per-device activity with time spent stalled on I/O.
