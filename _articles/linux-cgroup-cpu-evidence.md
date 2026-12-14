---
title: "Linux cgroup v2 CPU Evidence · Separate Throttling from Pressure"
description: "Read CPU quota, scheduling counters and PSI across a cgroup hierarchy, and reproduce eight evidence decisions offline."
category: blue-team
tags: [Linux, cgroup, CPU, PSI, Blue Team, DFIR]
level: Beginner
updated: "2026-12-08"
translation_url: /ko/wiki/linux-cgroup-cpu-evidence/
---

**Learning path** · [Linux process evidence]({{ '/wiki/linux-process-evidence/' | relative_url }}) → CPU quota and pressure → [cgroup memory evidence]({{ '/wiki/linux-cgroup-memory-evidence/' | relative_url }}).

A service’s response time rises while the host dashboard shows spare CPU. A container can hit a CPU budget even when other cores are idle. It can also wait to run without hitting any observed quota. The useful question is which cgroup, hierarchy level and time window each measurement describes.

## How the controls and counters work

A **cgroup** groups processes for accounting and resource control. In **cgroup v2**, a leaf such as a service or container is part of a hierarchy. The CPU controller can enforce a **quota**, a budget of CPU time per period. With `cpu.max = 50000 100000`, a cgroup has a nominal local budget of 50,000 microseconds per 100,000-microsecond period, equivalent to half of one logical CPU on average. This is neither a reservation nor a restriction to half a core’s physical hardware. Threads can use the budget in parallel. Once available bandwidth is exhausted, eligible work can be **throttled** until more bandwidth is available. An ancestor's budget can also constrain it.

| Evidence | What it tells you | What still needs checking |
|---|---|---|
| `cpu.max` | Local bandwidth budget and period. `max` means no local quota. | Check ancestors and `cpu.max.burst` where available. A finite quota does not show that it was reached. |
| `cpu.weight` | Relative scheduling weight for competing groups | Weight and allowed CPU affinity affect scheduling differently from quota. Check the effective CPU set. |
| `cpu.stat: usage_usec` | CPU time consumed, including descendants | Divide the interval increase by elapsed wall-clock microseconds for mean logical CPUs used. It is not a measure of wait time. |
| `cpu.stat: nr_periods, nr_throttled, throttled_usec` | With the controller enabled, bandwidth accounting for fair-class processes | Upstream v2 docs describe these bandwidth statistics as local to the group’s own limit. Inspect ancestors and verify deployed-kernel semantics, including any separate local statistics. |
| `cpu.pressure` | Pressure Stall Information (PSI). The `some` line measures time when at least one task waits for CPU. | PSI describes pressure, not its cause. Compare matching time windows and scopes. System-wide CPU `full` is reported as zero for compatibility, so use `some` for system comparisons. |

Named CPU interfaces vary across kernel configuration and releases. `usage_usec` can still be available when throttling fields are absent. PSI `avg10`, `avg60` and `avg300` are recent percentage trends. To evaluate an exact interval, compare the increase of the same `some total` counter in microseconds with the elapsed time. `throttled_usec` is scheduler accounting. Do not treat it as an end-user latency measurement or divide it by wall time as if it were PSI.

<figure>
  <img src="{{ '/assets/diagrams/linux-cgroup-cpu-en.svg' | relative_url }}" alt="An ancestor cgroup and a service cgroup each have CPU limits and counters. Compare both levels over the same window, then match service PSI to request latency.">
  <figcaption>Look at the hierarchy for bandwidth limits and match the workload’s pressure to the service timeline.</figcaption>
</figure>

## Read a normal example

In a synthetic two-second window, usage grows by 1,000,000 µs, which averages 0.50 logical CPUs. The leaf records 20 new periods, 12 new throttled periods, and its PSI `some total` rises by 400,000 µs. The same result can be expressed as 12 of 20 accounted periods showing throttling and 20% of the sample window having at least one stalled task. Neither quantity describes how much slower a specific request became. If request latency increased in the same window, local quota enforcement is a credible contributor. Check for a scheduled batch before treating it as a compromise. If only the ancestor’s threshold counter increases, determine which children were active. Its counter alone cannot identify the affected child.

## Collect, detect and respond

1. **Locate the right scope.** Record the PID, start or instance identity, host boot and workload node, cgroup path, UTC capture times and elapsed monotonic time. Sample the leaf and all visible ancestors together. Cgroup namespaces or mount roots can hide ancestors. A recreated service at the same path is a new baseline.
2. **Compare matched snapshots.** Keep the raw `cpu.max`, `cpu.stat` and `cpu.pressure` files where available. Positive local throttle deltas show recorded quota enforcement. Nonzero PSI with no observed throttle can reflect CPU competition, affinity, hidden ancestry or missing data. Mark negative counters as resets or identity/collection problems. A missing counter does not mean zero.
3. **Correlate with independent records.** Compare the workload's latency, throughput and errors, a deployment or quota change, and process evidence where available. Unexpected worker activity or an unauthorized resource-control change can distort availability. Legitimate traffic spikes and unexpected placement can look similar. Alert on repeated overlapping throttle/pressure and impact, with a coverage flag. Before changing a quota, preserve the evidence and coordinate with the service owner. Verify the same request and cgroup metrics after the correction.

For a read-only check on authorized Linux hosts, replace the example path with the verified cgroup directory. `/proc/<PID>/cgroup` can help identify the path within the observer's namespace. This command assumes a v2 mount at `/sys/fs/cgroup`, visibility of the example service and permission to read the files. Run at two known times and repeat for ancestors. With systemd, `CPUQuota=` and `CPUQuotaPeriodSec=` relate to the two fields of `cpu.max`. Kubernetes CPU limits are another possible source. Compare current kernel values to the effective product configuration.

```sh
cg=/sys/fs/cgroup/system.slice/example.service
for name in cpu.max cpu.stat cpu.pressure; do
    printf '\n%s\n' "$name"
    cat "$cg/$name"
done
```

## Offline lab · compare snapshots

Download [review-cpu.py]({{ '/assets/labs/linux-cgroup-cpu-evidence/review-cpu.py' | relative_url }}){: download="review-cpu.py"} into an authorized training directory and run Python 3.8+. The script uses synthetic counters, tests eight outcomes and verifies the arithmetic. It reads no cgroup files and applies no load.

```sh
python3 review-cpu.py
```

| Cases | Expected interpretation |
|---|---|
| quiet / contention | Same 0.50 mean CPUs. Only contention reports 10.0% PSI `some`, with no observed throttle. |
| local / ancestor / both | Local, ancestor candidate and overlapping enforcement evidence are distinct. The local case prints 20.0% PSI. |
| missing-controller | Coverage is incomplete. No zero is substituted for the missing field. |
| reset / recreated | Discard the interval and take a new baseline. |

If a verdict differs, confirm the file and interpreter version. The program exits nonzero if a fixture differs from its stated result. **Validation scope** · Eight fixtures and the arithmetic check ran on cloud Linux with Python 3.12. The executor did not expose a cgroup v2 mount, so the live command and product configurations were reviewed from documentation.

## Knowledge check

1. **Does `cpu.max` starting with `max` rule out throttling?** No. An ancestor can impose a finite limit. Collect the relevant levels.
2. **Does 20% PSI mean 20% CPU utilization?** It means at least one task was CPU-stalled for that share of the measured time. Utilization comes from CPU time over elapsed time.
3. **Can the same service name connect snapshots after a restart?** Verify the cgroup instance and counter continuity before subtracting.

Finish when you can explain all eight verdicts and name the missing evidence before you turn a quota symptom into an incident conclusion.

## Official references

Reviewed December 8, 2026. The cgroup and PSI semantics follow the current upstream Linux documentation. The scheduler bandwidth guide explains the quota/period mechanism and includes older v1 interfaces. Match the interfaces to the installed version.

- [Linux cgroup v2 CPU interfaces](https://docs.kernel.org/admin-guide/cgroup-v2.html#cpu-interface-files) · [Linux PSI](https://docs.kernel.org/accounting/psi.html) · [Linux CPU bandwidth control](https://docs.kernel.org/scheduler/sched-bwc.html)
- [systemd resource control](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html) · [Kubernetes resource management](https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/)

## Compare pressure over the incident interval

Read CPU, memory and I/O stall totals over matched intervals, and keep missing samples separate from measured zeros. [Linux PSI interval evidence]({{ '/wiki/linux-psi-interval-evidence/' | relative_url }})

[Follow Linux cgroup v2 I/O evidence]({{ '/wiki/linux-cgroup-io-evidence/' | relative_url }}) to compare per-device activity with time spent stalled on I/O.

Continue with [Linux cgroup v2 PID limits]({{ '/wiki/linux-cgroup-pids-evidence/' | relative_url }}) to identify the cgroup boundary that blocked a new process or thread.
