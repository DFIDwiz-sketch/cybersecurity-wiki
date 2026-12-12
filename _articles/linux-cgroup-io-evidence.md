---
title: "Linux cgroup v2 I/O Evidence · Count Activity and Explain Stalls"
description: "Read per-device io.stat counters, compare I/O pressure and policy, and verify ten offline evidence cases."
category: blue-team
tags: [Linux, cgroups, Storage, Blue Team, DFIR]
level: Intermediate
updated: "2026-12-12"
translation_url: /ko/wiki/linux-cgroup-io-evidence/
---

**Learning path** · [Linux process evidence]({{ '/wiki/linux-process-evidence/' | relative_url }}) → cgroup I/O → [Linux PSI interval evidence]({{ '/wiki/linux-psi-interval-evidence/' | relative_url }}) and [Linux cgroup CPU evidence]({{ '/wiki/linux-cgroup-cpu-evidence/' | relative_url }}).

Your service slows down during a backup. The host reports active disks and the service records fewer completed requests. To explain the slowdown, establish which cgroup generated I/O, which device layer accounted for it, how much time tasks stalled, and what other evidence supports a cause.

## 1. What each counter measures

A **cgroup** groups Linux processes so the kernel can account for and control resource use. On cgroup v2, the I/O controller accounts for block I/O by device. The read-only `io.stat` file has one keyed row per reported device. `8:16` is a major:minor pair, a device identifier within the observed kernel. Row order is unspecified. Match the pair and parse keys by name.

| Source | Scope and units | Question it answers |
| --- | --- | --- |
| `io.stat` `rbytes`, `wbytes` | Accounted read and write bytes per device in the cgroup view | How much read or write I/O accumulated? |
| `io.stat` `rios`, `wios` | Accounted read and write I/O counts per device | How many I/Os accumulated? A block I/O count differs from a file or syscall count |
| `io.stat` `dbytes`, `dios` | Discard bytes and operations | How much block discard was accounted for? Keep it separate from write volume |
| `io.pressure` `some total` | Cumulative microseconds in which at least some tasks in the group were stalled on I/O | How much of the interval included an I/O stall? This is a group-wide signal |
| `io.max` | Configured local limit per device for bytes or I/Os per second by direction, or `max` | What limit is configured here? Inspect ancestor limits and other applicable controls |
| `/proc/diskstats` | Host block-device statistics at a particular layer | Did queue or service-time indicators on the backing device also change? |

These interfaces describe different views of the same workload. Page-cache hits can satisfy reads without equivalent block I/O. Buffered writes can reach the device later than the application write. Cgroup writeback attribution depends on filesystem support and inode ownership. Concurrent writers from different cgroups on the same inode can blur attribution. Logical and underlying devices can both be visible in a storage stack. Select a consistent device layer before comparing numbers, and avoid summing across overlapping device or cgroup scopes.

## 2. Follow a normal eight-second interval

In this fictional example, an export service uses an approved dataset and its device maps to `8:16` throughout the interval. Its task membership and cgroup identity remain stable. The collector reads `io.stat` and `io.pressure` close together at both endpoints.

| Metric | Start | End | Interval result |
| --- | --- | --- | --- |
| `rbytes` | 262,144 | 786,432 | +524,288 B, 65,536 B/s (64 KiB/s) |
| `wbytes` | 524,288 | 1,310,720 | +786,432 B, 98,304 B/s (96 KiB/s) |
| `rios` and `wios` | 96 and 80 | 160 and 176 | 8 read I/Os/s and 12 write I/Os/s |
| I/O pressure `some total` | 10,000 μs | 50,000 μs | +40,000 μs, or 0.5% of eight seconds |

Take the end counter minus the start counter, then divide by elapsed monotonic seconds for each rate. To get the share of the interval with a stall, divide the pressure delta by the elapsed microseconds and multiply by 100. For an identical byte and operation delta, a separate fictional interval ending at 1,610,000 μs yields 20% I/O `some` pressure. The workload performed the same measured amount of I/O and spent a larger share of the interval with at least some tasks waiting. That percentage neither identifies a specific disk nor describes latency per request.

<figure>
  <img src="{{ '/assets/diagrams/linux-cgroup-io-en.svg' | relative_url }}" width="344" height="316" alt="Identify the stable cgroup and device, then compare io.stat activity and io.pressure stall time across the same interval. Use limits, device metrics and service logs to test a cause.">
  <figcaption>Use comparable snapshots to measure activity and stalls separately. <a href="{{ '/assets/diagrams/linux-cgroup-io-en.svg' | relative_url }}">Open the full-size diagram</a>.</figcaption>
</figure>

## 3. Collect, detect and respond

1. **Identify the workload and device.** Record UTC timestamps to correlate service logs and monotonic elapsed time for rates. Record the host/boot, cgroup path and a runtime or collector identity that can distinguish recreation. Capture task membership at both endpoints where possible. Map the device via the host's `/sys/dev/block/<major>:<minor>` and corroborate with storage inventory. A cgroup namespace or container mount can hide the host hierarchy. The same path or device number on another boot may refer to a different object.
2. **Preserve gaps.** A missing row, absent counter, counter decrease or changed identity requires review before subtraction. Record the affected signal as unknown and restart the baseline if continuity cannot be established. A genuine zero delta for a stable row means no additional I/O for those counters in that view. It does not rule out cache hits, asynchronous work elsewhere or an incomplete view.
3. **Test plausible explanations.** An I/O rise may be a scheduled export or backup. An unexpected workload can also consume shared storage and delay a service or its log pipeline. Compare the amount, pressure, device layer and timing with equivalent workload periods. Review applicable limits, throttling configuration and changes. A finite configured limit describes policy. It does not prove waiting was caused by enforcement. If device latency or errors rise, check host and storage logs for faults. If service latency rises while I/O pressure remains near baseline, investigate CPU, memory and application queues as well.
4. **Corroborate before changing production.** Compare the affected cgroup with peer workloads using the same backing device. Check service and scheduler records, maintenance tickets and storage metrics. A planned job seen in two sources and a return to baseline when it ends strengthen the explanation. For suspected misuse, preserve the relevant process lineage, file or object access records and original snapshots. If mitigation is authorized, coordinate with the workload owner and repeat the same measurements afterward.

**Read-only observation.** On an authorized Linux host, use a PID you are permitted to inspect. Resolve its cgroup against the visible cgroup2 mount and mount root before setting `CG` to the verified directory. Ensure you can read the target files. A populated cgroup controller and visible block-device rows are prerequisites for the corresponding measurements. Do not change I/O policy or generate disk load for this exercise.

```bash
findmnt -t cgroup2
cat "/proc/${PID:?set an authorized PID}/cgroup"
test -r "${CG:?set the verified cgroup directory}/io.stat" && cat "$CG/io.stat"
test -r "$CG/io.pressure" && cat "$CG/io.pressure"
```

Collect the same files again with a documented elapsed interval and compare the same device, cgroup and boot. For a production collector, timestamp each read or record collection skew. If the file is missing, check cgroup version, controller availability, permissions and mount namespace. Check whether the workload uses block-backed storage before treating an absent row as a collection fault.

## 4. Offline defense-validation lab

Save the [Python exercise]({{ '/assets/labs/linux-cgroup-io-lab.py' | relative_url }}){: download="linux-cgroup-io-lab.py" } and run it on a system you own or have permission to use. Python 3.10 or later is required. The script uses in-memory synthetic snapshots with a simplified identity and monotonic clock. It does not read or change the host's cgroups.

```bash
python3 linux-cgroup-io-lab.py
```

| Cases | Expected result |
| --- | --- |
| Same volume with low pressure, high pressure and missing PSI | Equal byte and I/O rates, with 0.5%, 20% and unknown pressure |
| Discard only | Nonzero discard, with no increase in read or write counts |
| Group recreated, device absent and counter missing | Each stops the comparison before rate calculation |
| Counter decreased, interval invalid and PSI decreased | Each is flagged without treating the invalid result as zero |

On 2026-12-12, Python 3.12.16 matched **10/10 synthetic cases**. The read-only shell example is an observation template. The verification environment did not expose the cgroup mount or PSI files, so the lab results apply to the offline model. Kernel behavior was checked against the documentation. To troubleshoot an unexpected lab result, check the Python version, device row and snapshot identity. For a negative control, change the duration of the first comparison from 8 to 4 seconds while keeping the expected output. The comparison reports a mismatch and exits with status 1.

## 5. Check your understanding

1. **The same write volume appears at low and high pressure. What can you conclude?** The byte totals match, while the interval share with I/O stalls differs. Compare device activity, policy and service data to investigate the cause.
2. **The same cgroup path exists after a service restart. Can you subtract counters?** First establish whether the cgroup object and device mapping persisted. A recreated group starts a different measurement series.
3. **A backup and the service both show writes. Does that establish contention?** Correlate both with the same device layer and overlapping time, then check PSI, storage queue or latency and workload logs. A co-occurring spike is a lead.
4. **Can discard prove a file was deleted?** Discard counters describe block operations. File-level evidence and filesystem context are required for a deletion claim.

**Completion criteria.** Reproduce all ten cases. Explain the difference between throughput and stall share, identify one continuity check before subtracting counters, and describe what evidence would be needed before blaming a shared device.

## Official references

Reviewed 2026-12-12. The upstream Linux documentation describes cgroup v2 and the current kernel interfaces. Availability and accounting can differ by kernel configuration, distribution, filesystem, storage layer and container view. Record the actual environment when collecting.

- [Linux kernel · cgroup v2 I/O controller and writeback](https://docs.kernel.org/admin-guide/cgroup-v2.html#io)
- [Linux kernel · PSI and cgroup2 interface](https://docs.kernel.org/accounting/psi.html)
- [Linux kernel · block device I/O statistics](https://docs.kernel.org/admin-guide/iostats.html)
- [Linux kernel · proc filesystem and process I/O](https://docs.kernel.org/filesystems/proc.html)
