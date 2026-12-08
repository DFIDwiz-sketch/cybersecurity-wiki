---
title: "Linux Time Namespace Evidence · Compare Clocks Before Ordering Events"
description: "Distinguish wall time, monotonic time and boot time, then check which namespace offset applies before correlating Linux evidence."
category: dfir
tags: [Linux, Containers, Time Synchronization, Incident Response, DFIR]
level: Intermediate
updated: "2026-12-08"
translation_url: /ko/wiki/linux-time-namespace-evidence/
---

**Learning path** · [Linux process identity]({{ '/wiki/linux-process-evidence/' | relative_url }}) → time namespaces → [Linux journal coverage]({{ '/wiki/linux-journal-coverage/' | relative_url }}). For wall-clock drift, see [NTP clock evidence]({{ '/wiki/ntp-clock-evidence/' | relative_url }}).

A container reports an operation at monotonic second 708. The host reports a related operation at second 410. If the container’s monotonic clock has a verified offset of +300 seconds relative to the initial time namespace on that boot, the container reading represents second 408 on the same clock basis. Comparing the raw numbers would reverse the order.

## 1. Identify the clock and the observer

A **clock domain** is the time basis on which a reading makes sense. A Linux **time namespace** gives its members separate offsets for monotonic time and boot time. An **offset** here is the difference between the namespace clock and the corresponding clock in the initial time namespace. Support requires a kernel built with `CONFIG_TIME_NS`; Linux introduced the feature in 5.6. Checkpoint and restore can use it to keep elapsed clock values consistent for workloads.

| Reading | What it measures | Investigation rule |
| --- | --- | --- |
| `CLOCK_REALTIME` | Settable wall time. A log may encode it as an epoch value or format it in UTC or local time. | Time namespaces leave this clock alone. Investigate synchronization, jumps, formatting and collection delays independently. |
| `CLOCK_MONOTONIC` | Elapsed-clock reading that excludes suspended time. | Compare on the same host and boot with the same clock and verified offsets. |
| `CLOCK_BOOTTIME` | Elapsed-clock reading that includes suspended time. | Use the boottime offset. Mixing it with monotonic time can introduce a suspend-related discrepancy. |

Linux also exposes other clock IDs, including `CLOCK_MONOTONIC_RAW`. Keep the exact clock ID or the documented producer semantics. A label such as “ns” describes units, and “uptime” alone does not identify the producer’s clock.

<figure style="margin-left:0;margin-right:0">
  <img src="{{ '/assets/diagrams/linux-time-namespace-en.svg' | relative_url }}" alt="Two monotonic samples from the same boot use different namespace offsets. Subtract zero from 410 seconds and 300 from 708 seconds. On the initial namespace basis, 408 seconds precedes 410 seconds." width="440" height="340">
  <figcaption>Figure 1. Convert both samples to the same basis before sorting.</figcaption>
</figure>

## 2. Bind offsets to the active view

For approved procfs collection on the live task, identify the exact process and confirm which PID view the mounted procfs uses. Then capture these three entries under its `/proc/PID/` directory, along with collection time and process lifetime evidence.

| Entry | How to use it |
| --- | --- |
| `ns/time` | Identifies the active time namespace of the task. |
| `ns/time_for_children` | Identifies the time namespace used for subsequently created children. This can differ from the active view. |
| `timens_offsets` | Linux v6.18 reads offsets for the task’s **child** time namespace. Tie them to the active namespace only if the links match, or obtain matching evidence from an authorized source in the active view. |

Read and record both links on either side of collection to spot changes. Check each offset row’s clock name, signed seconds and nonnegative nanoseconds. For two readings from the same host boot and same compatible clock, subtract each producer’s verified offset from its own raw reading. Work in integer nanoseconds. For example, `-1 750000000` represents −250,000,000 ns. Keep original readings and collection ranges so independent reviews can reproduce the derivation. If time windows overlap after accounting for precision and latency, report the order as unresolved.

**Procfs caveat.** On upstream Linux v6.18, field 22 of `/proc/PID/stat` converts a task’s boot-based start time to clock ticks after applying the **reader’s active** boottime offset. The PID in the path follows the procfs mount’s PID view. Record the reader’s time view and tick rate (`SC_CLK_TCK`) alongside the target and its PID view. A timestamp already quantized to ticks cannot recover the original nanoseconds. Prefer a common reader time view when investigating PID reuse, and verify vendor kernel behavior before applying upstream semantics to other builds.

## 3. Collect, detect and respond

An application or collector that mixes clock bases can misorder related records. Untrusted input claiming the wrong clock ID or offset can cause the same error. A nonzero offset can be expected after an approved restore or workload launch. Look for unexplained departures from the workload’s known configuration, or contradictions that persist once the clock, namespace, boot and collection range are verified.

1. **Preserve raw evidence.** Record host and boot identity, workload instance, UTC collection interval, producer and record type, exact clock ID and units, raw value, both namespace links and readable offsets. For process joins, preserve PID view and lifetime evidence. Restrict access to exported log payloads.
2. **Check comparable records.** Group by host, boot and exact documented clock. Compare declared offsets with a verified active view. If values conflict, check collector schema or units, restore history, and whether the process exited or changed during collection. Preserve missing metadata as unknown.
3. **Corroborate before escalating.** Use application correlation IDs, independent wall-clock evidence or documented event sequence numbers. In a suspected policy deviation, preserve runtime launch or restore records and query the owner before changing a workload. An offset alone cannot attribute tampering or establish that an event occurred.

## 4. Practice with eight offline cases

Download [linux-time-namespace-lab.py]({{ '/assets/labs/linux-time-namespace-lab.py' | relative_url }}){: download="linux-time-namespace-lab.py"} and run it in your own workspace with Python 3.8 or newer. The default run uses eight pairs of synthetic readings. The optional Linux check reads only this process’s clocks and procfs entries, without changing clocks or contacting a service.

```bash
python3 linux-time-namespace-lab.py
python3 linux-time-namespace-lab.py --observe
```

Expect `PASS 8/8 synthetic time evidence cases`. Case 02 reverses the raw order. Case 03 tests a negative fractional offset. Case 06 withholds a decision when the child offset is unbound to the active view. As a negative control, copy the script and change case 02’s expected answer from `b_before_a` to `a_before_b`. Run the copy and verify it exits nonzero at case 02. If the live step prints `SKIP`, check kernel configuration and procfs visibility. Record that namespace offset observation was unavailable.

**Validation scope.** Python 3.12.16 on Linux 6.18.64 ran the eight fixtures and sampled all three clocks. The environment did not expose the procfs namespace entries. Cross-namespace interpretation was reviewed against upstream source; no namespace creation, suspend or container restore was exercised.

## 5. Check your understanding

1. **The same task’s stat field 22 differs across two collectors. Does that prove PID reuse?** Confirm the task, boot, PID view and each reader’s boottime view before deciding.
2. **Can the offsets file be applied when the two namespace links differ?** It describes the child view in the reviewed kernel. Obtain evidence tied to the active view before converting the producer’s reading.
3. **The clocks were normalized and now show the same value. Does that prove simultaneity?** Equal readings can result from limited precision. Preserve event ordering as unresolved unless independent evidence can distinguish it.

You are done when the eight fixtures pass and you can explain the basis of the example’s 408 → 410 ordering, identify a record pair that cannot be directly compared, and specify what evidence would make the comparison possible.

## Official references

Reviewed 2026-12-08. Linux man-pages 6.19 describes the kernel/user interface. Implementation details below are pinned to upstream Linux v6.18 (2025).

- [Linux man-pages · time_namespaces(7)](https://man7.org/linux/man-pages/man7/time_namespaces.7.html)
- [Linux man-pages · clock_gettime(2)](https://man7.org/linux/man-pages/man2/clock_gettime.2.html)
- [Linux man-pages · proc_pid_stat(5)](https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html)
- Linux v6.18 source · [child namespace offset selection](https://github.com/torvalds/linux/blob/v6.18/kernel/time/namespace.c), [procfs start-time conversion](https://github.com/torvalds/linux/blob/v6.18/fs/proc/array.c) and [reader clock offset helper](https://github.com/torvalds/linux/blob/v6.18/include/linux/time_namespace.h).
