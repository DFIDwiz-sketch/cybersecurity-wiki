---
title: "Linux File Descriptor Limits · Find the Scope of an Allocation Failure"
description: "Distinguish per-process EMFILE from system-wide ENFILE, read live limits and descriptor evidence, and test recovery in one disposable process."
category: blue-team
tags: [Linux, File Descriptors, procfs, systemd, Blue Team, DFIR]
level: Beginner
updated: "2026-12-16"
translation_url: /ko/wiki/linux-file-descriptor-limit-evidence/
---

A Linux worker stops opening files even though disk space is available. Another worker on the same host still responds. An error about open files may come from one process, an operation-specific quota or the kernel's system-wide file table. Record **what failed, which process called it, and which scope can explain it**.

## 1. What the kernel limits

A **file descriptor (FD)** is a small integer used by a process to refer to an open resource. Regular files, sockets, pipes and event objects all use descriptors. A descriptor is a slot in a table. It refers to an **open file description**, a kernel object that stores information such as the file offset and status flags. Several descriptors can refer to the same object, for example after duplication or inheritance. [Linux open file evidence]({{ '/wiki/linux-open-file-evidence/' | relative_url }}) explains how those objects can outlive pathnames.

The kernel enforces the current **soft** `RLIMIT_NOFILE`. For ordinary allocation, new descriptor numbers must be below that value. The **hard** limit is the ceiling for a process raising its soft limit without extra privilege. Threads of a process share the limits. A forked child inherits them, and replacing the program with `execve()` preserves them. A worker can subsequently change its own soft limit, so a shell snapshot or service setting alone cannot establish the worker's effective limit. Lowering the soft limit leaves existing descriptors usable, including ones whose numbers are now above the permitted range.

<figure>
  <img src="{{ '/assets/diagrams/linux-file-descriptor-limit-en.svg' | relative_url }}" alt="Start with the failed system call and errno. For openat EMFILE examine the caller’s descriptor slots and soft limit. For openat ENFILE examine kernel-wide file handles. For inotify_init1 EMFILE check both the caller and the user instance quota.">
  <figcaption>Start with the actual call. The error name selects useful evidence only in the context of that call.</figcaption>
</figure>

| Evidence | Scope and meaning | Key limitation |
| --- | --- | --- |
| `openat()` → `EMFILE` | Caller cannot allocate a descriptor under its effective limit | Identify the actual worker and sample near the failure. |
| `openat()` → `ENFILE` | System-wide open file limit reached | Corroborate on the same kernel with `file-nr`, `file-max` and kernel logs where available. |
| `inotify_init1()` → `EMFILE` | Either the caller's descriptor limit or the user's instance quota can explain it | Compare the FD state with existing inotify instances and `max_user_instances`. Instance and watch quotas are distinct. |
| `/proc/<pid>/fd/` | Numeric entries show currently visible descriptor slots | A snapshot can race with closes, opens or PID reuse. Number of entries and highest number are different measurements. |
| `/proc/sys/fs/file-nr` | Allocated kernel file handles, allocated but unused, maximum | The middle field normally reads zero on modern Linux. The first field is not a sum of process FD counts. |
| systemd `LimitNOFILE=` | Sets soft and hard limits for executed processes; `soft:hard` sets the two separately | Read live `/proc/<pid>/limits` for the worker and verify the deployed systemd version. |

`/proc/sys/fs/nr_open` constrains how high the per-process limit can be set. `file-max` is the kernel-wide file-handle ceiling. Changing one does not establish which limit actually caused an earlier error.

## 2. Follow one worker through a burst

In this fictional example, a service worker uses soft/hard limits of 128/4096. During a normal burst it moves from 42 to 80 descriptors as it handles connections, then returns to 42. A request opens a cache file, gets an available descriptor below 128, and later closes it. An adjacent worker maintains its own process context.

After a release, the worker's descriptor count rises across bursts and does not return to baseline. At 10:08 UTC its log records `openat → EMFILE`; a collection taken immediately afterward shows every slot from 0 through 127 occupied and the same soft limit. A peer worker still opens files. A same-kernel handle snapshot is well below its maximum. Together these observations support per-process saturation. They leave open why descriptors accumulated. Candidate explanations include a cleanup error, slower downstream requests, inherited descriptors or an unusually long burst.

For comparison, if several services record `openat → ENFILE` and the same kernel records its file table reaching the ceiling, investigate shared kernel pressure. If `inotify_init1` alone returns `EMFILE` while the caller has ample headroom, check its real user's inotify instances. Avoid interpreting an application's generic “too many open files” string as a specific errno unless the application or approved syscall telemetry provides the code.

## 3. Collect evidence and choose a response

- **Anchor the observation to a process instance.** Record UTC, host or container, boot ID when available, PID and start time, unit or container identity, application version and the failing call with numeric or named errno. Record restarts and deployment changes. Compare the same worker and execution context instead of substituting its supervisor.
- **Measure trend and workload together.** Keep timestamped samples of FD counts and types, soft limits, request concurrency and latency. A count that repeatedly rises after work completes supports investigating a leak. A brief increase during a measured burst can be normal. If a service correlates errors with request rates, check queueing and normal clients before attributing malicious traffic. Resource pressure can cause missed logs or delayed evidence collection.
- **Collect narrowly.** Use an approved context with access to the target PID namespace and procfs. Restricted procfs mounts, a disappeared PID or denied access are coverage failures. Store only the required numeric data by default. Paths and socket details may reveal sensitive information, so classify types or collect targets only under incident authorization. When approved tracing is available, scope it to the process, time and failing calls, and preserve the trace's coverage and loss information.
- **Match the response to the evidence.** For a worker problem, preserve its snapshots, drain or restart through the service procedure if required, and verify recovery with both error rates and FD trends. Fix the cleanup or concurrency problem before treating a bigger limit as a permanent solution. Before increasing a service's soft limit, check libraries using Linux `select(2)`, which cannot monitor descriptors numbered 1024 or higher. For host-wide pressure, coordinate with the kernel or platform owner, which can verify which workloads account for the pressure. For inotify, check instances separately from individual watches and queue overflow.

### Read-only collection on an approved host

The example uses the current shell PID so you can first test the collection path. For an investigation, set `pid` to the **verified worker PID** in the same procfs view. This inventory is live and non-atomic. Review diagnostics separately and retain missing or denied samples as unknown.

```sh
pid=$$
date -u '+%Y-%m-%dT%H:%M:%SZ'
ps -p "$pid" -o pid=,lstart=,comm=
grep '^Max open files' "/proc/$pid/limits"
ls -1 "/proc/$pid/fd"
cat /proc/sys/fs/file-nr /proc/sys/fs/file-max
```

The last command displays the three `file-nr` fields on its first line and `file-max` on its second. Confirm that the shell, target and kernel counters describe the intended scope. A quiet sample after a restart does not reconstruct the failure.

## 4. Authorized offline exercise

[Download the Python lab]({{ '/assets/labs/linux-fd-limit-check.py' | relative_url }}). Run the file as an ordinary user in a disposable Linux shell with Python 3, `/dev/null`, and an initial soft FD limit above 40. The script only lowers its own soft limit and holds a bounded number of read-only descriptors. It uses no network, leaves the hard value in place and does not modify a unit or kernel parameter.

```sh
python3 linux-fd-limit-check.py
```

| Step | Typical output | What it shows |
| --- | --- | --- |
| 1 | `soft=16 hard_unchanged=yes existing_high_fd=40 usable=yes` | An already-open descriptor above the new range still works. |
| 2 | `next_open=EMFILE` | Opening fails when the lower slots fill. |
| 3 | `closed_fd=15 reopened_fd=15` | Closing one low slot lets the next open succeed. |

The exact high descriptor may be greater than 40. A startup-limit error means the test shell does not meet the prerequisites. If there are no free low slots at baseline, start a fresh test shell. An unexpected errno should be investigated separately. This exercise ran on Linux 6.18.64 with CPython 3.12.16. Skipping the close in a disposable copy left the subsequent open failing as expected. The investigation examples are fictional. System-wide exhaustion, inotify quota exhaustion and changes to systemd services were reviewed in documentation.

## 5. Questions and completion

1. **The hard limit is 4096 and `openat` fails at 128. Which value matters?** The worker's soft limit, if it was 128 when the call failed. Check the actual worker.
2. **A process with soft 128 has a valid FD numbered 240. Is the limit unenforced?** The descriptor may have been allocated before the limit was lowered. Check the timing and lower slots.
3. **Can the `file-nr` first field be reproduced by adding all process FD counts?** Multiple descriptors can share an open file description. The counters measure different objects and scopes.
4. **What would make malicious activity a stronger hypothesis?** Evidence tying the descriptor growth to a specific observed request pattern or process action, corroborated with workload and release history. Pressure alone cannot establish intent.

Finish by explaining which call failed in step 2, why step 3 could succeed, and which observed fields would distinguish a worker problem from kernel-wide pressure.

[Previous · Linux open file evidence]({{ '/wiki/linux-open-file-evidence/' | relative_url }}) · [Next · cgroup task creation limits]({{ '/wiki/linux-cgroup-pids-evidence/' | relative_url }}) · [Related · Inotify watch evidence]({{ '/wiki/linux-inotify-watch-evidence/' | relative_url }})

## Official references

Reviewed December 16, 2026. Treat historical defaults as version-specific and collect live settings when investigating.

- Linux man-pages 6.20, process resource limits, open errors and the procfs surfaces. [getrlimit(2)](https://man7.org/linux/man-pages/man2/getrlimit.2.html) · [open(2)](https://man7.org/linux/man-pages/man2/open.2.html) · [proc_pid_limits(5)](https://man7.org/linux/man-pages/man5/proc_pid_limits.5.html) · [proc_pid_fd(5)](https://man7.org/linux/man-pages/man5/proc_pid_fd.5.html)
- Upstream Linux kernel sysctl documentation, including the modern meaning of the middle `file-nr` field. [Filesystem sysctls](https://docs.kernel.org/admin-guide/sysctl/fs.html#file-max-file-nr) · [inotify_init(2)](https://man7.org/linux/man-pages/man2/inotify_init.2.html)
- systemd 262 manual, limit configuration and compatibility with `select(2)`. [systemd.exec](https://www.freedesktop.org/software/systemd/man/262/systemd.exec.html#Process%20Properties)
- Python 3.12 standard library reference for the runtime used in the lab. [Resource limits](https://docs.python.org/3.12/library/resource.html)
