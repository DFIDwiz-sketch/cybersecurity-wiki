---
title: "Linux pidfd Evidence · Keep a Live Process Collection Bound to One Task"
description: "Distinguish a numeric PID lookup from a kernel process handle and verify exit while collecting procfs evidence."
category: dfir
tags: [Linux, Process Identity, pidfd, procfs, Blue Team, DFIR]
level: Beginner
updated: "2026-12-02"
translation_url: /ko/wiki/linux-pidfd-collection-evidence/
---

A collector reads `/proc/481/stat` and then opens `/proc/481/cmdline`. Between the reads, PID 481 can exit and be assigned to a different process. Two successful reads alone cannot establish that both came from one process. A Linux process file descriptor helps you follow the lifetime of a specific task during collection.

## 1. Understand the three references

A **process ID (PID)** is a number in a PID namespace. A **PID namespace** determines how processes are numbered and which PIDs an observer can address. A **file descriptor** is a number in the observing program that refers to a kernel-managed object. A `pidfd` obtained using `pidfd_open(pid, 0)` holds a reference to the process identified at the time of the call. It does not freeze the process, reserve the numeric PID indefinitely, or retroactively bind a previous lookup.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/linux-pidfd-collection-evidence.svg' | relative_url }}" width="360" height="385" alt="A numeric PID pathname is looked up again on each open. A pidfd observes the referenced task’s exit. An already opened proc directory keeps relative lookups from reaching a replacement process." />
  <figcaption>Track the task lifetime with a pidfd and collect procfs entries relative to an opened process directory.</figcaption>
</figure>

| Reference | What it follows | Main limitation |
| --- | --- | --- |
| Fresh `/proc/PID/…` pathname | A numeric lookup through that procfs mount | A later open may bind to another task after the number is reused. |
| Opened `/proc/PID` directory plus relative open | The procfs directory already selected | Access can fail after exit. An old directory descriptor will not resolve entries of a later task that reuses the PID. |
| `pidfd_open(pid, 0)` plus poll | The specific acquired process; with flags zero, readiness refers to group exit | A pidfd is pollable. It does not provide process bytes through ordinary reads. |
| Recorded boot ID, namespace view, PID and start ticks | Context for comparing records across samples | Equivalent values help link observations. They do not replace a live handle or an executable identity. |

A pidfd and a procfs directory are **different acquisitions**. The first uses the caller's PID view. The second uses the procfs mount’s PID view, which can differ inside containers. Confirm that the views match, or map the IDs using verified namespace evidence. `NStgid` describes visible thread-group IDs, while `NSpid` describes thread IDs. In production, collect view and namespace identifiers where authorized, rather than joining a container’s PID to the same host number.

## 2. Follow a normal collection and an exit

In a fictional incident, an inventory agent asks whether a worker survived long enough to collect its metadata. The worker’s supervisor provides a current identity in the collector’s PID view. The collector opens a pidfd and the process directory, observes the pidfd has no exit notification, reads the expected attributes relative to the directory and polls the pidfd again. Capture start and finish timestamps and the start-time field from `stat`. A result obtained within that interval describes sampled fields. The program can still change between reads, including through `execve`, which can replace the process image while keeping the PID.

On the next collection the worker exits during the read. The pidfd signals termination. If its parent reaps it, the old proc directory no longer yields fresh attributes. An unqualified retry on the numeric pathname could sample a different process. Preserve partial bytes as a partial capture, along with the exit observation. A fresh PID lookup needs a fresh identity check.

The ordinary `pidfd_open` syscall was introduced in Linux 5.3. Exit notifications are returned by poll-style APIs. The current manual describes readability on exit and hangup after reaping. Use the readiness transition for the exercise. Keep raw masks and kernel version for deeper investigations because deployment versions differ.

## 3. Collect, detect and respond

1. **Anchor the starting record.** Preserve host identity, boot ID, PID view, PID, raw `stat` field 22 in clock ticks, and collection time. Read only the minimum permitted fields. Record the tick rate if converting to elapsed time. A stale alert with just a PID is insufficient to identify the process reached in a later lookup.
2. **Control the two acquisitions.** Where the operating context allows, acquire the pidfd before opening the proc directory. With matching PID views, verify the pidfd has not signaled exit after opening the directory and compare the observed start time to the initiating evidence. Poll before and after grouped reads. A signal during acquisition or collection requests a partial or unresolved classification unless another source establishes attribution. Keep a stable source identifier such as a service invocation or a previously recorded process-start event.
3. **Interpret failures.** A process can exit and be reaped normally. Procfs can also hide process entries or deny access based on mounting and access controls. A disappearing path, a permission error and an exit notification answer different questions. Record the actual failure, namespace view and collection interval. An unexpected process image in a long-running service can reflect an approved handoff or an unapproved change. Compare service and execution records before assigning intent.
4. **Keep evidence and response linked.** Preserve partial samples with a status and a timestamp. If the workload restarted, use its new process identity and, where available, service invocation ID. An old pidfd remains tied to the original task. It proves an observed lifetime transition, and it cannot establish who caused the exit or why. Verify cause with service, kernel or application logs.

## 4. Observe a self-owned child in two phases

Use a Linux system you own or have permission to use, with mounted procfs, a matching PID view, Linux 5.3 or later and Python 3.9 or later exposing `os.pidfd_open`. Download <a href="{{ '/assets/labs/linux-pidfd-collection-evidence/pidfd-cases.csv' | relative_url }}" download="pidfd-cases.csv">pidfd-cases.csv</a>. Save the code below as `review_pidfd.py` beside it and run `python3 review_pidfd.py`. It creates a child blocked on its own input pipe, opens the two handles, closes the pipe to let the child exit, and waits to reap it. It uses no external targets and no PID churn. The CSV contains expected states. The observations come from actual local syscalls.

```python
import csv
import errno
import os
from pathlib import Path
import select
import subprocess
import sys


def snapshot(proc_directory):
    try:
        descriptor = os.open("stat", os.O_RDONLY, dir_fd=proc_directory)
        with os.fdopen(descriptor, "rb") as entry:
            stat = entry.read()
    except OSError as error:
        if error.errno in {errno.ENOENT, errno.ESRCH}:
            return "unavailable"
        raise
    # Fields after the final ") " start at field 3, so field 22 is index 19.
    prefix, separator, fields = stat.rpartition(b") ")
    if not prefix or not separator or int(fields.split()[19]) < 0:
        raise ValueError("Invalid /proc stat")
    return "available"


def observe():
    command = [sys.executable, "-c", "import sys; sys.stdin.buffer.read(1)"]
    with subprocess.Popen(command, stdin=subprocess.PIPE) as child:
        try:
            pidfd = os.pidfd_open(child.pid)
            try:
                directory = os.open(f"/proc/{child.pid}", os.O_RDONLY | os.O_DIRECTORY)
                try:
                    poller = select.poll()
                    poller.register(pidfd, select.POLLIN)
                    before = (bool(poller.poll(0)), snapshot(directory))
                    child.stdin.close()
                    if child.wait(timeout=5) != 0:
                        raise RuntimeError("Child did not exit normally")
                    events = poller.poll(1000)
                    if any(mask & (select.POLLERR | select.POLLNVAL) for _, mask in events):
                        raise RuntimeError(f"Unexpected pidfd poll error: {events}")
                    after = (bool(events), snapshot(directory))
                finally:
                    os.close(directory)
            finally:
                os.close(pidfd)
        finally:
            child.stdin.close()
    return {"before_exit": before, "after_reap": after}


def main(path):
    with path.open(newline="", encoding="utf-8") as stream:
        expected = {
            row["phase"]: (row["pidfd_ready"] == "yes", row["relative_stat"])
            for row in csv.DictReader(stream)
        }
    observed = observe()
    for phase, result in observed.items():
        print(f"{phase}: pidfd_ready={result[0]}, relative_stat={result[1]}")
    if observed != expected:
        raise SystemExit(f"Mismatch: expected {expected}, observed {observed}")


if __name__ == "__main__":
    if not hasattr(os, "pidfd_open"):
        raise SystemExit("Requires Python 3.9+ with Linux pidfd_open support")
    fixture = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("pidfd-cases.csv")
    main(fixture)
```

| Phase | Expected observations |
| --- | --- |
| `before_exit` | No pidfd readiness and a successful relative `stat` read. |
| `after_reap` | pidfd ready and a subsequent relative `stat` read unavailable. This compares the originally opened handles. |

If Python has no `pidfd_open`, the kernel refuses the syscall or procfs is inaccessible, check the OS, Python binding, PID view and sandbox policy. Preserve permission failures as distinct from a departed process. To verify the checker detects a mismatch, copy the CSV and change `after_reap,yes,unavailable` to `after_reap,no,unavailable`. Run `python3 review_pidfd.py altered.csv` and expect a nonzero exit. The lab exercises exit and reaping. Numeric PID reuse and cross-namespace collection are discussed using documentation.

## 5. Check your understanding

1. **Two numeric-path reads succeeded. What is still missing?** Show that they were tied to one process instance and scoped to the same view and interval.
2. **Does a pidfd prove the same executable stayed loaded?** A pidfd tracks the process lifetime. An exec can change its image. Check execution or executable evidence.
3. **A directory-relative read fails after reaping. What should a collector record?** Keep the partial capture, the original process context and the exit evidence. Revalidate any new lookup independently.

Complete the chapter when you can explain the difference between a numeric lookup, a live process handle and historical identity fields, and show both observations in the lab.

## Official references

Reviewed **2026-12-02**. The current Linux and Python documentation covers the syscall, procfs and Python binding. Linux 5.3 and Python 3.9 are the historical introduction points. Check deployed builds for version-specific behavior.

- [Linux man-pages · pidfd_open(2)](https://man7.org/linux/man-pages/man2/pidfd_open.2.html)
- [Linux kernel · The /proc filesystem](https://docs.kernel.org/filesystems/proc.html)
- [Linux man-pages · proc_pid_stat(5)](https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html)
- [Linux man-pages · proc_pid_status(5)](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html)
- [Linux man-pages · pid_namespaces(7)](https://man7.org/linux/man-pages/man7/pid_namespaces.7.html)
- [Linux man-pages · execve(2)](https://man7.org/linux/man-pages/man2/execve.2.html)
- [Python · os.pidfd_open](https://docs.python.org/3/library/os.html#os.pidfd_open)

[Previous · Linux process identity evidence]({{ '/wiki/linux-process-evidence/' | relative_url }}) · [Next · Open files and deleted paths]({{ '/wiki/linux-open-file-evidence/' | relative_url }}) · [Compare systemd invocation evidence]({{ '/wiki/systemd-service-invocation-evidence/' | relative_url }})
