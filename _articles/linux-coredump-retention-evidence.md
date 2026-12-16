---
title: "Linux Core Dump Evidence · From Signal to Retained File"
description: "Separate process termination, systemd-coredump metadata and the availability of the memory image using ten checks."
category: dfir
tags: [Linux, systemd, Core Dumps, DFIR, Evidence Preservation, Blue Team]
level: Beginner
updated: "2026-12-17"
translation_url: /ko/wiki/linux-coredump-retention-evidence/
---

A Linux service terminated with a signal. Its crash report is still visible, but the corresponding file cannot be opened. Those are three different observations. This chapter follows the event from process exit to the surviving evidence. Start with [Linux process exit evidence]({{ '/wiki/linux-process-exit-evidence/' | relative_url }}) for wait status and shell exit numbers.

## 1. Separate termination, processing and availability

A **signal** is an operating-system notification. Some signals have a default action that can terminate the process and trigger a core dump. A **core dump** is a snapshot containing selected process memory and state. Its contents depend on the process, kernel and collection policy. A **handler** processes the dump. On a system using systemd-coredump, the handler can write metadata to the **journal** and store the memory image separately or in the journal.

| Layer | Evidence | What to check separately |
| --- | --- | --- |
| Process termination | A parent reads `waitpid` and interprets `WIFSIGNALED`, `WTERMSIG` and `WCOREDUMP`. A service manager can record a result | Exact cause, crashing image and whether the collector ran |
| Handler record | Journal entry with crash PID, executable, time or signal where present | Whether a complete memory image was stored |
| Storage and retention | `coredumpctl` status, accessible external file or journal payload | Whether the image is complete and whether the operator is allowed to acquire it |

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/linux-coredump-retention-evidence-en.svg' | relative_url }}" width="360" height="485" alt="A terminating signal and kernel dump checks may lead to a handler record. The handler can write journal metadata and may store a memory image. The two artifacts can expire independently.">
  <figcaption>Figure 1. A journal entry can outlive the external file. Check both sources before explaining the gap.</figcaption>
</figure>

## 2. Follow the kernel and handler decisions

1. Verify whether the process exited normally or was terminated by a signal. A flat shell number such as 134 can represent an explicit exit or reflect `128 + SIGABRT` in a shell using that convention. A parent can distinguish these with the raw wait status. `WCOREDUMP`, checked after `WIFSIGNALED`, describes what the kernel reported. It does not guarantee a retrievable file now.
2. Check the collection route and policy that applied at the time. Linux `kernel.core_pattern` can select a file or a userspace handler. Pipe and newer socket handling depend on the kernel and installed systemd. A process can be nondumpable. Resource limits, file-system state and handler settings can affect what survives. Linux documents different `RLIMIT_CORE` behavior for a piped handler, so the limit alone is an incomplete explanation.
3. Verify storage and processing policy in the actual handler. With systemd-coredump, `Storage=` controls retention location, and `ProcessSizeMax=` controls processing of large cores. Upstream documentation notes that a core can temporarily touch disk during processing even with `Storage=none`. Combining `Storage=none` and `ProcessSizeMax=0` leaves only the log entry if the event reaches the handler. Treat installed configuration and version as separate evidence from upstream defaults.
4. Compare the journal and external file retention windows and permissions. Separate cleanup can leave a metadata row after the dump file has gone.

| `COREFILE` | Interpretation in current upstream `coredumpctl` |
| --- | --- |
| `present` or `journal` | The external file is accessible to the current operator, or the dump was stored in the journal, respectively |
| `truncated` | The collector retained only part of the image |
| `missing` | A recorded external file was stored and is now gone |
| `error` | The tool cannot access the file. Check permissions and storage |
| `none` or `-` | The image was not stored, or it was not available, respectively |
| No row | Record the query window, host, boot and journal permissions before drawing a conclusion |

## 3. Read a normal operational example

A fictional report worker aborts after an application invariant fails at 08:04 UTC. The supervising unit records the signal and restarts it. On the same host and boot, a systemd-coredump journal row records its executable, PID and crash timestamp. An initial review reports `present`. A later investigation shows `missing` and the team confirms the external-file cleanup schedule. The retained journal and service logs support the crash sequence. The exact contents of the lost image are unknown.

Unexpected crashes can arise from routine defects, resource pressure, deployment changes or intentional activity. An unexpected change to collection policy or an unexplained disappearance merits investigation, while normal cleanup, permissions and sampling can look similar. Preserve service logs and approved configuration history, compare deployment times and group repeat crashes by build ID or executable identity. A signal or absent image alone cannot identify an exploit or prove evidence was removed deliberately.

## 4. Collect the context before acquiring memory

| Observation | Compare first | Record or action |
| --- | --- | --- |
| Exit seen, no handler row | Host and boot, collection route, runtime policy, local journal and forwarding coverage | Record the examined UTC window and whether the daemon was expected on this host |
| Matching handler row, payload missing or truncated | `COREFILE`, configured storage and limits, journal receipt time, permissions and cleanup history | Preserve the metadata and exact availability result. Treat a partial image as partial evidence |
| Accessible image with approval to acquire | Scope, build ID, source hash, restricted destination and access permissions | Acquire an approved copy, preserve hashes and analyze the working copy in a controlled environment |

Join on host and boot plus crash time, executable and service or cgroup context. A PID can be reused, and host PID and container PID can differ. Compare `COREDUMP_PID`, `COREDUMP_TIMESTAMP` (where present, kernel time in epoch microseconds), `COREDUMP_EXE`, `COREDUMP_UNIT` and signal. Journal fields like `_SYSTEMD_UNIT` can describe the **logging** process. Use the crash-specific fields for the crashed process. Keep tool version, exact filter and the operator's access scope. A dump can contain credentials and private application data. Keep it under incident-response access controls and avoid sending it to an ordinary ticket or chat. See [Linux journal coverage]({{ '/wiki/linux-journal-coverage/' | relative_url }}) and [digital evidence preservation]({{ '/wiki/evidence-preservation/' | relative_url }}).

These read-only examples list metadata. They require a system using systemd-coredump, installed tools that support these options, and permission to query the relevant journal. Replace the example window with the actual one and select the relevant host, boot and journal. The selected JSON fields are a limited view for review. They do not replace the preserved acquisition.

```sh
start='2026-12-17 08:00:00 UTC'
end='2026-12-17 08:10:00 UTC'

coredumpctl --since "$start" --until "$end" list
journalctl --since "$start" --until "$end" --output=json \
  --output-fields=MESSAGE_ID,COREDUMP_PID,COREDUMP_TIMESTAMP,COREDUMP_UNIT,COREDUMP_EXE,COREDUMP_SIGNAL,COREDUMP_TRUNCATED \
  MESSAGE_ID=fc2e22bc6ee647b6b90729ab34a250b1
```

## 5. Run an approved local exercise

Download [the Python core dump evidence exercise]({{ '/assets/labs/linux-coredump-retention-evidence.py' | relative_url }}). Use Linux, Python 3.9 or later, and a local environment that permits creating a child process and setting its nondumpable flag. The script only signals its own disposable child after setting that flag. It leaves system configuration alone and creates no memory dump.

```sh
python3 linux-coredump-retention-evidence.py
```

| Checks | Expected evidence |
| --- | --- |
| Two actual child waits | Explicit exit 134 and termination by signal 6 are distinct. The nondumpable child has a false core-dump bit |
| Eight synthetic collection observations | Stored external or journal, partial, access error, removed external file, not stored, unavailable, and no row remain distinct |

Expect `10/10 checks matched.` The waits ran on Linux 6.18.64 with Python 3.12.16. The eight status examples are synthetic and the systemd commands and collection behavior were reviewed in documentation. No live coredump collection was exercised. If the wait probe reports exit 125, the child could not set its nondumpable flag. Use an approved Linux environment that supports the call. Stop if it reports any unexpected wait result.

## 6. Check your reasoning

1. **Is exit 134 enough to conclude a core exists?** Look for the raw wait result or the supervisor record and then inspect handler and storage evidence.
2. **The crash is still listed as `missing`. What does this add?** There is a record of an earlier external file. Find the storage or retention evidence before assigning the cause of its disappearance.
3. **Should you join the handler's `_SYSTEMD_UNIT` to the crashing service?** Use crash-specific metadata such as `COREDUMP_UNIT` plus host, boot, time and executable instead.
4. **The data source has no row. Can you rule out a crash?** Verify access, route, boot and retention. Report the scope of the negative finding.

Complete the chapter when you can reproduce the ten checks and identify which evidence supports termination, collection and current availability. Continue with [systemd service invocation evidence]({{ '/wiki/systemd-service-invocation-evidence/' | relative_url }}).

## Official references

Reviewed 2026-12-17.

- [Linux core(5)](https://man7.org/linux/man-pages/man5/core.5.html), [waitpid(2)](https://man7.org/linux/man-pages/man2/waitpid.2.html) and [PR_SET_DUMPABLE(2const)](https://man7.org/linux/man-pages/man2/PR_SET_DUMPABLE.2const.html) · Linux man-pages reviewed December 2026. Kernel routing, wait semantics and process dumpability.
- [systemd-coredump](https://www.freedesktop.org/software/systemd/man/latest/systemd-coredump.html) · Current upstream manual reviewed December 2026. Handler routes and crash-specific journal fields.
- [coredumpctl](https://www.freedesktop.org/software/systemd/man/latest/coredumpctl.html), [coredump.conf](https://www.freedesktop.org/software/systemd/man/latest/coredump.conf.html) and [journalctl](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html) · Current upstream manuals, December 2026. Status meanings, storage policy and metadata queries. Check the installed release.
