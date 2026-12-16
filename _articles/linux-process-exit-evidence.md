---
title: "Linux Process Exit Evidence · Tell Exit Codes from Signals"
description: "Compare Linux child wait records, Bash status and systemd results. Reproduce seven controls for ambiguous exit numbers and hidden pipeline failures."
category: dfir
tags: [Linux, Process Investigation, Bash, systemd, DFIR, Blue Team]
level: Beginner
updated: "2026-12-08"
translation_url: /ko/wiki/linux-process-exit-evidence/
---

**Learning path** · [Linux process identity]({{ '/wiki/linux-process-evidence/' | relative_url }}) → process termination → [systemd service invocation evidence]({{ '/wiki/systemd-service-invocation-evidence/' | relative_url }}). For memory-related termination, continue to [cgroup memory evidence]({{ '/wiki/linux-cgroup-memory-evidence/' | relative_url }}).

A report job prints `143`. Did it choose that exit code, or did Linux terminate it with a signal? The number alone cannot tell you. Find the process or wrapper that produced the number, then ask what evidence it kept about the child and the work.

## 1. Follow the result from process to caller

A **process** is one running instance of a program. Its **parent** can collect the child's state change through a **wait** interface. The operating system distinguishes a normal exit from termination caused by a signal. In this context, *normal exit* describes the mechanism, so a normal exit can still report an error.

An **exit code** is a value returned through a normal exit. Zero is the usual success convention and nonzero meanings depend on the program. A **signal** is a notification to a process. For example, a process may handle `SIGTERM` and exit normally, or it may terminate under the default signal action. The wait record describes how the process ended and does not identify who sent the signal. A **wrapper** is a caller such as a shell or job runner that reports its own status or converts the child's result into a smaller set of values.

<figure>
  <img src="{{ '/assets/diagrams/linux-process-exit-en.svg' | relative_url }}" alt="A normal exit with code 143 and default termination by SIGTERM yield distinct Linux waitid results, but Bash reports 143 for both. Collect the wait reason and value before flattening." width="480" height="375">
  <figcaption>Figure 1. The same Bash status can come from different child outcomes. A parent wait record preserves the distinction.</figcaption>
</figure>

| Evidence | What the value represents | What else to check |
| --- | --- | --- |
| Linux `waitid()` | For a terminated child, `si_code` identifies the reason. `si_status` is an exit code for `CLD_EXITED`, or a signal number for `CLD_KILLED` or `CLD_DUMPED`. | Save reason and value together. Other reasons can describe nonterminal changes. |
| Linux `waitpid()` | Returns the child's PID and fills a separate encoded status. | Use `WIFEXITED` before `WEXITSTATUS`, and `WIFSIGNALED` before `WTERMSIG`. The integer status is encoded. |
| Bash `$?` | Status reported for the most recent foreground pipeline. For a command terminated by fatal signal N, Bash uses `128 + N`. | Capture it immediately. Record the shell and stage, since wrappers can remap status and shell conventions vary. |
| systemd unit and main process | `Result` describes the unit outcome. Read `ExecMainCode` and `ExecMainStatus` together for the recorded main process. | Check the invocation ID, service type, unit settings and logs. A restarted unit may now show a different run. |

## 2. A normal run and a hidden failure

In a fictional nightly export, the exporter starts for run `report-42`, emits the complete report, and exits 0. A downstream compressor exits 0 too. The wrapper records both stages and the recipient confirms the new object's digest and size for the same run ID. The agreed application result is backed by the output and recipient evidence.

Now suppose the exporter exits 7 after emitting partial output. The compressor can still exit 0 if it successfully compresses the bytes it received. Bash by default returns the status of the last stage, so a monitor that records only the pipeline can report success. With `pipefail`, Bash selects the rightmost nonzero status, or 0 when all stages succeed. Bash's `PIPESTATUS` captures each stage. Save it immediately from the same shell, because the next foreground command can overwrite it. A stage that intentionally stops reading early can cause an upstream `SIGPIPE`, so check what each stage promised to do before classifying a nonzero value.

A wrapper can also omit failures accidentally or deliberately by unconditionally returning success. Treat that as a possibility to verify through approved wrapper configuration and before-and-after evidence. Avoid attributing intent solely from the observed aggregate status.

## 3. Collect the original outcome and corroborate it

1. **Identify the run and observer.** Preserve UTC time, host and boot ID, process start time and PID namespace where relevant, service or job invocation ID, and the exact field that contained the status. Keep the supervisor's raw exit reason and value alongside any normalized value. Correlate with the actual workload PID rather than assuming the wrapper and worker have the same PID.
2. **Read the supervisor's policy.** On an approved systemd host with access to the unit and journal, read the active settings and service history. The commands below are read-only. Replace the fictional unit and select the relevant boot and time range. These reads describe different snapshots, so compare invocation IDs before pairing them.

   ```bash
   systemctl show report-export.service \
     -p InvocationID -p ExecMainPID -p ExecMainCode \
     -p ExecMainStatus -p Result -p SuccessExitStatus
   journalctl -b -u report-export.service --output=short-iso-precise
   ```

3. **Connect the outcome to work and cause.** For a masked pipeline error, preserve per-stage status, stderr, wrapper revision, and output size or checksum. Check for incomplete delivery before retrying under the workflow's duplicate-handling policy. For a suspected forced stop, match the same instance and time to deployment or scheduler events, authorized signal audit records if collected, and kernel or supervisor evidence. A shell `137` is consistent with Bash's encoding of `SIGKILL` and can also be an explicit exit code. Even confirmed `SIGKILL` leaves the sender unresolved. A cgroup v2 `memory.events.local` `oom_kill` delta is cgroup-level evidence. Use victim records or comparable runtime telemetry to identify a process.

systemd can classify configured status values or signals as successful via `SuccessExitStatus=` without changing the raw numeric exit status. It can also report a unit failure from a timeout or failed helper even when the main process ran differently. Confirm what the supervisor evaluated, and validate the application result using downstream evidence.

## 4. Run the lab on a Linux test host

Download [linux-process-exit-lab.py]({{ '/assets/labs/linux-process-exit-lab.py' | relative_url }}){: download="linux-process-exit-lab.py"}. Run it in a workspace you control with Linux, Python 3.8+ and Bash. The script uses fixed benign commands, signals only its own disposable children, and reads no operational logs. It needs no root access or network.

```bash
python3 linux-process-exit-lab.py
```

Predict the results for a child exiting 143 and a child receiving default `SIGTERM` before running. Expect `CLD_EXITED, 143` versus `CLD_KILLED, 15` from the wait controls and 143 from Bash in both cases. For the pipeline, the stage outcomes are `7 0` in both tests, and the aggregate changes from 0 to 7 with `pipefail`. The final line should be `PASS 7/7 Linux waitid and Bash controls`.

If the file cannot be opened, check the download name and working directory. If the script says Linux or Bash is missing, use a Linux test environment with Bash on `PATH`. If subprocess creation is blocked by a restricted environment, use an approved test host. A changed status should be examined using the line's expected and observed values before assuming it reflects the kernel rather than the wrapper.

**Validation scope.** The seven controls launched real Linux child processes using Python 3.12.16 and GNU Bash 5.2.37. The report timeline is fictional. The systemd and cgroup collection examples were reviewed against official documentation. No service, OOM workload or production host was exercised.

## 5. Check your understanding

1. **A job summary shows 143. What extra field resolves normal exit versus signal termination?** Ask for the parent or supervisor's wait reason as well as its value. `CLD_EXITED` with 143 and `CLD_KILLED` with 15 are different outcomes.
2. **A pipeline shows stage statuses `7 0` and overall status 0. Was the export successful?** The last stage succeeded. The first reported an error. Verify the application output and recipient's record before marking it complete.
3. **A worker is confirmed to have died from `SIGKILL`. Can you report that memory ran out?** Confirm memory pressure and match a kernel victim record or equivalent evidence to that worker. A confirmed signal establishes the mechanism of death, while its cause requires corroboration.

Completion means reproducing all seven outcomes, writing down which observer reported each value, and naming independent evidence for the affected job's success or stop.

## Official references

Reviewed on 2026-12-08. The lab uses Bash 5.2 and Python 3.12. The Linux man-pages and cgroup v2 references describe Linux interfaces. Check the installed systemd version, configuration and telemetry for operational use.

- [Linux man-pages · wait, waitpid and waitid](https://man7.org/linux/man-pages/man2/waitpid.2.html)
- [GNU Bash Reference Manual · Pipelines, Exit Status and Bash Variables](https://www.gnu.org/software/bash/manual/bash.pdf)
- [systemd 262 · Service settings and exit classification](https://www.freedesktop.org/software/systemd/man/262/systemd.service.html#SuccessExitStatus=)
- [systemd 262 · Process exit and service result fields](https://www.freedesktop.org/software/systemd/man/262/systemd.exec.html)
- [Linux kernel · cgroup v2 memory events](https://www.kernel.org/doc/html/latest/admin-guide/cgroup-v2.html#memory-interface-files)

## Follow a termination to the surviving core dump evidence

[Linux core dump evidence]({{ '/wiki/linux-coredump-retention-evidence/' | relative_url }}) traces process termination, handler metadata and the availability of the memory image.
