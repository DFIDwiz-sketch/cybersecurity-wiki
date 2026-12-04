---
title: "systemd Service Watchdog · Trace a Missed Heartbeat to Recovery"
description: "Separate a watchdog result, a restart on the same boot and actual service recovery, with an offline evidence lab and local libsystemd test."
category: dfir
tags: [Linux, systemd, Journald, Availability, Blue Team, DFIR]
level: Beginner
updated: "2026-12-04"
translation_url: /ko/wiki/systemd-service-watchdog-evidence/
---

A Linux worker stops handling jobs. The journal reports a watchdog failure, then systemd starts the unit again. Determine which invocation failed, whether another invocation actually started, and when the worker resumed useful work. The three answers may have different times.

## 1. Which watchdog are you investigating?

A **service watchdog** is a timer maintained by the systemd service manager for a single service invocation. `WatchdogSec=` sets the timeout after startup completes. An application that supports the protocol periodically sends `WATCHDOG=1` to the notification socket. The recommended send interval is about half the watchdog interval to leave margin. `NotifyAccess=` limits which service processes can notify the manager. It defaults to `main` when watchdog notification access is needed and the setting is omitted. A helper process can log that it sent a message without the manager accepting or attributing it to the unit.

| Evidence | What it addresses | What to check next |
|---|---|---|
| `READY=1` under `Type=notify` | The service tells the manager its startup criteria are met | A real request or job verifies application function |
| `WATCHDOG=1` accepted by the manager | Heartbeat at a point in the invocation | Whether it is tied to useful work and continues before the deadline |
| `Result=watchdog` for that invocation | Manager recorded a watchdog action | Deadline missed or explicit application trigger, then the underlying cause |
| `start-limit-hit` | Manager blocked a later start under its start limit | The failures that preceded the limit |
| Hardware watchdog reset evidence | Host or platform recovery path | Boot ID, kernel or hardware management evidence and outage window |

The hardware watchdog is separate. On suitable hardware `RuntimeWatchdogSec=` controls a device the system manager services. If the device is no longer serviced, it can reset the host. Application health checks at a load balancer answer a different question again. They can fail while a local watchdog heartbeat still arrives, for example when a dedicated heartbeat thread keeps running but request workers are blocked.

## 2. Follow one invocation

![After startup completes, the manager expects service heartbeats. A deadline or application trigger can cause a watchdog action. Check restart policy and rate limiting, then verify work on the new invocation.]({{ '/assets/diagrams/systemd-service-watchdog-evidence.svg' | relative_url }})

*Follow events with the same boot ID. A fresh invocation and an application health check answer distinct questions.*

In this fictional example a queue worker has `Type=notify`, a 12-second watchdog, `Restart=on-watchdog` and a configured restart delay. After the manager accepts readiness at boot-monotonic second 200, the worker sends heartbeats around seconds 206 and 212. It stops doing work, and no more accepted heartbeats arrive. At about second 224 the manager records the watchdog timeout. Systemd normally terminates the service with SIGABRT, or sends the configured `WatchdogSignal=`. Capturing a core dump depends on host and service policy.

The manager may schedule another start according to `Restart=` and the unit rate limit. A later invocation has a new invocation ID under the same boot. Its startup record establishes that the manager started it, and a completed test job or service metric establishes recovery for that observation. A restart request, an increase in the restart counter, or an active service state alone cannot establish completed work. Start rate limiting applies to automatic and manual starts. A start blocked by the rate limit is the later outcome of the sequence.

## 3. Distinguish the action from its cause

- **Deadline recorded.** A manager watchdog timeout shows the outcome at the notification boundary. Look for deadlock, I/O latency, CPU contention, memory pressure or loss of notification attribution. An application log saying it sent the heartbeat shows a sender-side observation. Check the sending process role, service configuration and privilege boundary before assuming the manager received it.
- **Explicit application trigger.** Since systemd 243, `sd_notify` documents an application notification that requests the watchdog action when it detects an internal error. This can produce the same general result as a missed heartbeat. Confirm the exact path with an application-side record and manager evidence; `watchdog` alone does not identify the path.
- **Same signal, other cause.** SIGABRT also occurs in application aborts. Look for the recorded service result, coredump metadata if authorized, and application trace. For `oom-kill` compare past and current kernel or cgroup evidence. See [Linux cgroup memory evidence]({{ '/wiki/linux-cgroup-memory-evidence/' | relative_url }}).
- **Possible misuse.** An unauthorized unit drop-in or configuration change can alter the timeout, notification permissions or restart policy. Compare effective configuration and its change history. Repeated restart timing is a reason to investigate, and can also follow a deployment regression or resource pressure. Avoid inferring an attacker or host reboot from a process signal or one gap in logs.

## 4. Collect, detect and respond

Collect host, UTC time, boot ID, exact unit name, past and new invocation IDs if available, manager result, exit status and resource metrics around the event. Read current configuration only as a snapshot. For the historical result use retained manager journal entries, and link application entries to their invocation when the journal contains that field. On systemd hosts with sufficient journal permissions, these read-only commands illustrate the collection path for a unit you are authorized to observe. Replace the example unit and select the incident boot from the boot list. Use monotonic output for elapsed order within one boot, and UTC evidence for cross-host timelines.

~~~sh
journalctl --list-boots
journalctl -b 0 -u example-worker.service -o short-monotonic
systemctl show example-worker.service -p InvocationID -p Result -p NRestarts -p WatchdogUSec -p Restart -p FragmentPath -p DropInPaths
~~~

`-b 0` selects the current boot. If the incident occurred on another retained boot, use that boot ID. For field-level evidence prefer JSON or verbose output. A unit's application fields and the manager's own records are not identical. See [service invocation evidence]({{ '/wiki/systemd-service-invocation-evidence/' | relative_url }}) for how to attribute both. Empty or rolled-over journals cannot show that a heartbeat or restart did not occur.

Alert on repeated watchdog failures of the same critical unit and correlate with the count of affected instances and actual job failures. A change window may explain the timing; use configuration provenance and independent metrics. Preserve relevant journal rows, unit paths and configuration, cgroup counters and the authorized application evidence before a restart or cleanup. Limit repeated failures through the existing incident procedure and confirm a successful workload-specific check before declaring recovery.

## 5. Authorized offline and library exercises

Download <a href="{{ '/assets/labs/systemd-service-watchdog-evidence/watchdog-timelines.json' | relative_url }}" download>watchdog-timelines.json</a> and <a href="{{ '/assets/labs/systemd-service-watchdog-evidence/review-watchdog.py' | relative_url }}" download>review-watchdog.py</a> to one directory. The JSON contains fictional normalized records, including a simplified manager result and independently collected evidence. The Python 3.12 exercise interprets the records and makes no manager calls.

~~~sh
python3 review-watchdog.py watchdog-timelines.json
~~~

| Case | Expected finding | Next check |
|---|---|---|
| A | `watchdog-recovered` | A deadline is recorded. A distinct invocation on the same boot completed a workload check. |
| B | `restart-unverified` | Restart was scheduled. Find an actual new invocation. |
| C | `watchdog-result-only` | Manager result alone does not distinguish the trigger path. |
| D | `other-result` | ABRT without a watchdog result needs another explanation. |
| E | `watchdog-start-limit` | Confirm which failures preceded the blocked start. |
| F | `boot-changed` | Compare host-level evidence before attributing the new boot. |
| G | `restart-health-unverified` | A new invocation was observed. Find independent workload success. |
| H | `watchdog-explicit-trigger` | The timeline includes independent application trigger evidence. Investigate why it triggered. |

Optional on Linux with `libsystemd.so.0` installed, run `python3 review-watchdog.py --library-demo`. The child calls the installed `sd_watchdog_enabled()` with a synthetic environment. It reports disabled without an interval, 12,000,000 microseconds for its own PID and disabled when the specified PID is different. This verifies what the library tells the application to expect, before it sends any heartbeat. No socket or manager is contacted. If the library is missing, run the evidence exercise by itself. If the timeline file cannot be opened or parsed, check the working directory, filename and that it is a JSON download. The cases and library call were executed with Python 3.12 and libsystemd 257.13. Notification delivery, manager attribution, expiry, reboots and restart policy were reviewed in the manuals and were not executed.

## 6. Check your reasoning

1. **Is ABRT enough to diagnose a watchdog action?** Find the manager's recorded result for the correct invocation. Application aborts can use the same signal.
2. **Does `watchdog` identify why heartbeats stopped?** It narrows the investigation to a watchdog action. Check the application timeline, process attribution and resource evidence to distinguish a missed deadline from a known application trigger.
3. **The unit is active after a restart. Is the service recovered?** Look for a successful operation from the replacement invocation and corroborate with service metrics or a relevant health check.

**Completion criterion.** Classify A–H and explain which added evidence distinguishes A from G, and E from F. In your handoff list one confirmed outcome and one unanswered question for C.

## Official references

Reviewed 2026-12-04. Upstream settings were checked in systemd v261 documentation; the library step used libsystemd 257.13. Confirm your distro's version and backports before collecting.

- [systemd.service, v261](https://www.freedesktop.org/software/systemd/man/261/systemd.service.html) and [systemd.unit](https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html) · service timeout, notification access, restart policy and start limits.
- [sd_notify](https://www.freedesktop.org/software/systemd/man/latest/sd_notify.html) and [sd_watchdog_enabled](https://www.freedesktop.org/software/systemd/man/latest/sd_watchdog_enabled.html) · notification semantics, trigger availability since v243 and keep-alive interval.
- [systemd.exec](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html), [journalctl, v257](https://www.freedesktop.org/software/systemd/man/257/journalctl.html) and [systemd-system.conf](https://www.freedesktop.org/software/systemd/man/latest/systemd-system.conf.html) · service results, evidence timestamps and host hardware watchdog settings.
