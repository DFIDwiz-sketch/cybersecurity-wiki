---
title: "Windows Event 4616 · Reconstruct a System Clock Change"
description: "Compare the old and new clock values, preserve source log order, and corroborate a clock change without rewriting evidence."
category: dfir
tags: [Windows, Event Logs, Windows Time, Incident Timeline, DFIR, Blue Team]
level: Intermediate
updated: "2026-12-03"
translation_url: /ko/wiki/windows-system-time-change-evidence/
---

A process creation has an earlier timestamp than a preceding logon in the same Security log. Before reversing the incident story, check whether the host changed its clock. This chapter extends [incident timeline evidence]({{ '/wiki/incident-timeline-evidence/' | relative_url }}) with a Windows-specific way to separate the clock reading, record order and independently observed time.

## 1. Start with separate clocks

**Wall-clock time** is the host's estimate of calendar time. A **clock step** changes that estimate abruptly. A **rate adjustment** changes how quickly the clock moves and may leave no sharp discontinuity. UTC notation describes the time basis of a value. It cannot tell you whether the host was synchronized. A display time zone change can alter how a time appears without stepping the system clock.

**Security event 4616** from `Microsoft-Windows-Security-Auditing` records a system-time change. Microsoft's Windows event reference describes it as logged regardless of the **Audit Security State Change** subcategory setting. That statement concerns source generation. Retention, log access, forwarding filters and the deployed build still affect whether you can find a record. Absence of 4616 in a search is not evidence that time stayed accurate.

| Evidence | What it answers | Limit |
| --- | --- | --- |
| `EventData/PreviousTime` and `NewTime` | What clock values the event reports before and after the change, in UTC | Their difference is a reported adjustment. Neither value calibrates the host against a reference |
| `System/TimeCreated` | What time the event itself carries | The host's clock can shift. Treat this field separately from the two payload values |
| `System/EventRecordID` | Record number assigned when the event was logged | Compare within a verified original host/channel and continuous log scope. This is record order rather than a universal order of actions |
| Collector reception and independent sensor time | When a copy arrived or an activity was observed elsewhere | Forwarding and index queues add delay. Verify the independent clock and the event match |

A positive `NewTime − PreviousTime` is a forward step. A negative value is a backward step. Preserve the original timestamp strings, including fractional digits, and do arithmetic on parsed UTC values.

## 2. Follow a clock step

In this **fictional** host's Security log, record 120 is a logon with timestamp `12:00:00Z`. Record 121 is a 4616 event whose payload changes `12:00:02Z` to `11:58:02Z`, a step of −120 seconds. Record 122 is a process creation logged at `11:58:07Z`. Sorting only the timestamps puts the process creation ahead of the logon. The original record numbers put its record later in the same log stream.

| Source Security record | Recorded timestamp | Additional observation |
| --- | --- | --- |
| 120 · 4624 | 12:00:00Z | Logon record |
| 121 · 4616 | 11:58:02Z | Payload: 12:00:02Z → 11:58:02Z |
| 122 · 4688 | 11:58:07Z | Process creation record |

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/windows-system-time-change-en.svg' | relative_url }}" alt="Security record 120 shows 12:00:00 UTC. Record 121 reports a 120-second backward step and record 122 shows 11:58:07 UTC, despite its higher record number.">
  <figcaption>The source append order and the wall-clock values can diverge at a clock step. The example does not link the logon to the process.</figcaption>
</figure>

The exact `TimeCreated` shown for 4616 is an example, not a rule that it must equal `NewTime`. The record sequence and change fields justify segmenting the source timeline. They do not establish when all underlying actions actually occurred. Independent authentication, application or network observations are needed to anchor activities across the step. Common explanations include legitimate time correction, boot or resume, hypervisor synchronization and authorized administration. An unauthorized change can complicate investigation and time-sensitive controls. A process path or SYSTEM context alone cannot establish intent.

## 3. Collect, detect and respond

1. **Preserve original evidence.** Collect the source Security EVTX or original XML and separately retain collector copies and collection times. Capture the source computer, provider, channel, record ID, event version, event timestamp and raw event data. Record the boot and log continuity context. Do not use a collector's index order as the source order. Confirm record-ID meaning and scope in forwarded or normalized data before comparing it.
2. **Identify the reported actor and process.** Review `SubjectUserSid`, `SubjectLogonId` and, when present, EventData `ProcessId` and `ProcessName`. EventData `ProcessId` is distinct from the Windows event's `System/Execution` process ID. On the same host and appropriate time/boot context, compare a matching 4624 logon ID or 4688 process creation if success auditing and collection were available. Account for PID reuse. Microsoft's 4616 reference describes LOCAL SERVICE as typical for legitimate correction. Verify the service, time-source and change context before closing a case.
3. **Review time telemetry.** Compare the Windows Time service's Operational channel where supported and retained. Its events can describe synchronization state, configuration, time sources and clock adjustments. For a live approved host, run `w32tm /query /source` and `w32tm /query /status` with the permissions documented for the system. These describe current state. Review VM guest time settings and independent sources for the earlier interval. Confirm time-source identity before assuming NTP caused the step.
4. **Split the timeline into bounded segments.** Track record order within each verified source scope. Preserve all raw UTC values and label the suspected boundary. Where independent measurements exist, estimate offset and uncertainty separately on each side. Do not apply the jump as a fixed correction to the entire host history. Mark overlapping uncertainty or unmatched records as unresolved.
5. **Triage against the baseline.** Track step size and sign by role and host, process and subject, time-source changes, and proximity to security or service activity. Unusual recurring corrections on a domain controller or records near unexpected privilege activity merit closer review. Compare with reboot, maintenance and sync history. Use approved incident procedures to preserve evidence, restore authorized time sources and verify that cross-source timelines agree again.

With Security log read permission on a Windows host, this bounded query preserves named XML data for up to 30 matching records. It is a recent-record spot check. Use authorized EVTX export and wider collection for incidents, especially when the wall clock may have moved outside a timestamp filter.

~~~powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    ProviderName = 'Microsoft-Windows-Security-Auditing'
    Id = 4616
} -MaxEvents 30 | ForEach-Object { $_.ToXml() }
~~~

## 4. Approved offline lab · six checks

Download <a href="{{ '/assets/labs/review_windows_clock_change.py' | relative_url }}" download>review_windows_clock_change.py</a> and run with Python 3 in a private working directory. This script uses synthetic XML. It does not change a clock or read a live Windows log. Its source and segment labels represent externally verified context, outside the native event schema.

~~~bash
python3 review_windows_clock_change.py
~~~

| Test | Expected result |
| --- | --- |
| Backward and forward step | −120 and +120 seconds respectively |
| Seventh decimal digit | A synthetic change of 0.0000001 seconds is retained in the calculation. The example does not imply hardware accuracy |
| Record order and wall clock | The adjacent 120 → 121 transition reverses the wall-clock order |
| Scope controls | Different sources, hosts and log segments are kept separate |
| Missing change payload | Adjustment stays unknown |

Expect `6 controls passed.` A failure prints its label. Use the original download and Python 3. The lab expects explicit UTC timestamps with up to seven fractional digits. The six cases were executed on cloud Linux, Python 3.12.16. Windows event generation, PowerShell and W32Time were reviewed against documentation.

## 5. Check your understanding

- **Does a trailing `Z` prove the time is accurate?** It identifies the UTC notation. Check synchronization and independent evidence for accuracy.
- **Can a higher record ID with an earlier timestamp mean a clock step?** Yes, within a verified original stream. Review the 4616 payload and other collection or logging explanations.
- **Should you add 120 seconds to every later event?** No. A jump is a difference between reported values. Segment-specific calibration needs a suitable independent time reference.
- **Does 4616 by itself establish an attacker or prove a particular logon led to a process?** No. Correlate host, process lifetime, logon context and independent observations.

**Completion criterion.** Reproduce the six checks. Explain the −120-second difference and the source record-order reversal, then identify what would independently anchor one event on each side of the change.

[Previous · Incident timelines]({{ '/wiki/incident-timeline-evidence/' | relative_url }}) · [Continue · Windows log continuity]({{ '/wiki/windows-log-continuity/' | relative_url }})

## Official references

Reviewed December 3, 2026.

- Microsoft Learn, [Event 4616](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616), Windows event versions 0 and 1, and [EventRecordID](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-eventrecordid-systempropertiestype-element), Windows Event Log schema.
- Microsoft Learn, [Windows Time for Traceability](https://learn.microsoft.com/en-us/windows-server/networking/windows-time-service/windows-time-for-traceability), documented starting with Windows 10 version 1703 and Windows Server version 1709, and [Windows Time Service Tools and Settings](https://learn.microsoft.com/en-us/windows-server/networking/windows-time-service/windows-time-service-tools-and-settings), current supported-product documentation at review.
- Microsoft Learn, [Get-WinEvent for Windows PowerShell 5.1](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-5.1), scope and filter parameters.
