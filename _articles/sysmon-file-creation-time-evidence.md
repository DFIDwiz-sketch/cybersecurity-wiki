---
title: "Sysmon Event 2 · Investigate a File Creation Time Change"
description: "Read the old and new file creation timestamps, link the writer by ProcessGuid, and distinguish a metadata change from file creation or a host clock change."
category: dfir
tags: [Windows, Sysmon, NTFS, Incident Timeline, Blue Team, DFIR]
level: Beginner
updated: "2026-12-16"
translation_url: /ko/wiki/sysmon-file-creation-time-evidence/
---

At 10:04 UTC, a sensor records a file whose creation time has just moved back to the previous year. When did the change happen, who made it and when did the file arrive? A single timestamp cannot answer all three questions.

## 1. Separate the timestamps

Files can carry more than one timestamp. For example, a creation time is a stored attribute about the file, while last-write time describes a different property. NTFS stores file times in UTC. Explorer and other tools can display a local time, and applications can explicitly change file times. A restore or migration can legitimately preserve the source timestamps. A displayed value is evidence of what was stored when observed, with context about the tool and file system.

Sysmon **Event 2**, also called `FileCreateTime` in filtering configuration, records a process explicitly modifying a file's creation time when the event is collected. The event has an observation time and two **attribute values**. `PreviousCreationUtcTime` is the value before the change, and `CreationUtcTime` is the new value. Neither is necessarily the first time the file was present on that volume. Keep the event's `System/TimeCreated` and provider `UtcTime` as separate source fields. Parse UTC explicitly and retain precision. A later ingestion timestamp says when a different system received or indexed the record.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/sysmon-file-creation-time-evidence-en.svg' | relative_url }}" alt="An observed creation-time change supplies the old and new metadata values. The writer is correlated by source host and ProcessGuid. A separate file creation event and file identity evidence help explain when the object arrived.">
  <figcaption>Locate the change using the event clock. Read the old and new metadata as values and corroborate the file's history using separate evidence.</figcaption>
</figure>

## 2. Ask the right question of each record

| Record or field | What it supports | What to check next |
| --- | --- | --- |
| Sysmon 2, `CreationUtcTime` and `PreviousCreationUtcTime` | An observed change to the file's creation-time attribute | Verify target path, source host and writer |
| Sysmon 1, matching `ProcessGuid` | The writer's process creation context, if collected on the same host | Review image, parent, account and workflow with other evidence |
| Sysmon 11, `FileCreate` | A file was created or overwritten at an observed path | Check file identity, surrounding rename or replacement, and matching time |
| Security 4616 | The host's system clock was changed | Reconstruct clocks and order separately before joining timelines |
| NTFS USN records or a preserved file snapshot | Relevant file identity and changes within available coverage | Check journal continuity, volume and acquisition point |

Use host identity and `ProcessGuid` when matching Events 1 and 2. A PID alone can be reused. Use target filename and event time to find Event 11 candidates, then confirm whether it was the same object. Sysmon's path is a name that may be reused after a rename, replacement or overwrite. Use volume/file references and independent file or acquisition evidence when available. A later copy with the same hash supports matching content, not an identical path history.

## 3. Compare two explanations

In this **fictional** example, Sysmon logs Event 11 for `C:\Lab\report.txt` at 10:03 UTC. At 10:04, Event 2 records `PreviousCreationUtcTime=10:03` on the current day and a `CreationUtcTime` in the previous year. Event 1 on the same host links the writer to a restore utility. A change ticket and matching backup log explain why an older date was restored. The older attribute is compatible with a new restore. Verify identity where possible before declaring the two path observations refer to the same file.

A similar backward change with an unapproved writer and no expected workflow warrants deeper review. Historical metadata can mislead queries that filter only by file creation date. Compare the observed write time, change ticket, writer provenance and other activity on the host. The size or direction of the time difference alone cannot establish intent or execution. If 4616 or independent time evidence shows a clock shift during the window, reconstruct sequence from available source order and independent logs. Record IDs are meaningful within their source stream, not a global clock across channels or hosts.

## 4. Collect and respond

1. **Collect source and coverage.** Preserve original Sysmon Operational EVTX or acquired XML with source computer, provider, channel, event version, UTC event time, record ID and event data. Confirm Sysmon was running and the active filtering covered the target path and relevant event types. Compare local records with any forwarded copies and account for retention, collection gaps and renamed host fields.
2. **Pair the writer and file.** Match the host and `ProcessGuid` to Event 1. Confirm the process start precedes the observed change if the clock can be trusted. Capture target path, old/new creation-time values and writer image. Look up nearby Event 11 and USN records, and treat path-only matches as candidates until file identity is supported.
3. **Triage expected activity.** A documented restore, sync or install can explain a metadata change, but validate the specific run and affected path. Prioritize unexpected changes when correlated with an unapproved process, matching endpoint evidence or a path critical to the investigation. Separate file attribute change from observed file arrival and from execution of the target file.
4. **Preserve before responding.** Save the relevant source window, configuration, file metadata and approved artifact hashes before changing collection or remediating. Use approved IR workflows if corroborating evidence warrants action. Keep missing coverage explicit. No Event 2 does not establish that no metadata changed.

For a read-only check on an approved Windows system, the following requires an existing Sysmon Operational channel and permission to read it. The example filters for Event 2 in the last 24 hours and outputs source XML. Check the intended time range and channel at acquisition. Do not assign an incident verdict based on this filter.

```powershell
Get-WinEvent -FilterHashtable @{
  LogName = 'Microsoft-Windows-Sysmon/Operational'
  Id = 2
  StartTime = (Get-Date).AddHours(-24)
} | ForEach-Object { $_.ToXml() }
```

## 5. Offline lab · read invented XML

<a href="{{ '/assets/labs/sysmon-file-creation-time-review.py' | relative_url }}" download>Download the Python Event 2 lab</a>

Use Python 3.12 in an approved scratch directory. This standard-library lab uses fictional XML, writes no files, opens no network connections, and changes no timestamps. Run:

```sh
python3 sysmon-file-creation-time-review.py
```

Expect **eight PASS lines**. The checks include backward and forward attribute changes, same-host writer selection, ignoring a duplicate GUID on another host, rejecting unrelated providers, rejecting a later process start as an earlier observation, missing previous values, and distinguishing Event 11 from Event 2. The lab compares UTC times only for its stable-clock fixtures. It does not replace a production EVTX parser. If a check fails, inspect the provider/channel and computer first, then verify the two attribute values and `System/TimeCreated` separately. The PowerShell example and Windows behavior were reviewed against Microsoft documentation; no live Sysmon or Windows command was run.

## 6. Check your reasoning

- **The new attribute date is last year and the event is today. When did Sysmon observe the change?** Today in this example. The older value is the file's new attribute.
- **Event 11 mentions the same path three seconds earlier. Does it prove the same object was modified?** It supplies a path-and-time candidate. Seek file identity and account for replacement or overwrite.
- **There is no Event 1 on the local host, but another host has the same GUID in the dataset. Can it identify the writer?** No. Confirm source identity and review coverage before linking a writer.

You have completed this chapter when you can separate the event clock, the two file attributes and host clock changes, reproduce the eight checks, and explain which independent evidence supports a conclusion about file arrival. Continue with [NTFS USN journal evidence]({{ '/wiki/ntfs-usn-evidence/' | relative_url }}) and [Windows system clock changes]({{ '/wiki/windows-system-time-change-evidence/' | relative_url }}).

## Official sources

Reviewed 2026-12-16. Scope includes Microsoft's maintained Windows and Sysinternals docs, the historical Sysmon schema linked below, and the PowerShell 7.6 reference. Compare the installed provider and version when collecting.

- [Sysinternals Sysmon events and configuration](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#events) and [Windows Sysmon event reference](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events).
- [Microsoft Sysmon v13.30, schema 4.81](https://github.com/microsoft/MSTIC-Sysmon/blob/main/windows/schemas/sysmonv13.30_4.81.xml), a historical field-name reference.
- [Windows File Times](https://learn.microsoft.com/en-us/windows/win32/sysinfo/file-times) and [Security event 4616](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616).
- [PowerShell 7.6 Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.6).
