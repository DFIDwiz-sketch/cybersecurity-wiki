---
title: "Sysmon File Deletion · Separate Events from Recoverable Evidence"
description: "Read Sysmon events 23 and 26, link deletion to process evidence and verify a collected archive copy with an offline exercise."
category: dfir
tags: [Windows Security, Sysmon, Windows Logs, File Auditing, Blue Team, DFIR]
level: Beginner
updated: "2026-12-05"
translation_url: /ko/wiki/sysmon-file-delete-evidence/
---

A file disappears from a Windows endpoint. Your SIEM has a record of the deletion, but the response team also needs the file bytes. Treat the deletion observation, the identity of the process involved and the availability of the archived file as separate questions.

## 1. What gets recorded?

**Sysmon** is a Windows telemetry provider. Its **Operational** event channel holds the events emitted by the installed service and driver. Effective event filtering determines which activity is recorded. **FileDelete (23)** supports preservation of deleted content, while **FileDeleteDetected (26)** provides a deletion record without saving the file for that event. The **archive** is a protected directory on the endpoint. A forwarded event record does not carry the archived bytes.

| Signal | What you can say | What to verify |
|---|---|---|
| Event 23 and `Archived=true`, where the schema exposes the field | Sysmon reported archiving during that deletion event | Obtain the correct sample from the corresponding endpoint and volume and verify it |
| Event 23 with the archive field missing or false | The event exists, and archive success has not been established from it | Raw XML, installed event version, filtering and local artifact evidence |
| Event 26 | Sysmon logged a file deletion through its non-archiving event | Other artifact sources, such as an approved backup or an independently retained sample |
| No local or forwarded match | This search did not surface the event | Effective rules, channel retention, coverage at event time and forwarding |

Microsoft's Sysinternals documentation describes `ArchiveDirectory` at volume roots with the default directory name `Sysmon` and a restrictive ACL. Archiving can use substantial disk space and preserve sensitive information. Apply approved scope, storage and collection controls. Check archive availability independently of event-log retention. The meaning, availability and shape of named fields must be checked against the installed version. Microsoft's historical schema example shows `Archived` for Event 23. Keep the original event ID and version when normalizing.

## 2. Follow a legitimate deletion

![Deletion telemetry reaches the endpoint event channel. A copy requested by the archive path is stored separately on the endpoint. Correlate the event to a process and hash the collected copy before reporting recovery.]({{ '/assets/diagrams/sysmon-file-delete-evidence.svg' | relative_url }})

*The event and the artifact can take different collection paths and have different retention periods.*

In a fictional test, an approved application cleanup removes a plain-text marker from its work directory. Sysmon records Event 23 because the file is in scope for the team's reviewed policy. The event has a computer name, UTC time, process GUID, image path, target path, configured hashes and an archive flag in the example's schema. Find Event 1 for that process GUID on the same endpoint if it was captured. Check the command and parent against the approved job and application log. The image name alone does not explain why the file was removed.

The responder exports the event and independently acquires an approved archive sample from the correct volume. The responder records provenance and computes SHA-256 on the acquired bytes. If a usable event SHA-256 is present, the two values can be compared. A match supports byte equality under that digest. It does not identify the person at the keyboard or prove two identically named files are the same object. A mismatch calls for preserving both results and checking the selected copy, event, time and hash field.

## 3. Collect and investigate

1. **Establish source coverage.** On an authorized endpoint, confirm the Sysmon service/configuration present at event time, not only its current state. Review the installed schema, `FileDelete` and `FileDeleteDetected` rules, local channel size/retention, and collection latency. Event 16 can help date a Sysmon configuration change when retained. Event 255 can flag Sysmon errors but does not explain every gap. If a forwarder has no hit, compare the raw local channel against the forwarded record and collector status. Check provider, channel, computer, event ID and version, UTC time and record ID. Store the XML before extracting `EventData` by field name.
2. **Attribute the process without overclaiming.** Join the deletion to Sysmon Event 1 using host and `ProcessGuid` when both are available. Treat `ProcessId` as reusable and the target path as potentially reusable. Link the account and parent process to a known maintenance schedule, or collect application and security evidence when the relationship is unexpected. An intruder may remove a file to impede investigation, while legitimate cleanup can produce the same event. A deletion alone cannot establish intent, execution or data theft. [Sysmon investigation]({{ '/wiki/sysmon-investigation/' | relative_url }}) covers process evidence. [NTFS USN Journal]({{ '/wiki/ntfs-usn-evidence/' | relative_url }}) can help corroborate filesystem changes subject to retention.
3. **Preserve the evidence before interpreting the absence.** Export the original event from a readable channel or EVTX and request the archive through the approved forensic collection service. Do not change archive ACLs to make collection easier. Record collection time, originating volume, provenance and hash of the acquired copy, store it access-controlled and avoid opening it as executable content. If no copy is recovered, report separately whether the archive was never expected, not reported, reported but unavailable, or not collected. Archive growth, cleanup, missing permissions and endpoint isolation can all affect availability. Use corroborated impact and authorization evidence to decide on containment.

An example read-only query for authorized Windows hosts with Sysmon installed, an enabled/readable channel and retained records. It returns raw XML for up to 100 recent matches. Adjust the incident window and use an approved export process for complete preservation. This Windows command was reviewed in documentation.

~~~powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    Id = 23, 26
    StartTime = (Get-Date).AddHours(-2)
} -MaxEvents 100 | ForEach-Object { $_.ToXml() }
~~~

## 4. Approved offline exercise

Download <a href="{{ '/assets/labs/sysmon-file-delete-evidence/review-file-deletions.py' | relative_url }}" download>review-file-deletions.py</a> and <a href="{{ '/assets/labs/sysmon-file-delete-evidence/file-deletions.json' | relative_url }}" download>file-deletions.json</a> to one directory. The fixture contains fictional normalized cases and harmless text standing in for acquired samples. The script hashes the exact UTF-8 bytes of that text. It neither queries Windows nor opens an archive directory. In a real collection, hash the original file bytes rather than a text rendering.

~~~sh
python3 review-file-deletions.py file-deletions.json
~~~

| Case | Expected result | What distinguishes it |
|---|---|---|
| A | `archive-hash-match` | Archive reported, acquired sample matches the SHA-256 |
| B | `archive-not-collected` | Archive reported, sample has yet to be acquired |
| C | `logged-only` | Event 26 |
| D | `archive-unconfirmed` | Event 23 without archive-success evidence |
| E | `archive-hash-mismatch` | The collected sample differs from the event digest |
| F | `digest-unavailable` | Sample exists but the event has no valid SHA-256 |
| G | `forwarding-gap` | Local event exists, corresponding forwarded record missing in the fictional observation |
| H | `coverage-unverified` | No event observed and the relevant local recording coverage has not been established |

Expected output has eight lines. Check the working directory and filenames if opening fails. A JSON parsing error can indicate the download was saved as HTML. The lab ran with Python 3.12 and verifies actual SHA-256 comparisons and the eight classifications. It does not validate a Windows driver, Windows archive or real forwarding pipeline.

## 5. Check your reasoning

1. **An Event 23 appears in the SIEM. Can you attach the sample from that record alone?** Request the endpoint artifact and verify its provenance. The event and the archive are collected separately.
2. **A known updater deleted a file. Is the action necessarily approved?** Confirm configuration and execution context, including the parent, authorized schedule, target and outcome.
3. **No FileDelete result was found. What belongs in the report?** Include the queried host/time window, rule and retention evidence, local and forwarded checks and any remaining gap.

**Completion criterion.** Classify all eight cases and explain what the evidence proves in B, E and G. Write a two-sentence handoff that includes the event/endpoint identity and how the archive sample was or was not verified.

## Official references

Reviewed 2026-12-05. Use the installed Windows Sysmon schema to confirm event fields; Sysinternals and built-in Windows release tracks can differ.

- [Microsoft Sysinternals Sysmon v15.22](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) · September 2026 release documentation, event IDs, logging filters and archive settings.
- [Microsoft MSTIC Sysmon schema sample](https://github.com/microsoft/MSTIC-Sysmon/blob/main/windows/schemas/sysmonv13.30_4.81.xml) · historical v13.30/schema 4.81 example of named fields; verify current schema separately.
- [Microsoft Get-WinEvent, PowerShell 7.6](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.6) and [wevtutil](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil) · query restrictions and EVTX export.
