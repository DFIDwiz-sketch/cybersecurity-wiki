---
title: "Windows Named Pipe Evidence · Investigate Sysmon 17 and 18"
description: "Separate pipe creation, connection, process identity and possible SMB access, then test a correlation with seven synthetic cases."
category: dfir
tags: [Windows, Windows Security, Sysmon, Event Logs, ProcessGuid, SMB, Blue Team, DFIR]
level: Beginner
updated: "2026-12-04"
translation_url: /ko/wiki/windows-named-pipe-evidence/
---

**Learning goal.** Given a Windows named pipe event, identify what was observed, find candidate processes, and explain what would establish the peer or a remote source. Review [Sysmon coverage and ProcessGuid]({{ '/wiki/sysmon-investigation/' | relative_url }}) first if you are new to the event log.

## 1. From a pipe name to a connection

A **named pipe** is a Windows communication channel with a name. Independent processes can use it to exchange data. Depending on how it is opened, data moves in one or both directions. The **server** creates an instance. The **client** opens a connection to an instance. A process can play both roles in different exchanges. An **instance** has its own handles and buffers, and several instances can share the same name. A connection may also be followed by a disconnect and a new client on a reused instance.

A local application might use a path such as `\\.\pipe\ExamplePrint.Status`. The dot identifies the local computer. In a remote pipe path the server name occupies that position, and Windows can carry the exchange over SMB. The pipe name is case-insensitive. The recorded name may omit the Win32 path prefix. Normalize only formats you have verified, and retain the original string.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/windows-named-pipe-evidence-en.svg' | relative_url }}" alt="A server creates an instance and a client connects. Sysmon records creation and connection. An analyst compares host, time and process context to find candidate creators.">
  <figcaption>Creation and connection are separate observations. The pipe name groups related events and can be shared by multiple instances.</figcaption>
</figure>

## 2. Read the events at the right scope

| Source | What it reports | What to retain |
| --- | --- | --- |
| Sysmon 17 · Pipe Created | Windows pipe creation observed by Sysmon | Source computer, UTC, record ID, PipeName, Image, ProcessGuid |
| Sysmon 18 · Pipe Connected | A connection made between pipe endpoints | Same fields as 17. The record supplies one process identity and no paired peer identifier |
| Sysmon 1 / 5 · Process Create / Terminated | Observed start or exit of a process | ProcessGuid, source computer and UTC. An exit before the connection eliminates that process as a live server candidate |
| Security 5145 · Detailed File Share | On the SMB server, a requested access check for a share object | ShareName, RelativeTargetName, IpAddress, access check result, and SubjectLogonId when available |

Use **ProcessGuid** with the source host for same-process pivots. A PID can recur after a process exits. If a product maps fields to different names, confirm the mapping against the XML. The Microsoft 17/18 schema has a single `ProcessGuid` per event and no instance identifier or peer address. Two different GUIDs in compatible 17/18 events may be expected. A shared pipe name provides a candidate set even when a single record happens to match.

## 3. Follow a normal local exchange

Imagine `PrintStatus.exe` is a service approved on workstation `ws-01`, and its desktop helper `Notify.exe` opens a local pipe to ask for job status. In a fictional dataset, at 08:00 UTC Sysmon 17 records `\ExamplePrint.Status` with the service process's GUID. At 08:01 Sysmon 18 on the same host and boot records the same name with the helper's GUID. Sysmon 1 can supply the path and process launch context for each GUID.

The timestamps, endpoint and name make the service a candidate for the connection. The application owner's records in this example establish that the helper was the local client. The two Sysmon records alone leave the instance, the bytes exchanged and the outcome of the status request unknown. If there were two creation records for that name and process, the name and process GUID still could not distinguish the two instances.

**Remote variant.** For suspected SMB access, look on the destination for an audited 5145 with the IPC$ share, a relevant relative target name and source address, if your Windows build and enabled audit policy produce those fields for the access. Correlate its `SubjectLogonId` within that host and boot to suitable logon evidence, and use SMB or network observations to test the route. Compare [SMB share and file audit evidence]({{ '/wiki/smb-file-audit-evidence/' | relative_url }}). Even a successful share access check leaves the application's behavior and the initiating process on the remote client unresolved.

## 4. Investigate misuse and competing explanations

Legitimate service helpers, print tools and management agents may open named pipes. Unauthorized software can also use local IPC to coordinate across processes. A service that grants broader access than its intended clients can expose operations to callers it did not expect. A pipe name resembling an approved name provides weak identity evidence. Access depends on the endpoint's security descriptor and requested rights. Demonstrate the expected access rules with controlled review and authorized benign validation.

Use a review rule scoped to a known service and host role. For example, flag a new creator image for a documented service pipe on its expected host class, or a connection-associated image outside the approved baseline. Retain both raw records and process context. Check product updates, approved service replacements, and expected administrative tasks before classifying the event. Investigate stronger signals such as an unexpected signer or installation location, unexpected service changes, or an independently corroborated remote source. Use signed-file information from inventory or collected file evidence. Sysmon 17 and 18 alone do not supply it.

## 5. Collect and triage

1. **Confirm local collection.** Check Sysmon version and effective `PipeEvent` filters for both event IDs on the relevant host and interval. Verify that process creation or exit coverage exists when relying on IDs 1 and 5. Compare source, forwarding and indexed copies. A retained 18 with no 17 can reflect filtering, overwritten history, a long-running server, or loss during forwarding.
2. **Keep provenance.** Record UTC, source device, channel, provider, record ID, pipe name, image, process GUID and available user. Keep raw XML, build, filter revision and a boot boundary when known. Treat record IDs as local to their log. Avoid a global join by name or PID.
3. **Bound candidates.** Start with the same host and compatible boot interval, then compare pipe names and plausible event order. A proved process exit helps eliminate that process as a live server. If capture began after startup, widen the window to known retained coverage or consult local service telemetry. Preserve multiple candidates when several remain.
4. **Corroborate and respond.** Obtain approved application or endpoint telemetry that identifies the other peer when needed. For possible remote access, inspect server-side SMB and network evidence first. Review service configuration and pipe access controls with the owner. Preserve logs and process context before containment following the incident procedure.

### Optional read-only check on an authorized Windows host

Requires a running Sysmon deployment with 17/18 coverage, retained logs and an account that can read the Operational channel. Adjust the window to your approved test interval. This reads the most recent 20 matching events and emits their raw XML.

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    Id = 17, 18
    StartTime = (Get-Date).AddMinutes(-15)
} -MaxEvents 20 | ForEach-Object { $_.ToXml() }
```

If the channel is missing, confirm installation and channel name. If permission is denied, use an authorized collection account. If there are no matching results, check the sources and filters before concluding there was no activity.

## 6. Offline lab · explain seven observations

In a directory you control, download <a download href="{{ '/assets/labs/windows-named-pipe-evidence/pipe-events.csv' | relative_url }}">pipe-events.csv</a> and <a download href="{{ '/assets/labs/windows-named-pipe-evidence/pipe-candidates.py' | relative_url }}">pipe-candidates.py</a>. Both files belong in the same directory. The CSV has **synthetic normalized records**. It uses a case identifier, short stand-ins for process GUIDs and an independently supplied boot label. The boot label is not native to 17/18. Python does not create any pipes or contact Windows hosts.

```bash
python3 pipe-candidates.py
```

| Case | Expected result | Check |
| --- | --- | --- |
| `normal` | `candidate` · N17 | Host and boot match. Case variation in the name is immaterial in this fixture |
| `multiple-instances` | `ambiguous` · M17a and M17b | Same creator GUID and different creation records leave the instance unresolved |
| `ended` | `candidate` · E17b | E05 documents the earlier creator's exit before connection |
| `other-host` | `creation-not-observed` | Same name appears only on another host |
| `other-boot` | `creation-not-observed` | Earlier creation is from another boot |
| `connection-only` | `creation-not-observed` | No creation record is present in this case |
| `same-timestamp` | `creation-not-observed` | The exercise requires strictly earlier timestamps. Equal timestamps need more ordering evidence |

A candidate is a lead. The fixture has no pipe-close or handle-transfer evidence. In real telemetry, a process can stay alive after closing a pipe, and a missing exit record leaves the process's liveness unresolved. If a file cannot be opened, check the names and directory. To test the exit check, use a copy of the fixture, remove E05 and rerun. Both E17a and E17b should appear as ambiguous for `ended`. Restore the file and repeat the baseline.

**Verification scope.** The offline exercise was run with Python 3.12. Windows Sysmon, SMB and PowerShell behavior in this chapter was checked against Microsoft documentation. No live Windows event collection was executed.

## 7. Check your understanding

1. **Two 17 records have the same name and GUID. Can you assign an 18 record to the newer instance?** Keep both candidates. The GUID identifies the process and the name can span instances.
2. **You have a 5145 showing the expected share and source address. Did the remote program finish its request?** The event helps place the access check at a particular server and source. Find application or endpoint evidence for execution and outcome.
3. **The SIEM has only 18. Where do you look next?** Start with local log retention, filtering, source-to-collector continuity, and when the service started.

**Completion criteria.** Reproduce all seven rows, explain why E05 changes the candidate set, and write an incident note separating the observed connection, candidate peer and unknown transport or application outcome.

## Official references

Reviewed 2026-12-04.

- Microsoft Win32 documentation, named pipe model, instances and endpoint permissions, reviewed against the API documentation available on the review date. [Named pipes](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipes) · [Instances](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-instances) · [Access rights](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights)
- Microsoft Sysinternals Sysmon v15.22, published September 2026, and the Microsoft public event manifest reviewed on the date above. [Events and filters](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) · [Event manifest](https://github.com/microsoft/SysmonCommon/blob/main/manifest.xml)
- Microsoft Windows Security Auditing, archived Windows 10 event reference and example XML. Confirm fields on the deployed build. [5145](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5145)
- Microsoft PowerShell 7.6 documentation, Windows event-log query syntax. [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.6)
