---
title: "Windows Error Reporting · Correlate Crash, Report and Dump Evidence"
description: "Connect an application fault to one process lifetime, distinguish WER reporting from local dump capture, and practice with eleven synthetic cases."
category: dfir
tags: [Windows, Windows Event Logs, Windows Error Reporting, DFIR, Blue Team]
level: Beginner
updated: "2026-12-14"
translation_url: /ko/wiki/windows-wer-crash-evidence/
---

**Learning path** · [Windows process termination and 4689]({{ '/wiki/windows-process-termination-evidence/' | relative_url }}) → WER crash and dump evidence → [service recovery and functional health]({{ '/wiki/windows-service-runtime-evidence/' | relative_url }}).

A display application disappears, then starts again. You have an Application Error event and a Windows Error Reporting event. Before looking for a root cause, determine which execution crashed, what the reporting system recorded and whether a usable dump was captured. Each is a separate piece of evidence.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/windows-wer-crash-evidence.en.svg' | relative_url }}" width="600" height="440" style="max-width:100%;height:auto" alt="Match process lifetime to Application Error 1000. Then check the WER report and delivery on one branch and LocalDumps configuration and file evidence on the other branch.">
  <figcaption>A crash record can lead to a report or a local dump. Confirm each outcome from its own records.</figcaption>
</figure>

## What each record tells you

**Windows Error Reporting (WER)** handles information about faults, hangs and other problems. A **crash** is a failure that terminates an execution. A **hang** is a loss of responsiveness that can leave the process alive. A **report** records problem information. A **dump** is a snapshot that can contain thread state, loaded modules and parts of process memory. A **fault bucket** groups reports with similar problem signatures, so many reports can share a bucket.

| Evidence | What it can support | What to check next |
|---|---|---|
| Application log, **Application Error 1000** | An application crash with fields such as faulting PID, start time, path, module, exception and report ID. | Join to one process lifetime and keep event XML. The module marks where the fault appeared and may be downstream of the original cause. |
| Application log, **Windows Error Reporting 1001** | A reporting record. Review the problem type, report ID and bucket when present. | Verify the provider and event type. Join to 1000 with a matching report ID on the same host when present and consistent. Use independent evidence for actual report delivery. |
| Security log, **4688 / 4689** | Process creation and exit, when the respective auditing and collection are enabled. | Use payload process IDs and image paths. An exit status alone cannot identify an unhandled exception or who caused the exit. |
| Crash dump and acquisition record | A memory snapshot with debugging context, if suitable for the question. | Confirm the origin, time, image/build, collection method, hash and access restrictions before analysis. |

Event IDs are scoped to providers and channels. For example, a System log entry with ID 1001 from another provider is outside this join. Where a channel was never collected or the retention window expired, report a gap. A missing event and a negative observation from a complete source carry different weight.

## Walk through one approved deployment

In this fictional example, `SampleViewer.exe` starts on `LAB-WS01` at 09:10:00 UTC with PID 4196. At 09:10:41, Application Error 1000 records faulting PID `0x1064` and the matching start time and image path. It reports an access-violation exception and report ID `report-A`. At 09:10:44, a WER 1001 record for `APPCRASH` carries `report-A` on the same host. The first record ties the crash to an execution and the second adds reporting context. The application starts again at 09:12 with the same PID. That second lifetime remains separate.

A cluster of the same faults after an approved update can indicate a regression. Compare affected and unaffected hosts on the same release, and check image hash, dependency version and change history. A cluster outside the rollout, a changed executable or corroborating access and execution telemetry can justify an incident investigation. An access violation, a faulting DLL name or a common bucket alone cannot establish exploitation. A healthy restart shows recovery only for the functions you actually checked.

## Collect and correlate

1. **Establish the execution.** Retain source host and boot scope, application and module paths, image version, UTC timestamps, provider, channel and record ID. In 1000 use the faulting PID and start time from the event payload. The PID in the XML system execution header can identify the event emitter instead. Convert the faulting PID from hex if needed, preserve the original value, and match against process creation telemetry using the image and time window. Compare Sysmon process identifiers within their documented scope if collected.
2. **Join the reporting record.** Preserve the report ID and event type before aggregation. A report can be recorded after the crash. If the ID is absent, use the executable, version and time to find candidates, then state that the join is unresolved when multiple executions fit. Use buckets to group symptoms for triage, never as a per-instance join key.
3. **Verify collection and delivery separately.** Review the effective WER policy and the organization’s endpoint and network records. Client logs may show reporting stages, while egress metadata can corroborate contact with a reporting endpoint. Contact alone does not identify the uploaded report or its contents. If delivery matters, look for a documented status or receipt correlated with that specific report and state where visibility ends.
4. **Respond to the evidence.** Compare the timeline with the release window, service restarts and vendor advisories. Preserve original event logs and relevant files before rollback or further testing. If a suspicious executable or process tree is independently corroborated, expand incident scoping and coordinate containment. Leave an unresolved cause open if the records only establish a crash.

On an authorized Windows host with read access to the Application log, this PowerShell example retrieves candidates from the previous two hours. Adjust the window to fit the incident. The script queries each provider separately and outputs raw event XML so the payload can be reviewed independently of localized rendering.

```powershell
$since = (Get-Date).AddHours(-2)
Get-WinEvent -FilterHashtable @{
    LogName = 'Application'
    ProviderName = 'Application Error'
    Id = 1000
    StartTime = $since
} | ForEach-Object { $_.ToXml() }

Get-WinEvent -FilterHashtable @{
    LogName = 'Application'
    ProviderName = 'Windows Error Reporting'
    Id = 1001
    StartTime = $since
} | ForEach-Object { $_.ToXml() }
```

If no events appear, check the time range and source host, actual provider names in the local records, log permissions and retention, and forwarding policy if using a collector. Review each stream individually before joining records. This example was checked against the Microsoft cmdlet reference. The command was not executed on Windows in this edition.

## Interpret a missing local dump

Windows WER **LocalDumps** is an administrator-configured option and is off by default. Microsoft documents a global setting with per-executable overrides. Check the effective `DumpFolder`, `DumpType`, `DumpCount` and service identity. The crashing process must have access to write to a custom folder. A service can use an account-specific profile, and the oldest dump can be replaced when the count is exceeded. The feature does not collect a crash dump when automatic crash debugging is configured, and applications with custom crash reporting are outside this collection feature's documented support.

Local dump collection is independent of the rest of WER. A team can have an authorized local dump even when WER reporting is disabled or the user cancels sending a report. A reporting record alone does not confirm the existence of a local file. Review whether the collection signal applies to the observed executable as well as the host. A minidump may omit memory needed for analysis, and a full dump can contain credentials, customer data or other private memory. Acquire only approved material, hash the file, restrict storage and sharing, and preserve the association with the event, image and build. If a module name dominates the reports, validate the app build and matching symbols before drawing further conclusions from a stack.

## Authorized offline exercise

[Download the Python exercise]({{ '/assets/labs/windows-wer-crash-evidence.py' | relative_url }}). Run it with Python 3.10 or later in a directory you control.

```sh
python3 windows-wer-crash-evidence.py
```

The file contains eleven synthetic cases and does not collect event logs, write the registry or crash a program. Cloud execution produced eleven `PASS` lines. Compare `linked` with `same bucket, different report` and `pid reuse`. Explain why the exact report ID resolves one relationship and process start time resolves another. The `hang category` case preserves the Application Error evidence while flagging the report type for review. The script accepts already normalized, fictional fields. It does not parse real WER records or test reporting, dump capture or Windows runtime behavior.

If Python reports an unsupported annotation, check its version. If the input file cannot be found, verify the download and working directory. If a changed exercise case fails, check which identity or reporting field you changed and write the supporting conclusion before updating its expected result.

## Check your understanding

1. **Event 1001 is present, but the provider differs. Can it be used for this WER join?** Use the Application channel and correct provider first. An equal number is insufficient.
2. **Two nearby crashes share a bucket but have different report IDs. How should you treat them?** Group the symptom for triage and preserve two report identities. Join each to its own process lifetime.
3. **WER reporting is disabled and a local dump is present. Is this impossible?** Local collection has separate controls. Review its path, configuration and capture record without treating the file as upload evidence.
4. **The faulting module is a system DLL. Can you assign root cause from that field?** The event records where an exception surfaced. Review the relevant image build, symbols, stack and independent change or execution evidence.

You have completed the chapter when you can state which instance crashed, which report is linked, whether the presence of a dump or delivery was independently established, and which conclusions remain open.

## Official references

Reviewed 2026-12-14. The Microsoft crash guide covers supported Windows client and server releases. The LocalDumps documentation describes the feature from Windows Vista SP1 and Windows Server 2008 onward. Check policies, event schemas and collection on the actual release you investigate.

- Microsoft Learn, fault logs and the fields in Application Error 1000. [Application or service crash troubleshooting](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-application-service-crashing-behavior)
- Microsoft Win32 documentation, local dump options and separation from WER reporting. [Collecting User-Mode Dumps](https://learn.microsoft.com/en-us/windows/win32/wer/collecting-user-mode-dumps)
- Microsoft Win32 documentation, consent, queue and reporting settings. [WER Settings](https://learn.microsoft.com/en-us/windows/win32/wer/wer-settings)
- Microsoft PowerShell, provider, ID and time range filtering. [Get-WinEvent, Windows PowerShell 5.1](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-5.1)
