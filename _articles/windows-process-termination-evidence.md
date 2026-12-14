---
title: "Windows Process Termination Evidence · Interpret 4689 Exit Status"
description: "Read the original exit status, corroborate crashes and distinguish a process exit from an application outcome."
category: blue-team
tags: [Windows, Windows Event Logs, Sysmon, Blue Team, DFIR]
level: Beginner
updated: "2026-12-09"
translation_url: /ko/wiki/windows-process-termination-evidence/
---

**Learning path** · [Windows process creation]({{ '/wiki/windows-process-creation-evidence/' | relative_url }}) → termination status → [Windows service runtime]({{ '/wiki/windows-service-runtime-evidence/' | relative_url }}). For missing or late records, see [Windows log continuity]({{ '/wiki/windows-log-continuity/' | relative_url }}).

A nightly exporter exited with `0x0`, but the receiver rejected its report. A similar process later exited with `0xc0000005`. These records answer questions about process termination. Investigating the report result, a possible crash and the person or software responsible requires additional evidence.

## 1. Read the evidence in layers

A **process instance** is a single execution of a program. A **PID** identifies an active process on its computer and can be reused. An **exit status** is a value associated with termination. Windows can report a value returned by the program, a value supplied by a termination operation, or an unhandled exception value. A program may define its own codes. A **workload outcome** is what happened to the job itself, such as whether a downstream system accepted its artifact.

| Source | What it can establish | Limit |
| --- | --- | --- |
| Security **4689** | An audited exit. Named XML data includes `ProcessId`, `ProcessName` and `Status` where present. | Audit Success is the event category. It does not say the application succeeded or establish how the process ended. |
| Security **4688** or Sysmon **1/5** | Creation and termination context across covered sources. Sysmon 1 and 5 can be joined with `ProcessGuid` on the same endpoint. | The documented Sysmon 5 fields support lifetime correlation. Use 4689 or an appropriate application or supervisor record for the exit value. |
| Application **1000** from **Application Error** | A crash record can report faulting process ID, start time, application path, exception code and report ID. | Match it to the same instance. A faulting module named in a record may be where the fault surfaced rather than its root cause. |
| Application or receiver result | Whether the workload produced and delivered the expected output. | A scheduler or wrapper may summarize a different process or stage. Establish what the result covers. |

Read `EventData/ProcessId` in 4689 for the exited process. `System/Execution/@ProcessID` describes the event publisher context. Retain the provider, channel, event version, UTC event time, original computer and record ID. The 4689 `Subject*` fields provide account and logon context. Microsoft's event reference describes the requesting account. These fields do not identify an operator's intent or the executable that initiated a forced termination.

<figure style="margin-left:0;margin-right:0">
  <img src="{{ '/assets/diagrams/windows-process-termination-en.svg' | relative_url }}" alt="Identify the same process instance first. The exit audit gives a status, the Application log may corroborate a crash, and the receiver can show the job outcome. Combine the three evidence paths to report what happened." width="440" height="340">
  <figcaption>Figure 1. Keep the process exit, crash evidence and workload result separate when drawing conclusions.</figcaption>
</figure>

## 2. Reconstruct a normal run and a failure

In a fictional example, `ExportWorker.exe` starts on `lab.example` at 01:00 UTC under run `report-17`. A creation record gives PID `0x1174`, and a later 4689 for the same computer, boot, executable and lifetime reports `Status=0x0`. The receiver records acceptance of the artifact for that same run. The corroborating receiver event is what lets you report acceptance. If the receiver instead rejects the artifact, both the process status and rejection can be true.

In another fictional run, 4689 reports `0xc0000005`. That bit pattern is the NTSTATUS value for an access violation in an exception context. It is also an integer that another component could report as an exit value. A matching Application Error 1000 with the same process lifetime, faulting path and exception value supports the crash interpretation. A nearby 1000 for another instance does not. If available, use the WER report ID to keep related records together.

The same 32 bits can be rendered as `0xc0000005`, unsigned decimal `3221225477` or signed decimal `-1073741819`. Preserve the raw string and convert only with documented field type and width. A missing value remains unknown. A live `GetExitCodeProcess` polling result of `STILL_ACTIVE` (259) is an API convention and cannot establish that a process in an actual termination event is still running.

## 3. Collect, detect and respond

1. **Confirm coverage.** On authorized Windows hosts, 4689 needs effective **Audit Process Termination / Success** and retained Security logs. A 4688 join also needs **Audit Process Creation / Success**. Sysmon records need deployed, appropriately filtered Sysmon and collection of its Operational channel. Confirm Application Error and WER collection independently. A local record missing centrally suggests checking forwarding, retention and parser coverage.
2. **Bind the lifetime.** Use the original computer and boot interval. Match `NewProcessId` in 4688 with `ProcessId` in 4689 and check the executable and order of events. Watch for later reuse of the same PID. Use Sysmon's GUID within covered Sysmon data and bridge to native Security records with the original host, lifetime and image. Treat uncertain mappings as provisional.
3. **Test a hypothesis.** A burst of exits for an approved security agent can reduce visibility. Maintenance, service recovery or a faulty update can look similar. Baseline by binary, device role and service or job. Compare with approved upgrades, service state and recovery events, agent heartbeat and crash records. If the service remains down unexpectedly, preserve endpoint and central evidence, confirm independent visibility and coordinate recovery. A status alone does not establish who stopped it or why.

A bounded read-only check on Windows with permission to read the local Security log is shown below. It retrieves original event XML for the recent interval. It is not an EVTX export. Use the incident window and your approved preservation procedure for real cases.

```powershell
$filter = @{
    LogName = 'Security'
    ProviderName = 'Microsoft-Windows-Security-Auditing'
    Id = 4689
    StartTime = (Get-Date).AddMinutes(-15)
}
Get-WinEvent -FilterHashtable $filter -MaxEvents 50 |
    ForEach-Object { $_.ToXml() }
```

An access error, an empty result and an event with missing `Status` mean different things. Record the actual query outcome and effective audit policy. A present-day control cannot prove historical coverage.

## 4. Authorized offline exercise

Download [windows-process-termination-lab.py]({{ '/assets/labs/windows-process-termination-lab.py' | relative_url }}){: download="windows-process-termination-lab.py"} and run it with Python 3.8 or newer in your own workspace.

```bash
python3 windows-process-termination-lab.py
```

The fixture XML is fictional. The crash flag represents a match already verified by an investigator. Compare cases 01 and 02, which have the same raw status and different receiver outcomes, and 04 and 05, which differ only in crash corroboration. Expect `PASS 7/7 synthetic termination cases` after the conversion check. As a failure control, change the expected receiver result in a copy of case 02 from `rejected` to `accepted`. The copy should fail case 02. If parsing fails in an edited fixture, check the provider, channel, XML namespace and named fields. The code is an exercise. It does not parse EVTX or infer a crash from an exception-like value.

**Validation scope.** Python 3.12.16 ran the seven synthetic cases and the failure control. Windows event schemas and the PowerShell query were reviewed against Microsoft documentation. No Windows auditing, Sysmon collection or WER generation was executed.

## 5. Check your understanding

1. **Does Audit Success mean the report was accepted?** It means an exit was audited. Use the appropriate job or receiver record for acceptance.
2. **Does `0xc0000005` prove a crash or an attack?** The bit pattern can be consistent with an access violation. Seek a matching crash record, then determine the cause from independent evidence.
3. **The central log has 4688 but no 4689. Is the process alive?** That is unresolved without other evidence. Check collection and retention, then use a scoped live state or another source if authorized.

You are done when the seven cases pass and you can state the process identity, raw status, crash evidence and workload outcome separately for the example.

## Official references

Reviewed 2026-12-09. Microsoft’s 4689 and audit-policy references are from the Windows 10 documentation archive. Verify effective policy and event fields on the deployed build. The Sysmon reference was published in September 2026.

- Microsoft Learn · [Security event 4689](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4689) and [Audit Process Termination](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-process-termination)
- Microsoft Learn · [GetExitCodeProcess](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getexitcodeprocess), [application crash troubleshooting](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-application-service-crashing-behavior) and [NTSTATUS values](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55)
- Microsoft Learn · [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) and [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent)

Continue with [Windows Error Reporting evidence]({{ '/wiki/windows-wer-crash-evidence/' | relative_url }}) to connect a crash event to its report and independently verify local dump capture and report delivery.
