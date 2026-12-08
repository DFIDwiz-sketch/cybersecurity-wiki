---
title: "Windows Event 4648 · Trace an Explicit-Credential Attempt"
description: "Separate a source credential attempt, a local NewCredentials session and the destination outcome using nine offline cases."
category: dfir
tags: [Windows Security, Windows Event Logs, Authentication, Blue Team, DFIR]
level: Beginner
updated: "2026-12-08"
translation_url: /ko/wiki/windows-explicit-credential-evidence/
---

**Learning path** · [Windows Security logs]({{ '/wiki/windows-logs/' | relative_url }}) → explicit-credential evidence → [Windows privileged logon evidence]({{ '/wiki/windows-privileged-logon-evidence/' | relative_url }}).

A workstation logs Event 4648 for a report-reader account. Did that account subsequently sign in to a server, and did it read a report? Those questions require records from different systems.

## 1. Identify who supplied which account

An **explicit credential** is supplied for an operation instead of relying only on the caller's existing sign-in context. Windows Security Event **4648** records an attempt in which a process explicitly supplies credentials. Routine tasks, services or approved administration can produce it. The event sits under success auditing for **Audit Logon**, but that label does not mean the destination accepted the account.

Read the two account sections separately. **Subject** is the account context that requested the operation, recorded with fields such as `SubjectUserName`, `SubjectDomainName` and `SubjectLogonId`. **Account Whose Credentials Were Used** describes the supplied account in `TargetUserName` and `TargetDomainName`. The source logs a process name and hexadecimal `EventData/ProcessId` when populated. This is different from `System/Execution@ProcessID`, which describes event-provider execution. The record contains account metadata. Treat it as evidence of a request, regardless of whether a human entered a password at the time.

<figure style="margin-left:0;margin-right:0">
  <img src="{{ '/assets/diagrams/windows-explicit-credential-en.svg' | relative_url }}" alt="Source event 4648 records credential use. Local event 4624 type 9 describes a local session. Destination events 4624 and 4625 record acceptance and failure for separate attempts. Application logs establish what work occurred." width="420" height="370">
  <figcaption>Figure 1. Collect source, destination and application evidence separately. Source-only records leave the remote outcome unresolved.</figcaption>
</figure>

| Record and location | What it establishes | What to check next |
| --- | --- | --- |
| 4648 on the initiating host | A process attempted explicit credential use. | Read the subject, supplied account, process and server hint. |
| 4624 type 9 on the initiating host | A local NewCredentials session uses the caller's local identity with different credentials for outbound connections. | Look for a later matching event on the service host. The local session does not demonstrate remote validation. |
| 4624 on the destination | That host created a successful logon session. Type 3 describes a network logon. | Match account, source, service and time. This guide's direct network example uses type 3. Other access methods may use different types. |
| 4625 where the failed logon is recorded | A failed logon attempt was recorded. | Check status, substatus, account and source. The event may be absent from the expected host if the request never reached it or auditing was incomplete. |

## 2. Walk through a normal report request

In a fictional lab, `LAB\analyst` on `ops-ws.example` runs an approved reporting tool. At 10:00:00 UTC the workstation's 4648 lists `LAB\report-reader` as the supplied account and `report-srv.example` as the target hint. An endpoint process record connects the image and PID to the reporting tool. At 10:00:04 the server records 4624 type 3 for the supplied account and the workstation's known address. The server's application audit then records a completed report read with a request ID.

Preserve the original events. Check target naming against asset inventory, source IP assignment and clock coverage. `TargetServerName` can be `localhost` or otherwise incomplete, and a proxy or translation can alter the observed peer. `SubjectLogonId` links local records on the same host and boot. For a process join, normalize hex and decimal PIDs and check the process lifetime to avoid PID reuse. A useful shared nonzero logon GUID can corroborate a join when the relevant fields and product paths agree. An all-zero placeholder is never a key.

## 3. Collect, detect and respond

Observe the initiating host and relevant destination. Use Advanced Audit Policy **Logon/Logoff → Audit Logon**, with Success for 4648 and 4624 and Failure for 4625 on the machines that could emit them. Verify effective policy, Security-channel access, provider, retention and forwarding. For authorized investigations, the following read-only example can identify recent records on each identified Windows host. It requires PowerShell on Windows and permission to read Security. Choose your incident window. The output cap is for triage, so preserve original XML and widen the collection when needed.

```powershell
$since = (Get-Date).AddMinutes(-30)
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4648, 4624, 4625
    StartTime = $since
} -MaxEvents 200
```

Build a baseline by initiating host, process, supplied account and destination role. Explicit credential use by an unexpected process or an account outside its approved host set can indicate exposed or misused credentials. Verify against change records, scheduled jobs and endpoint process ancestry. Check for corroborating destination actions before attributing access. If there is credible evidence of misuse, preserve logs and process evidence, scope affected sessions and coordinate credential rotation and containment with the owner. Without sufficient destination coverage, record the remote outcome as unknown.

## 4. Offline investigation lab

Download [windows-explicit-credential-lab.py]({{ '/assets/labs/windows-explicit-credential-lab.py' | relative_url }}){: download="windows-explicit-credential-lab.py"}. Use Python 3.9+ in your own workspace. The script reads only fictional normalized rows and uses no credentials, Windows host or network.

```bash
python3 windows-explicit-credential-lab.py
```

Expect `PASS 9/9 synthetic Windows logon cases`. Compare cases 02 and 03, which find different destination candidates, with 04, which has only a local type 9. Case 07 includes two plausible outcomes. Case 06 lacks a peer address, so the lab does not guess. The fixture assumes a known direct destination, peer address, type 3 and a five-second window. In an investigation, account for clock offset, proxies, repeated requests and missing fields before joining. If the file cannot run, verify the filename, directory and Python version. If you adapt a row, compare host, time, account and peer before changing the expected outcome.

**Validation scope.** Executed the nine synthetic correlation controls with Python 3.12.16. Event fields, audit policy and PowerShell syntax were reviewed against Microsoft documentation. Windows, live logons and the PowerShell query were not run.

## 5. Check your understanding

1. **Does one 4648 prove a remote sign-in?** It records the initiating attempt. Look for independently matching destination evidence.
2. **Does type 9 show that the remote credentials were accepted?** It establishes the local session. Look for the outcome at the service host.
3. **A plausible 4624 and 4625 occur close together. Which one belongs to your request?** The candidate set is ambiguous. Use request or connection evidence and relative order before attaching either outcome.

Completion means reproducing all nine controls and explaining which fields you would preserve to verify the user, destination session and application action independently.

## Official references

Reviewed 2026-12-08. The event pages document the Windows Security event schemas under Microsoft's previous-version collection. Check the current host's event version and effective policy. The read-only example follows PowerShell 7.5 documentation.

- [Microsoft · Event 4648 fields](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4648)
- [Microsoft · Event 4624 and logon types](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [Microsoft · Event 4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [Microsoft · Audit Logon](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-logon)
- [Microsoft · Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5)
