---
title: "Windows 4703 · Investigate Token Privilege Adjustments"
description: "Distinguish assigned, enabled and exercised privileges, then correlate synthetic 4703 XML with process lifetimes."
category: blue-team
tags: [Windows Security, Windows Event Log, Access Tokens, Blue Team, DFIR]
level: Intermediate
updated: "2026-12-12"
translation_url: /ko/wiki/windows-token-adjustment-evidence/
---

**Learning path** · [Windows privileged logon evidence]({{ '/wiki/windows-privileged-logon-evidence/' | relative_url }}) → token adjustment → [Windows process creation]({{ '/wiki/windows-process-creation-evidence/' | relative_url }}) and [process termination]({{ '/wiki/windows-process-termination-evidence/' | relative_url }}).

A collector reports that `SeBackupPrivilege` was enabled. An analyst asks whether somebody copied a protected file. Start by identifying the requester and target token context, then look for a separate record of the operation and its outcome.

## 1. What can change at runtime?

An **access token** carries a Windows security context, including the user SID, group membership and privileges. A **privilege** allows a class of system-level action under the conditions Windows enforces. A privilege can be present in a token but disabled until needed. Adjusting its state changes the token. It does not edit the account's user-rights policy.

Microsoft's `AdjustTokenPrivileges` API cannot add a privilege that was absent. A nonzero API return can be accompanied by `ERROR_NOT_ALL_ASSIGNED`, including a call that changed none of the requested privileges. Interpret the audit record as the documented state change and retain the application's full result if you need to analyze an API call.

| Question | Evidence at the host where it occurred | Supported conclusion |
| --- | --- | --- |
| Did user-rights policy assign or remove a right? | Security 4704 or 4705 when the applicable Authorization Policy Change auditing records it | A user-rights policy change |
| Did a new logon receive listed special privileges? | Security 4672 with Audit Special Logon success coverage | Sensitive privileges were assigned to that logon session |
| Was a token privilege enabled or disabled? | Security 4703 success on the originating host, with effective auditing and collection verified | The privilege state changed in the target context |
| Was a privileged operation attempted? | Applicable 4673 or 4674, with the relevant Privilege Use audit settings and outcome | An audited service call or privileged-object operation was attempted |
| Did a particular resource get read or modified? | Applicable object audit or endpoint/service records, with the relevant policy, SACL where required and result fields | What that resource source actually recorded |

## 2. Read the fields in a normal case

Imagine an approved backup worker enters its scheduled window. The deployment record names the host and service identity. Security 4703 records an enable, then a later disable of `SeBackupPrivilege`. The job reports success and the expected repository receives output. Those workload records supply the evidence that the job performed work. The enable and disable events mark token-state changes.

<figure>
  <img src="{{ '/assets/diagrams/windows-token-adjustment-en.svg' | relative_url }}" width="344" height="326" alt="User-right assignment and logon evidence provide context. Event 4703 identifies the requester, target context and process and records a privilege adjustment. Use separate resource or operation evidence to confirm activity.">
  <figcaption>Policy, token changes and operation records answer separate questions. <a href="{{ '/assets/diagrams/windows-token-adjustment-en.svg' | relative_url }}">Open the full-size diagram</a>.</figcaption>
</figure>

| 4703 XML field | How to use it |
| --- | --- |
| `System/Computer`, provider, channel, version, record ID, UTC time | Preserve provenance, original host and record scope. Use the originating computer rather than the forwarding collector |
| `SubjectUserSid`, `SubjectLogonId` | Identify the requesting account and its logon context |
| `TargetUserSid`, `TargetLogonId` | Identify the account whose token was adjusted. Keep both contexts even when they differ |
| `EventData/ProcessId`, `ProcessName` | Identify the process reported as making the adjustment. The PID in the event's `System/Execution` header is a different field |
| `EnabledPrivilegeList`, `DisabledPrivilegeList` | Read both lists independently. In Microsoft's version 0 example, `-` indicates the list has no entries. An omitted field is unknown until the original record is checked |

For example, `ProcessId=0x450` is PID 1104 in decimal. Compare it with `NewProcessId` in 4688 on the same originating host and boot. Find the process lifetime with 4688 and, where available, 4689 or equivalent EDR telemetry. A process GUID from a separate source can corroborate the join. If multiple observed lifetimes overlap the event, or the image paths conflict, keep the join unresolved.

A target account or logon context that differs from the subject requires investigation of the actual service or management workflow. These account fields alone cannot establish that an attacker stole or impersonated a token. Conversely, matching subject and target does not supply a unique token instance identifier.

## 3. Collect and triage before changing policy

1. **Check effective policy and collector coverage.** Microsoft's archived Windows 10 event page labels 4703 under **Audit Authorization Policy Change** and lists Windows 10 and Windows Server 2016 as minimum OS versions for its event schema. Microsoft's current Windows Server audit-policy guide lists 4703 under **Audit Token Right Adjustment** for Windows Server 2016 through 2025. The pages give different mappings. Inspect both labels as applicable on your build and verify actual event generation and forwarding using an approved control. Avoid assuming a version cutoff from the two documents. Confirm success auditing, source channel, subscription filters, retention and the time window.
2. **Join records without reusing IDs across scopes.** Retrieve original XML or EVTX. Preserve the host and boot, UTC time, both SIDs and logon IDs, process path and payload PID. Link 4624's `TargetLogonId` to the appropriate subject or target session. Resolve the process within its lifetime before correlating 4673, 4674, file activity or service logs. Normalize numeric PID fields without replacing absent data with zero.
3. **Look for deviations from a known workflow.** Monitor unusual caller images or ancestry, unexpected target contexts, or a sensitive privilege outside an approved job schedule. Normal management services can adjust tokens repeatedly. Microsoft documents high 4703 volume from some Configuration Manager WMI activity. Tune by verified service identity, image, host role, privilege and schedule. Retain the source records needed to validate coverage. A familiar filename alone is insufficient to dismiss a signal.
4. **Corroborate any security impact.** A process with a powerful available privilege can perform sensitive work if additional access checks allow it. Look for the operation, target object and outcome, then compare with deployment or administrator records. Preserve the relevant raw logs before making authorized containment changes. If adjustment is visible and object telemetry is missing, document the gap instead of claiming a confirmed read or a confirmed lack of access.

For a **read-only check** on an authorized Windows endpoint, use a session with permission to query audit policy and the local Security channel. Replace the time window with your case's interval. This shows present policy and available local records. Historical changes require historical evidence.

```powershell
auditpol /get /category:* /r
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'; Id = 4703
    StartTime = (Get-Date).AddHours(-1)
} -MaxEvents 20
```

If collection returns no rows, compare the source log with the central view, review success auditing and retention, and validate the exact host and workload scope. Reading the log without sufficient rights can fail separately from an empty search.

## 4. Approved offline exercise

Save the [Python lab]({{ '/assets/labs/windows-token-adjustment-lab.py' | relative_url }}){: download="windows-token-adjustment-lab.py" } and run it using Python 3.10 or later on a system you own or have permission to use. The script builds fictional version 0 XML and matches it to synthetic process lifetimes. It does not read Windows logs, adjust tokens, or require privileged access.

```bash
python3 windows-token-adjustment-lab.py
```

| Cases | Expected interpretation |
| --- | --- |
| Enable, disable and mixed adjustments | Parse the two lists. Join the payload PID, despite a different header PID |
| Different subject and target, missing list | Preserve separate contexts. Treat a missing XML field as incomplete |
| Other host, other boot, expired PID | A matching number alone leaves the process unresolved |
| Image conflict and overlapping lifetimes | Both require stronger process evidence |

On 2026-12-12, Python 3.12.16 matched **10/10 synthetic cases**. The boot marker and process bounds are fixture metadata. A Security 4703 does not supply these intervals. The Windows commands above were reviewed against documentation. The environment used for the exercise did not run Windows audit collection. For a negative control, change the first call to `fictional_event(pid="0x999")` while keeping the expectation. It should report `no-process-evidence` for that case and exit with status 1.

## 5. Check your understanding

1. **A 4672 lists a privilege and a 4703 later lists it as enabled. Is a protected object read confirmed?** Look for the operation and object result. The first two records describe logon assignment and token adjustment.
2. **The requester and target differ. Can you claim token theft?** Keep both identities and check legitimate service behavior, process ancestry and follow-on resource activity.
3. **Two 4688 records share the same PID. Which one belongs to the 4703?** Scope by original host and boot and test which process was alive at the adjustment time. Corroborate with the image and process GUID when available.
4. **No 4703 in the SIEM. What is still unknown?** Verify the endpoint's effective audit coverage, local retention, forwarding and search scope before interpreting absence.

**Completion criteria.** Reproduce all ten cases. Describe the distinction between assignment, adjustment and operation, correctly pick the payload PID, and name the evidence required before attributing the adjustment to a process or a protected resource action.

## Official references

Reviewed 2026-12-12. The historical 4703 XML is a version 0 example from 2015. The current Microsoft audit-policy guide covers Windows Server 2016, 2019, 2022 and 2025. Apply the sources to the exact build and verify effective coverage.

- [Microsoft · Event 4703 schema](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4703) · [Advanced Audit Policy Configuration](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration) · [auditpol get](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/auditpol-get)
- [Microsoft · AdjustTokenPrivileges](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-adjusttokenprivileges)
- [Microsoft · Event 4672](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4672) · [Event 4673](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4673) · [Event 4704](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4704)
- [Microsoft · Event 4674](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4674) · [Event 4705](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4705)

## Trace the policy behind a user privilege

[Windows user rights assignment]({{ '/wiki/windows-user-rights-assignment-evidence/' | relative_url }}) shows how to read the target SID and privilege list in events 4704 and 4705, and distinguish policy from token and usage evidence.
