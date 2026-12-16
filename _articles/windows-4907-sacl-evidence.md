---
title: "Windows Event 4907 · Verify File Audit Coverage After a SACL Change"
description: "Read before-and-after SACL evidence and use a known write to distinguish source audit coverage from forwarding gaps."
category: dfir
tags: [Windows, NTFS, Event Logs, Audit Policy, Blue Team, DFIR]
level: Intermediate
updated: "2026-12-16"
translation_url: /ko/wiki/windows-4907-sacl-evidence/
---

A sensitive file still opens, but its write events stop reaching the collector. Event 4907 may explain why the file's audit behavior changed. It records a change to an object's auditing settings. Establish the object-level change, the effective host policy and the delivery result before deciding whether there was a coverage gap. Read [Event 4670 and file permissions]({{ '/wiki/windows-file-permission-change-evidence/' | relative_url }}) for the related permissions question.

## 1. Understand the layers

A **security descriptor** describes an object's owner, permissions and auditing. A **DACL** controls who can access the object. For this lesson, the audit entries in a **SACL** describe which principal and rights to audit and whether to audit successful or failed access. Each entry is an **ACE**. A **SID** identifies the security principal. The text form of a descriptor is **SDDL**. Audit policy on the Windows host also has to cover the access type.

| Record | Question it answers | Interpretation limit |
| --- | --- | --- |
| Security 4907 | Which object's auditing settings changed? | `OldSd` and `NewSd` describe the object-level change. Effective host policy and subsequent use are separate checks. |
| Security 4670 | Did audited object permissions change? | A DACL change can affect who may access a file. Check the descriptor and the permissions audit prerequisites. |
| Security 4719 | Which system audit-policy subcategory changed? | Check the subcategory and direction. It does not specify an individual file's resulting SACL. |
| Security 4656 | Was a handle requested, and with which requested rights? | A request cannot establish later use of those rights. |
| Security 4663 | Which access right was used on an audited object? | Success event. Its rights do not report bytes written, file contents or intent. |

Microsoft lists 4907 under **Audit Audit Policy Change** with Success auditing enabled. The published event schema covers objects such as files or registry keys and excludes Active Directory objects. For a local NTFS file's 4663 write observation, check **Audit File System / Success** and a matching effective audit ACE. Microsoft documents that applicable per-object and global file-system audit entries combine. A removed local ACE can leave equivalent coverage through a global ACE. Also check inheritance, identity and group membership, and the object type.

## 2. Read one routine change

<figure>
  <img src="{{ '/assets/diagrams/windows-4907-sacl-evidence-en.svg' | relative_url }}" alt="Read the 4907 descriptor change, verify applicable audit policy and effective rules, observe a known write on the source, and then check whether the same test reached the collector.">
  <figcaption>The descriptor change is the start of the investigation. A known action tests collection at both ends.</figcaption>
</figure>

In this fictional example, an approved ticket adds auditing of successful writes to a disposable NTFS file on FILELAB-01. At 09:00 UTC a 4907 identifies the file, the change account and the modifying process. Its new SACL excerpt includes `(AU;SA;0x2;;;WD)`. `AU` is an audit ACE, `SA` selects successful access, `0x2` is WriteData for a file or AddFile for a directory, and `WD` is Everyone. `FA` selects failed access instead. The rule's outcome flag is distinct from the 4907 event's success classification.

At 09:03 UTC a tester performs one known write to the existing file. The source records 4663 with `AccessMask=0x6`, which includes the write bit along with the `0x4` bit. A whole-value equality check for `0x2` would miss this record. The collector receives the matching source event. This confirms visibility for that file, actor and sample window. The test does not represent all file paths, subjects or access types.

## 3. Separate coverage changes from delivery problems

A change to an audit rule can narrow which activity is visible without changing file access permissions. Approved policy rollout, inheritance changes and unauthorized modifications can produce similar descriptor differences. Confirm context before attributing intent.

- **Preserve the raw change and source identity.** Save source XML or EVTX as authorized, UTC, Computer, channel, provider and source record ID when available. Compare object type and exact path, `OldSd`, `NewSd`, subject SID, logon ID and the event-data `ProcessId` and `ProcessName`. The provider execution PID in the System section has a different meaning. Compare subject session and process with the same host and boot interval when correlating 4624 and 4688. A handle ID of `0x0` supplies no usable handle join. A nonzero handle is process-scoped and can be reused.
- **Establish the effective configuration and observation window.** Compare the event with the approved change and live file audit settings. Check inheritance, global resource policy, 4719 and host audit settings. A live snapshot describes the time of collection. An incomplete SDDL string or unsupported ACE should remain unresolved until reviewed against raw evidence. If fewer events appear, check workload, source retention, clock and scope.
- **Test the two endpoints.** Use one approved known write to a disposable file that already has suitable audit coverage. Record actor, exact path and UTC interval. Confirm the expected 4663 on the source, then match the forwarded event by source identity, object and context. Where no source record is found, verify policy, effective SACL, test validity and local log coverage. A source event absent at the collector may indicate filtering, forwarding delay, retention or parser loss. Review [Windows Event Forwarding delivery]({{ '/wiki/wef-delivery-evidence/' | relative_url }}).
- **Respond through the approved baseline.** Preserve records before restoring a suspected coverage change. Reapply the approved audit baseline through the organization’s process if needed, then repeat the known-write check. Look for historical evidence from backups, endpoint telemetry or application logs during the gap and report the limits.

### Read-only collection in an approved Windows environment

Use an authorized account with Security log access and the privilege required to read the SACL. Choose the approved test file and adjust the 30-minute observation window. Keep full error output. Use UTC when correlating source and collector.

```powershell
$target = 'C:\AuditLab\sample.txt'
Get-Acl -LiteralPath $target -Audit | Select-Object Path,Sddl,Audit
Get-WinEvent -FilterHashtable @{
  LogName = 'Security'
  ProviderName = 'Microsoft-Windows-Security-Auditing'
  Id = 4907, 4719, 4670, 4656, 4663
  StartTime = (Get-Date).AddMinutes(-30)
} | ForEach-Object { $_.ToXml() }
```

The XML stream includes multiple objects and policy events. Filter and retain matching fields by schema, preserving source and time. Access errors or an empty interval provide limited coverage rather than proof that no change occurred. The commands were reviewed against PowerShell documentation.

## 4. Offline evidence exercise

[Download the Python exercise]({{ '/assets/labs/windows-4907-review.py' | relative_url }}). Run it with Python 3 in an authorized test environment. It parses eight fictional XML scenarios. The SDDL comparison supports only the simple Everyone audit ACEs supplied by the exercise. It uses given local and forwarded records for a single controlled-test window per case. It does not read Windows logs, evaluate real audit policy, change a descriptor or contact a host.

```sh
python3 windows-4907-review.py
```

| Case | Evidence | Expected finding |
| --- | --- | --- |
| R01 | Known write, matching 4663 in source and collector | Sample observed at both |
| R02 | Local successful-write ACE replaced with failure-only auditing | Local success-write entry lost |
| R03 | SDDL outside exercise grammar | Descriptor unresolved |
| R04 | Source has the known write, collector does not | Delivery unconfirmed |
| R05 | Write record belongs to another computer | Expected source record unobserved |
| R06 | Correct file and computer, read mask only | Expected write unobserved |
| R07 | No known write was performed | No positive coverage test |
| R08 | Change record is 4670 | Different event |

Expect `Passed 8 fictional cases.` If R05 or R06 is misclassified, inspect source computer and the write bit. A narrower local ACE in R02 does not establish loss of effective auditing. Check global and inherited coverage first. CPython 3.12.16 ran the exercise. Test copies that ignored the computer or treated all nonzero masks as writes failed as expected. Windows event generation, PowerShell queries and WEF were reviewed in documentation without a live Windows integration test.

## 5. Knowledge check and completion

1. **Does 4907 prove someone changed file contents?** It records a change to object auditing. Inspect separate access and data evidence for a content change.
2. **Does losing one local success ACE eliminate all matching audits?** Check host policy, inherited and global entries, and a scoped known action.
3. **The source has matching 4663 but the collector does not. Where do you investigate?** Inspect forwarding, collector retention, timing and parsing for that event.
4. **Does 4663 with mask `0x6` satisfy a write-bit check?** Yes, the mask contains `0x2`. Interpret that bit using the object type.

Finish by explaining R02, R04 and R06 with the evidence observed, the finding it supports and one uncertainty that remains.

[Previous · Event 4670 and file permissions]({{ '/wiki/windows-file-permission-change-evidence/' | relative_url }}) · [Next · Windows Event Forwarding delivery]({{ '/wiki/wef-delivery-evidence/' | relative_url }}) · [Related · Event 4719]({{ '/wiki/windows-audit-policy-change-evidence/' | relative_url }})

## Official references

Reviewed December 16, 2026. The event schema examples are from Microsoft's legacy Windows documentation. Confirm behavior and policy on the deployed Windows build.

- Microsoft Learn, Security event schemas and correlation fields. [4907](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4907) · [4663](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4663)
- Microsoft Learn, file-system, host and global audit rules. [Audit Audit Policy Change](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-audit-policy-change) · [Audit File System](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-file-system) · [Global File System Auditing](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/file-system-global-object-access-auditing)
- Microsoft Win32 and PowerShell 7.6 documentation. [ACE strings](https://learn.microsoft.com/en-us/windows/win32/secauthz/ace-strings) · [Get-Acl](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/get-acl?view=powershell-7.6) · [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.6)
