---
title: "Windows Event 4627 · Reassemble Logon Group Membership Evidence"
description: "Join 4624 with all matching 4627 fragments, interpret group SIDs in context, and trace authorization to resource evidence."
category: dfir
tags: [Windows, Windows Security, Event Logs, Active Directory, Blue Team, DFIR]
level: Intermediate
updated: "2026-12-16"
translation_url: /ko/wiki/windows-4627-group-evidence/
---

A file server records a successful network logon. One group-membership event reaches the collector and it omits the group you expected. First check whether the event contains the full list. Then determine what that list can tell you about the logon and any subsequent access.

[Previous · Windows Security event analysis]({{ '/wiki/windows-logs/' | relative_url }})

## 1. What Windows records at logon

A **security identifier (SID)** identifies a security principal such as a user or group. A **logon session** is the local security context associated with a successful logon. Windows uses **access tokens** to represent the security context of processes and threads. A group SID in a token can have attributes controlling how Windows uses it. For example, a deny-only SID can match a deny entry during an access check and cannot grant access through an allow entry.

Event **4624** records successful logon on the computer that was accessed. Event **4627** records group SID information associated with that logon. For an interactive logon, collect on the computer the user logged on to. For a network logon such as an SMB access attempt, collect on the server hosting the resource. Microsoft documents 4627 on Windows 10 and Windows Server 2016 onward, with both **Audit Logon** and **Audit Group Membership** success auditing enabled. Check the actual build and source policy for the period you are investigating.

| Evidence | What you can establish | What to verify separately |
| --- | --- | --- |
| AD group change records and approved changes | Group membership was changed in the directory, when recorded | Effective context of a session on a resource host |
| Resource host 4624 | Windows recorded a successful logon | Group SID list associated with that specific logon |
| Resource host 4627 | Group SIDs recorded for the logon, possibly over several records | Group attributes in the token used for an operation, and the completeness of the record set |
| 4672 | Special privileges assigned to a new logon, when audited | Whether an operation later used a privilege |
| Share, file or application telemetry | A resource check or operation within that source's coverage | Exact object, outcome, operation and audit coverage |

In 4627 the **Subject** describes the context reporting or invoking the logon and can show the NULL SID (`S-1-0-0`). The **New Logon** data identifies the logged-on account. Use `TargetUserSid` and `TargetLogonId` from raw XML when joining to 4624. Keep SIDs as evidence even if a name lookup fails. Microsoft also describes the list as session context in its Entra Kerberos guidance. A complete event sequence still covers only what 4627 reports. A raw Kerberos PAC, full access-token attributes, and the ACL at the time of use are different evidence sources.

## 2. Follow a fictional file-server logon

At 09:15 UTC, `FILE01.example.test` records 4624 type 3 for the fictional account SID ending in `-1108`, Logon ID `0x44a`. Two 4627 records follow on the same host and boot. The collector receives chunk 2 twice, then chunk 1.

| Source event | Target Logon ID | Sequence | Evidence |
| --- | --- | --- | --- |
| 4624 | `0x44a` | — | Type 3 network logon was recorded. |
| 4627 | `0X044A` | 2 of 2 | The fictional Reports Readers group SID ending in `-2101` appears. |
| duplicate delivery | `0X044A` | 2 of 2 | Same source event. Keep provenance and count its index once. |
| 4627 | `0x44a` | 1 of 2 | The other part completes the reported group list. |

Normalize the hexadecimal Logon ID for comparison and retain its raw value. Correlate by original computer, boot interval, target Logon ID, target user SID and the logon time context. A Logon ID has local scope and can be reused after restart. `TargetLinkedLogonId` in 4624 version 2 describes a paired logon when populated. Keep the paired session as a separate record. In 4627, `EventIdx` is the sequence position and `EventCountTotal` is the declared count. Use the expected indexes from 1 through that count. Event record IDs describe channel records, so adjacent IDs are unnecessary and a run of adjacent IDs cannot replace the sequence fields.

<figure>
  <img src="{{ '/assets/diagrams/windows-4627-group-evidence.en.svg' | relative_url }}" width="550" height="357" alt="Start with a 4624 on the resource host. Scope the 4627 fragments by computer, boot and target logon. Both positions yield a complete reported list, while a missing position leaves a partial list. Check the exact SID and look for separate access evidence.">
  <figcaption>Missing fragments limit an absence finding. A SID observed in a partial list remains an observation if its event is valid and attributable.</figcaption>
</figure>

When all indexes agree and arrive, the SID can be reported present or absent from that sequence. If only index 1 arrives and the SID is outside that fragment, report that you did not observe it in an incomplete sequence. If the SID is in a reliable fragment while another is missing, report the positive observation and the coverage gap. Conflicting values at one index or inconsistent totals call for raw source review. Use the complete SID. A text match for `-2101` also matches `-21010` and can alert on the wrong group.

## 3. Collect, detect and respond

1. **Verify the source.** Preserve original Security EVTX or event XML with provider, version, original computer, channel, record ID and source timestamp. Establish the boot interval with reliable startup or endpoint telemetry. Verify audit policy, record retention and the subscription or collector parser. Check the resource host directly when a forwarded list looks incomplete. Keep ambiguous boots or identities unresolved.
2. **Join and validate.** Match 4624 with 4627 on the scoped target fields and bound the session using time and boot context. Deduplicate identical source events while keeping provenance. Record declared total, distinct indexes, any conflicting fragments, and the exact SID observed. Check that long `GroupMembership` values survived ingestion in full. A complete index sequence does not recover a field truncated by the collector.
3. **Investigate unusual SIDs.** For a sensitive group, compare its appearances against a baseline by resource host, service, logon type and account. Assess group nesting, local groups, approval records and the time of the relevant directory change. Established sessions can carry earlier authorization context. In a Kerberos investigation, inconsistent logon group data can support a ticket or identity-abuse hypothesis. The Australian Cyber Security Centre recommends examining such discrepancies in its September 2026 Active Directory guidance. Corroborate with directory and authentication evidence, host activity and visibility of the relevant domain controller before assigning a cause.
4. **Verify impact and act.** For SMB compare share authorization and NTFS permissions. An applicable 4663 can show use of a file access right when the object SACL and the relevant success audit policy cover it. Read the specific operation and object path. Confirm downstream action through the appropriate host, file or application source. Preserve evidence with the service owner before changing policy, and verify the corrected behavior through a new authorized session. For a confirmed security incident, follow the established containment process.

### Read-only collection on Windows

Run on the authorized resource host with permission to read Security events and query audit policy. The following PowerShell example uses a rolling 30-minute window. Replace it with the incident window, and extend it if a sequence crosses the boundary. Preserve the reviewed events through your approved evidence export process.

```powershell
auditpol.exe /get /subcategory:*
$filter = @{
    LogName      = 'Security'
    ProviderName = 'Microsoft-Windows-Security-Auditing'
    Id           = 4624, 4627
    StartTime    = (Get-Date).AddMinutes(-30)
}
Get-WinEvent -FilterHashtable $filter | ForEach-Object { $_.ToXml() }
```

Look for success in both relevant subcategories. Localized Windows can display localized names. Query output represents current policy, so compare it with incident-time policy records. An empty result can reflect time selection, permissions, auditing, retention or forwarding. The PowerShell example was reviewed against Microsoft documentation.

## 4. Offline lab · Eleven fictional sequences

Use Python 3.10+ on a machine you own or an approved training system. The script parses embedded fictional XML and uses independently supplied boot labels. It assumes a bounded logon window and complete field values. Its output assesses the scope and consistency of the supplied sequences. The lab ran in the cloud workspace. Live Windows audit and access checks were reviewed through documentation.

<a href="{{ '/assets/labs/windows-4627-group-evidence.py' | relative_url }}" download>Download the Python lab</a>

```sh
python3 windows-4627-group-evidence.py
```

Expect `11/11 cases passed`. Compare `hole-with-other-host` and `sid-in-incomplete-list`. One has a missing index and no matching SID. The other has a missing index and a positive SID observation. The two conflict cases stop a clean result. The similar SID in `lookalike-sid` should remain absent from the observed list. To test the boot boundary, change the `boot="boot-B"` value to `boot="boot-A"` in a copy of the lab. Only `hole-with-other-boot` should fail, because the modified record now completes the sequence. Restore the copy before rerunning. If startup fails, check the interpreter version and file name. For a case mismatch, inspect the four identity dimensions, indexes and complete SID strings.

## 5. Check your reasoning

- **Two forwarded records each show 2 of 2. Is the list complete?** Only one distinct index is present. Find index 1 at the resource host and compare delivery provenance.
- **The same SID and Logon ID appear on two servers. Can their chunks be combined?** Scope the ID to the original host and boot, then match each session independently.
- **A complete list contains the administrators group SID. Did a file read occur?** Look up the token and access attributes as needed, then confirm the particular file operation through resource telemetry.
- **The SID is absent from a complete sequence but is in today's AD group listing. What next?** Compare membership and nesting at the time of session creation, use of prior authorization context, source audit coverage and the exact host.

Finish when you can record the logon scope, declare the sequence complete, partial or conflicting with supporting evidence, and name the next record needed to confirm the access outcome.

## Official references

Reviewed December 16, 2026. The original Windows event schemas and maintained command references have different publication periods.

- Security event schema and success auditing for Windows 10 and Windows Server 2016 onward. [4627](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4627) · [4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624) · [Audit Group Membership](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-group-membership)
- Current Microsoft logging guidance and access checking concepts. [Entra Kerberos troubleshooting](https://learn.microsoft.com/en-us/entra/identity/authentication/troubleshoot-microsoft-entra-kerberos#logging) · [SID attributes](https://learn.microsoft.com/en-us/windows/win32/secauthz/sid-attributes-in-an-access-token) · [4663](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4663)
- Command behavior. [auditpol get](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/auditpol-get) · [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent)
- September 2026 defensive guidance, Table 11. [ASD and ACSC · Detecting and mitigating Active Directory compromises](https://www.cyber.gov.au/sites/default/files/2026-11/Detecting%20and%20mitigating%20Active%20Directory%20compromises%20%28September%202026%29.pdf#page=38)

[Next · AD security group change evidence]({{ '/wiki/ad-group-membership-evidence/' | relative_url }}) · [Related · Privileged logon evidence]({{ '/wiki/windows-privileged-logon-evidence/' | relative_url }}) · [Related · SMB file audit evidence]({{ '/wiki/smb-file-audit-evidence/' | relative_url }})
