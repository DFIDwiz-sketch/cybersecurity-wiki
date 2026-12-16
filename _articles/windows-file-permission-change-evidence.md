---
title: "Windows File Permission Changes · Investigate Event 4670"
description: "Read before-and-after DACL evidence, separate permission changes from access use, and review nine sample records offline."
category: blue-team
tags: [Windows, NTFS, Audit Logs, Access Control, Blue Team, DFIR]
level: Beginner
updated: "2026-12-07"
translation_url: /ko/wiki/windows-file-permission-change-evidence/
---

**Learning path** · [Windows event logs]({{ '/wiki/windows-logs/' | relative_url }}) → file permission changes → [SMB access and file audit evidence]({{ '/wiki/smb-file-audit-evidence/' | relative_url }}).

An alert says permissions on `D:\Shares\Finance\Q4.csv` changed. To investigate, answer three questions separately. What changed in the file’s rules? Which account and process performed the change? Did any affected account later use the access? Windows Security event **4670** helps with the first two questions when the requisite auditing was in effect. Evidence of later use comes from separate access observations.

## How Windows describes a file’s permissions

A **security descriptor** holds an object’s owner, primary group and access control lists. Its text representation is **Security Descriptor Definition Language (SDDL)**. **ACE** stands for access control entry. An ACE describes a principal, a set of rights, and flags that can affect how it applies. The principal is represented by a security identifier (**SID**) or a recognized SDDL alias. The **access token** describes the user, groups and other security attributes of the requesting thread or process.

| SDDL section | Function | What to look for |
|---|---|---|
| `O:`, `G:` | Owner and primary group | Compare ownership and record the exact SID. A display name can change. |
| `D:` | Discretionary ACL (DACL), which controls access | Compare allow and deny entries, listed order, applicable rights and inheritance. |
| `S:` | System ACL (SACL), used to specify auditing for matching accesses, among other system policy entries | Compare success/failure audit settings and scope. Changing the audit rule is a separate event from changing the DACL. |

In a basic ACE such as `(A;;FR;;;AU)`, `A` means allow, `FR` means file generic read and `AU` represents Authenticated Users. `BA` represents Built-in Administrators. `D` as the ACE type means deny, distinct from the outer `D:` section. `ID` is an inherited ACE flag. `OI` and `CI` are file/object and container inheritance flags, and `P` immediately after `D:` marks a protected DACL. A protected DACL blocks inheritance from its parent. Preserve the whole descriptor: changes can involve inherited access, owner, flags, order or combinations of entries. A present empty DACL and a null DACL have different behavior. A missing value in an export establishes neither.

<figure>
  <img src="{{ '/assets/diagrams/windows-file-permission-change-en.svg' | relative_url }}" alt="A 4670 event records the subject, process, object and before-and-after permission rules. Audit and SACL configuration govern visibility. A separate 4663 observation shows use of an audited access right.">
  <figcaption>Keep permission-change evidence, coverage and later use as separate checks. A rule change does not establish a later read or write.</figcaption>
</figure>

## Interpret a routine change

A fictional file server records 4670 after scheduled maintenance. In `OldSd`, the application team group already has a read ACE. In `NewSd`, an additional read ACE identifies the reporting group. The actor SID matches a maintenance service account, the process and file path match the approved job, and the team confirms the new group and scope in the change ticket. This supports an authorized permission change. If a later matching 4663 shows file-data read under a reporting user’s logon session, it supports that a file read right was used in that session. It still gives no destination or byte count for possible data transfer.

When a sensitive file gains new allow entries, loses deny entries, changes ownership, or stops inheriting expected restrictions, an exposure may widen. The same patterns can occur during migration or planned administrative work. Check the actual security token, requested right and ACE order. A user can match multiple entries through group membership. For an SMB path, both the share and file-system checks apply. A single added allow entry can be insufficient to grant the requested operation. Never infer data access from descriptor text alone.

## Collect, correlate and respond

| Record | Required conditions and interpretation |
|---|---|
| Security 4670 | On the computer hosting the NTFS object, enable the applicable successful **Audit File System** policy and have a matching SACL for Change Permissions and/or Take Ownership. Scope to `ObjectType=File` for this investigation. Collect `OldSd`, `NewSd`, actor SID and logon ID, object path, process, handle and time. |
| Security 4663 | The applicable success policy and a SACL matching the right and actor are required. It indicates an audited right was used. `WRITE_DAC` is `0x40000`; `WRITE_OWNER` is `0x80000`. Test for the bit in compound masks. A data-read right and a permission-write right answer different questions. |
| Security 4907 | Microsoft documents it for object auditing (SACL) changes under the audit policy change subcategory, including files and registry keys. It has its own collection requirements. Confirm the effective policy and treat it as evidence about visibility. |
| Current ACL export and change ticket | A snapshot is current state, and the ticket explains approved intent. Neither reconstructs all intermediate changes. Verify parent inheritance and the actor’s logon evidence. |

First preserve the original Security log or XML, including provider, event version, source host, UTC timestamp and record ID. Preserve the target and parent descriptor, approved changes, local- or directory-group membership where appropriate and the current audit policy. Collect the same server’s 4624 logon and optional 4688 process events where available. These require the corresponding Audit Logon and Audit Process Creation success settings. Use logon ID on the same server in a suitable boot/time scope; PIDs and handles can be reused. A nonzero 4670 handle can corroborate a nearby 4663 in the same host/process/object context. Do not join on `0x0` or a path alone. Later reads can use a different handle and actor. Correlate them with the independently verified file identity and access timeline. Lost collection, overwritten logs or incomplete SACL coverage can all explain missing events.

Start detection on defined sensitive paths. Flag additions for broadly scoped trustees, removal of a protection entry, or unexpected owner/inheritance changes. Compare the change to an independently maintained baseline, approved actor and maintenance window. Escalate confirmed unauthorized exposure even if there is no observed access. Preserve the evidence before correcting permissions, coordinate restoration with the owner, and verify both the effective access and audit coverage afterward. If supported by evidence, investigate actual access and possible transfer separately.

For authorized read-only collection on Windows, the example below requires access to the Security log and the ability to read the example file’s security descriptor. It assumes the server’s collection settings generated the events and retained the last 24 hours. `Get-Acl` shows the current descriptor; do not treat its output as a historical export or proof about SACL coverage.

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'; Id = 4670, 4663, 4907
    StartTime = (Get-Date).AddHours(-24)
}
(Get-Acl -LiteralPath 'D:\Shares\Finance\Q4.csv').Sddl
```

## Offline lab · compare reduced descriptor pairs

Download [compare-dacl.py]({{ '/assets/labs/windows-file-permission-change-evidence/compare-dacl.py' | relative_url }}){: download="compare-dacl.py"} and [training-4670.json]({{ '/assets/labs/windows-file-permission-change-evidence/training-4670.json' | relative_url }}){: download="training-4670.json"} into the same authorized training directory. The JSON is synthetic normalized data, with `OldSd` and `NewSd` modeled on the event XML. Python 3.8+ suffices. The script checks a limited `D:`-only subset for simple ACE additions, removals, ordering, and DACL flag changes. It does not calculate effective access or read Windows logs.

```sh
python3 compare-dacl.py training-4670.json
```

| Case | Expected result | Inspect |
|---|---|---|
| allow-added / deny-removed | `ace-delta` | An added allow and a removed deny are distinct changes. |
| inherited-entry / duplicate-count | `ace-delta` | Look for the `ID` flag and a decrease in identical entries. A set comparison would lose duplicates. |
| protected-and-added | `dacl-flags-changed+ace-delta` | Both the inheritance flag and ACL entries changed. |
| order-only | `order-changed` | Identical entries appear in a different order, which can matter during access checks. |
| missing-old / unsupported-owner-segment | `missing-descriptor` / `unsupported-descriptor` | A missing record differs from evidence the limited parser cannot interpret. |
| empty-unchanged | `no-delta-in-subset` | Both inputs describe a present empty DACL. This is not evidence of a null DACL. |

If the command fails, check the filenames, Python version and JSON validity. Do not simplify real SDDL by stripping owner, SACL or conditional entries to force a result. Use a platform-aware tool and preserve the original when that context matters.

**Validation scope** · All nine synthetic comparisons ran in Python 3.12 on cloud Linux. Windows commands, event generation and effective-access evaluation were reviewed in Microsoft documentation and were outside the executed lab.

## Check your reasoning

1. **Does 4670 prove the reporting group read the file?** It supports a permissions change with a recorded actor. Seek separately scoped access evidence for the reporting user and the specific file.
2. **Why might a previously logged file change no longer produce an event?** The applicable policy, SACL, actor scope or log pipeline may have changed. Audit a controlled operation on an authorized test object to check the collection path.
3. **Why keep order when the same ACEs are present?** Access checking evaluates applicable ACEs in order. Preserve order and test the relevant token and rights rather than assuming equivalent behavior.

Finish when you can explain all nine verdicts, identify the event and SACL requirements, and describe what independent evidence would support file use.

## Primary references

Reviewed December 7, 2026. Microsoft’s Windows Security event pages below document Windows 10-era event schemas and audit conditions. Verify the same provider and observed fields on deployed Windows builds. The PowerShell example uses documented Windows cmdlets.

- Event schemas and policy conditions. [4670](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4670) · [4663](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4663) · [4907](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4907) · [Audit File System](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-file-system)
- Descriptor and ACE syntax, order and effective access. [SDDL](https://learn.microsoft.com/en-us/windows/win32/secauthz/security-descriptor-string-format) · [ACE strings](https://learn.microsoft.com/en-us/windows/win32/secauthz/ace-strings) · [AccessCheck](https://learn.microsoft.com/en-us/windows/win32/secauthz/how-dacls-control-access-to-an-object) · [Null and empty DACLs](https://learn.microsoft.com/en-us/windows/win32/secauthz/null-dacls-and-empty-dacls)
- Read-only PowerShell commands. [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5) · [Get-Acl](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/get-acl?view=powershell-7.5)

## Verify file audit coverage after the change

[Windows Event 4907 evidence]({{ '/wiki/windows-4907-sacl-evidence/' | relative_url }}) compares object SACL changes with known writes and collector delivery.
