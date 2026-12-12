---
title: "Active Directory Primary Groups · Find Membership Missing from memberOf"
description: "Resolve primaryGroupID to a domain group SID, interpret Windows change events and distinguish directory membership from live access."
category: active-directory
tags: [Active Directory, Windows Security Events, SID, IAM, Blue Team, DFIR]
level: Beginner
updated: "2026-12-13"
translation_url: /ko/wiki/ad-primary-group-evidence/
---

An access review says a user has no listed group memberships. A second report says the same user belongs to a group. Both can be correct for the fields they read. This chapter shows where AD DS records **primary group membership**, how to look up the full group identifier, and what you still need to prove that a session or resource used that membership. Start with [security group change evidence]({{ '/wiki/ad-group-membership-evidence/' | relative_url }}) for ordinary member-link changes.

## 1. Two paths represent membership

A **SID** is a security identifier for a principal, such as a user or group. In an ordinary AD domain account SID, the last number is the **relative identifier**, or RID. The preceding part identifies the account domain. The directory stores an account's primary group RID in the single-valued attribute `primaryGroupID`. To identify that group, keep the account domain SID and replace the final RID with the primary group RID.

An explicit group has its members linked from the group's `member` attribute, and a user can see corresponding direct group links in `memberOf`. The implicit primary-group relation is different: the user's primary group is absent from `memberOf`, and the group's explicit `member` list omits users for whom that group is primary. The default for a typical AD domain user is Domain Users, RID 513. Confirm the full SID and the account's intended policy before classifying a nondefault value. An empty `memberOf` can coexist with primary membership.

| Evidence | What it shows | Important limit |
| --- | --- | --- |
| Group `member` or user `memberOf` | Explicit links represented by the current directory view | Omits primary membership and does not by itself recursively expand nesting |
| User `objectSid` with `primaryGroupID` | Candidate primary group SID for that account domain | Verify the group exists in the scoped directory and that the result is contemporaneous |
| Group `objectSid`, group category and name | Identity and type of the resolved object | A name can change, and the same RID can appear in different domains |
| Token, Kerberos PAC or resource audit | Authorization data for the observed session, or evidence of a resource operation | A directory snapshot does not show which token a process used or which operation succeeded |

## 2. Walk through a normal review

<figure>
  <img src="{{ '/assets/diagrams/ad-primary-group-evidence-en.svg' | relative_url }}" alt="Read explicit memberOf links and separately derive the primary group SID from the account domain SID and primaryGroupID. Compare the result with change, session and resource evidence." width="460" height="385">
  <figcaption>Figure 1. Review explicit links and primary membership, then check the timing of any authorization evidence.</figcaption>
</figure>

A fictional user has SID `S-1-5-21-111-222-333-1104`, empty `memberOf`, and `primaryGroupID=513`. Strip the user's RID `1104` and append `513`. Find `S-1-5-21-111-222-333-513` in the same domain. The matching group object is Domain Users. The empty link list is compatible with that result. Another domain's `…-513` is a different group.

Suppose an approved migration changes this account's primary group to the fictional Operations Review group with RID 2107. Compare the full group SID, the target user SID, the changing actor and the approved change time. If the role change grants rights, the effect must still be verified at the session and resource. In Microsoft’s Kerberos PAC validation structure, `PrimaryGroupId` and `LogonDomainId` are separate values that can be used together to form the SID. A previously issued ticket or token may describe an earlier state. The current directory alone cannot tell you what an existing application session used.

## 3. Collect the right records from the right DC

| Evidence | Prerequisite or collection point | Interpretation |
| --- | --- | --- |
| Security 4738 | Success auditing for **Audit User Account Management**; collect from the DC that processed the domain-user change | In the documented domain-user schema, `TargetSid` identifies the account and a populated `PrimaryGroupId` reports the new RID when that attribute changed. Preserve the subject fields. A dash is not proof of a primary-group change. |
| Security 5136 | Success auditing for **Audit Directory Service Changes** on DCs and an effective SACL auditing writes to the attribute | Check `AttributeLDAPDisplayName=primaryGroupID`, `ObjectGUID`, `AttributeValue` and operation type. A replacement often yields a deleted value and an added value. Pair using object, attribute, source DC and operation correlation ID if present. Keep partial pairs visible. |
| Directory query | Read access to the user and group objects on an approved DC | Shows the view on that DC at query time. Different replication times or incomplete exports can explain discrepancies. |
| Resource access or session evidence | The relevant service and destination telemetry must be collected | Needed to establish what a session actually used or whether a resource operation happened. |

A report that uses only explicit links can undercount membership. This can lead to access-review errors or let an unauthorized change go unnoticed. Detect changes against a per-domain, per-account-class baseline using the full SID. Correlate the writing account, source DC, change ticket and replication timing. A familiar group name, a shared RID, or a single event without scope cannot establish access or identify intent.

For an authorized review, preserve the original Security event XML, its reporting DC and UTC timestamp, and the before/after directory snapshots if available. Record whether auditing and forwarding covered that interval. If the values conflict, compare replication metadata and query the same DC for the user and group. If the change is suspicious, follow the account owner's response process and assess active sessions and resource activity separately. The absence of 5136 can reflect an absent SACL or incomplete collection. It does not disprove the change.

### Read one authorized account

On Windows with the ActiveDirectory PowerShell module (RSAT or a supported server role), readable directory access, and connectivity to the authorized domain controller, replace the fictional server and user below. These commands only read the two objects. If resolution fails, record the exact domain SID, RID, DC and error before drawing a conclusion.

```powershell
$dc = 'dc-a.lab.example'
$user = Get-ADUser -Server $dc -Identity 'analyst-lab' -Properties primaryGroupID,memberOf
$primarySid = '{0}-{1}' -f $user.SID.AccountDomainSid.Value, $user.primaryGroupID
$user | Select-Object SID, primaryGroupID, memberOf
Get-ADGroup -Server $dc -Identity $primarySid |
    Select-Object Name, SID, GroupCategory
```

Expect the same SID from both the calculation and the group lookup. The result shows the two membership paths in the selected view. For comparison with historical evidence, explicitly record the current query time. These PowerShell commands and event fields were reviewed against Microsoft documentation. Execution verification below uses synthetic offline data.

## 4. Offline lab · Seven evidence checks

Use Python 3.9 or later on an authorized host. Download the <a href="{{ '/assets/labs/ad-primary-group-evidence.py' | relative_url }}" download>Python lab file</a> and run it from the download directory.

```sh
python3 ad-primary-group-evidence.py
```

| Cases | Expected reading |
| --- | --- |
| Default, unexpected nondefault, approved nondefault | Empty explicit links in all three cases. Baseline labels are expected, review, and expected respectively. |
| Same RID in two domains | The group SID uses the user's own domain prefix. |
| Group missing from the export | Unresolved group. Coverage must be checked before claiming the group is absent. |
| 4738 with numeric field; 4738 with dash | Resolve the first using the target SID. The second supplies no primary-group change value. |

Expect `7 synthetic checks matched`. For a control, in a copy of the script replace the line `domain, _ = account_sid.rsplit("-", 1)` with `domain = DOMAIN_A`. The shared-RID case must fail because it should resolve to the other domain. If the original fails, check the Python version and inspect the first expected/observed SID pair. The original and changed control ran under Python 3.12.16. The lab parses abbreviated fictional event XML and contains no real accounts, network access or directory mutations.

## 5. Check your interpretation

1. **Why can both `memberOf` and `member` omit this relation?** AD stores primary-group membership on the account as a RID. Both link lists describe explicit membership.
2. **What does 4738 with RID 2107 establish?** The event reports the new RID for the target domain account. Resolve it in the target's domain and check the approved change. It does not contain the old RID or prove that a resource was accessed.
3. **What if two DCs disagree?** Record their observation times and replication context. Compare the relevant DC's event and directory metadata before selecting a view for the incident time.

The chapter is complete once you can reconstruct a full group SID, explain an empty explicit-link list without assuming zero membership, reproduce the seven tests and control, and specify what additional evidence would support an access claim. For account identity and name changes, continue with [AD user account lifecycle]({{ '/wiki/ad-user-account-lifecycle-evidence/' | relative_url }}).

## Official references

Reviewed December 13, 2026. The archived Windows event pages document schema behavior, including 4738 version 0, and the Windows Server PowerShell reference describes the administrative read commands. Check the effective policy and emitted XML in the deployed environment.

- Microsoft AD protocol schema and user attributes. [MS-ADA3 §2.120](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada3/e12954a4-6865-4432-94e6-00c310ca87c0) · [User Security Attributes](https://learn.microsoft.com/en-us/windows/win32/ad/security-properties)
- Microsoft legacy Windows Security event schemas and current Windows Server audit guidance. [Event 4738](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4738) · [Event 5136](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5136) · [Advanced audit policy](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration)
- Microsoft protocol fields and Server 2025 cmdlet reference. [MS-PAC KERB_VALIDATION_INFO](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/69e86ccc-85e3-41b9-b514-7d969cd0ed73) · [Get-ADUser](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-aduser?view=windowsserver2025-ps) · [Get-ADGroup](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-adgroup?view=windowsserver2025-ps)
