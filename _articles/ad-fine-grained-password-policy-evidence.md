---
title: "Active Directory Fine-Grained Password Policy · Find the Effective PSO"
description: "Explain which password and lockout settings apply to an AD DS user and reconstruct policy changes from directory and audit evidence."
category: active-directory
tags: [Active Directory, Windows, Authentication, Password Policy, Blue Team, DFIR]
level: Beginner
updated: "2026-12-08"
translation_url: /ko/wiki/ad-fine-grained-password-policy-evidence/
---

**Learning path** · [AD security group changes]({{ '/wiki/ad-group-membership-evidence/' | relative_url }}) → Effective password policy → [AD account lockout]({{ '/wiki/ad-account-lockout-evidence/' | relative_url }}).

## 1. Identify the account and the policy source

Two employees have accounts in the same AD domain, but their lockout settings differ. One belongs to a group with an explicit password policy. The other receives a temporary, directly assigned policy. To explain the difference, look up the policy the **domain controller (DC)** computes for the account and the inputs used to select it.

In Active Directory Domain Services (AD DS), the **default domain password policy** supplies password and account lockout settings for eligible domain users when no finer policy applies. A **fine-grained password policy** is stored as a **Password Settings Object (PSO)** in the domain's Password Settings Container. It can apply directly to a user object or through qualifying global security groups. An **organizational unit (OU)** organizes directory objects and is a Group Policy scope. Moving a user into an OU does not assign a PSO. Check membership changes associated with the move separately.

A PSO supplies a set of password and lockout settings such as minimum password length, password history, lockout threshold and lockout duration. AD selects one PSO. It does not merge the fields from several PSOs. For a normal domain user, the DC computes `msDS-ResultantPSO`, a directory reference to the selected PSO when one applies. The lookup in this chapter covers a regular AD DS user. Local SAM accounts, Microsoft Entra ID cloud-only accounts and special AD accounts have different rules.

<figure>
  <img src="{{ '/assets/diagrams/ad-fine-grained-password-policy-evidence-en.svg' | relative_url }}" alt="For this AD user, select directly assigned PSOs if any exist. Otherwise select eligible global security group PSOs. In the selected set, lowest precedence wins with a GUID tie-break. If neither set exists, check the domain default.">
  <figcaption>Determine the candidate set before comparing numeric precedence. An unsuccessful policy read leaves the outcome unknown.</figcaption>
</figure>

## 2. Compare candidates in the right order

| Evidence | What it tells you | Next check |
|---|---|---|
| One or more PSOs assigned directly | The direct candidates take priority over all group candidates. | Compare precedence only within the direct set. |
| No direct PSO, eligible group PSOs exist | Global security group assignments supply candidates. | Validate qualifying membership, including nested paths when relevant. |
| More than one candidate in the chosen set | The smallest `msDS-PasswordSettingsPrecedence` wins. For equal values, AD uses the lower `objectGUID` under its ordering. | Use the DC's computed result for ties and check whether the equality was intended. |
| Confirmed no applicable PSO for a regular domain user | Use the domain default. | Read the default from the user's domain and record the DC and time. |
| Failed read, inconsistent DC views, or incomplete membership history | The evidence is incomplete or incompatible. | Record which DC answered and when. Seek better coverage before deciding which policy applied. |

**Worked example.** In a fictional Help Desk domain group, PSO `HelpDesk` has precedence 20 and lockout threshold 8. An approved directly assigned PSO `Pilot` has precedence 300 and threshold 5. A read of `msDS-ResultantPSO` on DC-A returns `Pilot`. Its direct assignment explains the outcome even though 300 is greater than 20. The numbers here are synthetic. An approved rollback removes the direct assignment. After the change reaches DC-A, and assuming no other candidate, a new read returns `HelpDesk`. DC-B might still return `Pilot` during replication. Preserve the individual reads and their timestamps instead of merging the snapshots.

**Abuse and lookalikes.** Unauthorized policy edits can relax safeguards or cause widespread lockouts. A change to a direct assignment or to membership in a group that already has a policy can change a user's outcome with the PSO settings untouched. Authorized migrations and stale replicas can produce similar observations. A policy change alone establishes neither password compromise nor use of an account.

## 3. Collect current state and reconstruct the change

Use these **read-only** PowerShell commands from a Windows administrative host with the RSAT Active Directory module. Use an approved account permitted to read the relevant objects and attributes, reach a DC in the account's domain and substitute that DC's host name and the account's SID. Confirm the account and the DC belong to the intended domain before using the fallback branch. If an error occurs or attribute visibility is uncertain, stop and record that gap. Save the successful output with the DC, UTC collection time, domain, user SID and policy name or DN.

```powershell
$dc = 'dc01.example.test'
$domain = 'example.test'
# Set $userSid to the SID of the approved domain user before running.
$user = Get-ADUser -Identity $userSid -Server $dc -ErrorAction Stop -Properties 'msDS-ResultantPSO'
$pso = $user.'msDS-ResultantPSO'
if ($pso) {
    Get-ADFineGrainedPasswordPolicy -Identity $pso -Server $dc -ErrorAction Stop
} else {
    # Use this only after confirming visibility and the user's domain.
    Get-ADDefaultDomainPasswordPolicy -Identity $domain -Server $dc -ErrorAction Stop
}
```

1. **Preserve the inputs used to select the policy.** Record the winning PSO DN and object GUID, direct assignment links and the relevant group membership path. Keep precedence, applicable values and an approved baseline. Compare the complete settings, not only the PSO's name. The current query is a snapshot. For a past incident, compare any saved snapshots, DC logs and replication metadata. Originating change metadata can help place a change on the timeline, while the audit record supplies the recorded actor.
2. **Inspect the appropriate auditing coverage.** On DC Security logs, Event **5136** can document PSO attribute changes with Audit Directory Service Changes (Success) and a matching SACL auditing writes to the relevant attributes. Confirm the coverage in your deployment. Investigate `msDS-PasswordSettings` objects and attributes such as `msDS-PSOAppliesTo`, `msDS-PasswordSettingsPrecedence`, `msDS-MinimumPasswordLength` and `msDS-LockoutThreshold`. Preserve `ObjectGUID`, DN, subject SID, time, `AttributeLDAPDisplayName`, operation type, value and `OpCorrelationID`. Scope correlations by DC, object and attribute. A replacement often produces a deleted old value and an added new value, while a link can be only added or removed.
3. **Follow group changes separately.** On the relevant DCs, **4728** and **4729** can show additions and removals for security-enabled global groups with Audit Security Group Management (Success) enabled. Correlate group and member identities to the actual membership path and policy assignment. A group change alone does not establish that the PSO changed for every member. A missing event can reflect policy or SACL coverage, retention or forwarding gaps.
4. **Respond to the effective change.** Compare the observed change with its approval and identify affected accounts on the DCs that handled the operations. Preserve the original evidence before a reviewed correction. Verify current policy on the same DC and a second relevant DC after replication, then correlate any lockout or authentication evidence separately. Avoid resetting passwords or generating test failures solely to establish which policy is selected.

## 4. Offline exercise · Ten synthetic evidence snapshots

Download [review-pso.py]({{ '/assets/labs/ad-fine-grained-password-policy-evidence/review-pso.py' | relative_url }}){: download="review-pso.py"} to an approved training directory. It needs Python 3.8 or later and makes no directory or network requests. Each case already supplies eligible policy candidates from a single hypothetical snapshot and the normalized result of the DC read. For an equal-precedence case the script checks whether the observed winner is a finalist. It leaves AD's GUID ordering to the DC.

```sh
python3 review-pso.py
python3 review-pso.py --negative-control
```

| Cases | Expected reading |
|---|---|
| `default`, `lowest-group` | A verified empty result can select the domain default. Group-only candidates use the lowest number. |
| `direct-before-group`, `lowest-direct` | Direct assignments win over group assignments. Within the direct set, the lowest number wins. |
| `tie-observed`, `tie-unobserved` | A reported finalist can be checked. Without a DC result, the fixture cannot identify the winner. |
| `read-error` | Failed collection provides insufficient evidence. |
| `empty-with-candidates`, `unexpected-result`, `unexpected-policy-without-candidates` | An apparently successful result conflicts with its candidate snapshot. Recheck scope, timing and completeness. |

The first command prints ten outcomes and exits 0. The second deliberately expects the wrong result for `default`. It prints a mismatch and exits 1. If Python cannot run the exercise, check the download name, Python version and working directory. Both commands ran on cloud Linux with Python 3.12. The PowerShell and event procedures were checked against Microsoft documentation. No live AD DS domain or Windows event pipeline was exercised.

## 5. Check your understanding

1. **There is a direct PSO with precedence 300 and a group PSO with precedence 20. Which wins?** The direct PSO. Precedence is compared after selecting the direct or group candidate set.
2. **The PSO name stayed the same. Could effective lockout settings have changed?** Yes. A field on the same PSO may have changed. Compare the values and correlate the relevant audit event.
3. **The DC query timed out and you have only the domain default snapshot. What can you report?** Report the known default and the failed query separately. You lack evidence to claim which policy the user received.

Finish when you can explain the ten cases and record the user SID, DC and time, result, assignment path or default policy, and any evidence gaps in a short investigation note.

## Official references

Reviewed **2026-12-08**. The Open Specifications describe AD DS behavior, including the older Windows Server 2008 functional-level floor for constructing the attribute. Microsoft's current setup guide for Windows Server 2016–2025 lists Windows Server 2012 or later domain functional level as its prerequisite. The read-only cmdlet examples use the Windows Server 2025 documentation view.

- Microsoft, Open Specifications. [Resultant PSO selection, April 2025](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/ad735d45-ba6a-42fc-a41c-e91ced8e72d9) · [Password Settings Object schema](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adsc/1faec8c4-2d58-4b88-8af2-0022a0afe0a3)
- Microsoft Learn, Windows Server 2016–2025. [Fine-grained password policies](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/adac/fine-grained-password-policies)
- Microsoft Learn, ActiveDirectory module. [Get-ADUserResultantPasswordPolicy](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-aduserresultantpasswordpolicy?view=windowsserver2025-ps) · [Get-ADDefaultDomainPasswordPolicy](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-addefaultdomainpasswordpolicy?view=windowsserver2025-ps) · [Get-ADReplicationAttributeMetadata](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-adreplicationattributemetadata?view=windowsserver2025-ps)
- Microsoft Learn, audit event reference, originally documented in the Windows 10 auditing series. [Event 5136](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5136) · [Audit Security Group Management](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-security-group-management)
