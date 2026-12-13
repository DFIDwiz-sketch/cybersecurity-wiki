---
title: "Windows User Rights Assignment · Read Events 4704 and 4705"
description: "Distinguish assigned privileges, token state and actual use with Windows evidence and a synthetic XML lab."
category: blue-team
tags: [Windows Security, User Rights Assignment, Group Policy, Audit Logs, Blue Team, DFIR]
level: Beginner
updated: "2026-12-14"
translation_url: /ko/wiki/windows-user-rights-assignment-evidence/
---

A server records that an account was assigned `SeBackupPrivilege`. Did it already have that privilege through a group? Did a new token receive it? Was it used to access anything? These are separate questions. This chapter connects each to a source of evidence.

Start with [Windows Security event analysis]({{ '/wiki/windows-logs/' | relative_url }}). Use [Group Policy application evidence]({{ '/wiki/gpo-application-evidence/' | relative_url }}) for policy origin and [Windows token privilege adjustments]({{ '/wiki/windows-token-adjustment-evidence/' | relative_url }}) for changes inside an existing token.

## 1. Separate the policy, token and action

Windows **User Rights Assignment** includes privileges for particular system tasks and logon rights controlling methods of signing in. A **SID** identifies a Windows account or group. Policy can name either as its principal. An **access token** records an account SID, group SIDs and privileges for a security context. Applications use process or thread tokens when requesting operations subject to a privilege or access check.

Assigning a privilege to a backup group changes policy. Group membership and how the account logs on affect the context subsequently created. A token may contain a privilege without enabling it. When you inspect a token, identify the specific process or session. A service can be running under a token different from the analyst's shell even when both use the same named account.

| Evidence | What it records | What to check next |
| --- | --- | --- |
| Security `4704` or `4705` under Audit Authorization Policy Change success | Assignment or removal for `TargetSid`. The local Security audit's `PrivilegeList` can name multiple privileges. | Verify host, time, actor, recipient and effective policy. |
| Security `4717` or `4718` under Audit Authentication Policy Change | A system access grant or removal. Consult the relevant logon right and effective policy. | Match the affected logon method. Microsoft's 4704 and 4705 definitions exclude logon rights. |
| Security `4624` and `4672` when applicable success auditing records them | A successful logon and selected sensitive privileges assigned to a fresh logon. | Compare the recipient SID and same-host, same-boot logon ID. 4672 covers selected privileges. |
| `whoami /priv` or Security `4703` where collected | The caller's current privilege list or privilege adjustment in a token. | Verify the target process and context before comparing with assignments. |
| Security `4673` or `4674` when applicable privilege-use auditing records them | A call to a privileged service or attempted operation on a privileged object. | Review operation scope, outcome and corresponding application or object logs. These events do not inventory every accessed file. |

<figure>
  <img src="{{ '/assets/diagrams/windows-user-rights-assignment-evidence-en.svg' | relative_url }}" alt="An audit event records privilege assignment or removal for a target SID. Separate logon and token evidence establishes the current security context. A resource operation and its outcome require downstream evidence." width="640" height="396">
  <figcaption>Follow the policy assignment, security context and operation as three separately observed stages.</figcaption>
</figure>

## 2. Follow a normal assignment and removal

All names, times and SIDs below are synthetic. At 09:00 UTC an approved policy refresh on `fs-lab` produces Security 4704 with `TargetSid=S-1-5-21-100-200-300-1200` and `PrivilegeList=SeBackupPrivilege`. The target SID resolves to the designated backup group. The subject identifies the local context performing the assignment. SYSTEM is consistent with automated policy application. Identify a human editor through the GPO version and appropriate administrative and audit history.

At 09:05 UTC, after an approved service restart, the service account has a new logon. A token snapshot for that workload records the backup group and the privilege. At 12:00 UTC, 4705 records removal from the group. A later merged-policy export shows this SID absent from the line for the privilege. Microsoft documents next-logon effectiveness for changes to `SeBackupPrivilege` assignment. Check fresh and previously running security contexts separately, and consider alternate grants through other groups.

| Observation | Defensible interpretation |
| --- | --- |
| Host 4704 and a directory GPO edit | The GPO edit describes intent. Verify that its version reached the host and compare the effective setting. |
| 4705 and an older process still listing the privilege | One policy assignment was removed. Check the process's token creation context and other valid grants. |
| Group membership changes but no 4704 appears | A privilege already assigned to that group can affect later tokens through membership without rewriting the right's policy entry. |
| 4704 and an unexpected resource access | Correlate actor, recipient, host, context and observed operation. Assignment alone does not establish privilege use. |

Raw XML uses `SubjectUserSid` for the acting context, `SubjectLogonId` for its logon, `TargetSid` for the policy recipient and `PrivilegeList` for the privilege names. Correlate the actor to 4624's target logon ID only within the same host and boot. Keep the recipient SID separate and preserve it even when name resolution fails.

## 3. Collect, detect and respond

1. **Verify source coverage.** Check effective Authorization Policy Change success auditing on the emitting computer. Preserve host identity, boot period, Security channel coverage, forwarding delays and raw XML. Check that the collector preserves the full `PrivilegeList` and distinguishes subject from target.
2. **Identify effective policy.** Compare known baseline, local assignment and applied GPO/version. Microsoft's `secedit /export` supports `/mergedpolicy` with `/areas user_rights` to export local and domain user-rights security settings on supported Windows. It writes an output file, so use an approved location. It provides a policy snapshot, not historic configuration or a list of existing process tokens.
3. **Investigate unexpected changes.** Prioritize unapproved grants to unfamiliar SIDs, changes on sensitive systems and drift from the baseline. A backup privilege can expand access for some operations. Compare workload purpose and actual activity. An authorized backup change, policy refresh or group membership update can explain an observation. Preserve the change record and corroborate suspected misuse with process and resource telemetry.
4. **Confirm recovery in the right contexts.** Preserve audit and policy before making authorized changes. Verify the effective state, alternate group assignments and an appropriate fresh workload token. Assess already running contexts separately. Record which checks were available and the earliest verified recovery time.

The Windows PowerShell example reads two hours of local Security events and returns raw XML. It requires permission to read the Security channel and the corresponding audit configuration. For evidence collection select the incident interval. The paired command displays privileges in the current caller's context only.

~~~powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4704, 4705
    StartTime = (Get-Date).AddHours(-2)
} | ForEach-Object { $_.ToXml() }

whoami /priv
~~~

## 4. Offline defense validation

Download the [Python lab file]({{ '/assets/downloads/windows-user-rights-assignment-lab.py' | relative_url }}) and run it with Python 3.10 or later in a directory you control. It reads fictional Windows XML, separates actor and target SIDs and classifies policy or token evidence. It needs no Windows installation and does not change any policy.

~~~sh
python3 windows-user-rights-assignment-lab.py
~~~

Expect `10/10 cases passed`. Cases include multi-privilege assignment, removal, a different privilege, a missing target SID, actor and recipient mismatch, wrong host, separately audited logon rights, new token evidence, runtime adjustment and a different provider. If an edited case fails, check the namespace, provider, host, field names and each complete privilege item in the list. The lab uses explicit synthetic host and target context. It does not evaluate group inheritance, GPO precedence or real tokens.

**Verification scope.** The Python cases ran on synthetic XML. Commands and Windows event semantics were verified against Microsoft documentation. No policy write, live Windows audit query or real workload token inspection was executed.

## 5. Review and completion

1. **Which SID received the privilege?** Read `TargetSid`. The subject SID is the acting context.
2. **No 4704 appears after a logon-right change. What would you check?** Follow Authentication Policy Change auditing and effective policy. The 4704 definition excludes logon rights.
3. **Does a 4705 close the case?** Confirm the intended policy state, other possible group assignment paths and the relevant fresh or remaining tokens. Use independent evidence for earlier operations.
4. **Why might the investigator's terminal show different privileges than the service?** The two security contexts can be backed by different logons and tokens, even for the same named account.

Finish by reproducing the ten cases and writing a finding with the acting SID, target SID, privilege, policy source and the last independently verified stage of the action.

## Official references

Reviewed 2026-12-14. Microsoft lists event version 0 for 4704 and 4705. Check the deployed audit coverage and schema. The command documentation includes Windows Server 2025 for `secedit` and `whoami`.

- Event fields and audit subcategories. [Event 4704](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4704) · [Event 4705](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4705) · [Advanced Audit Policy Configuration](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration)
- Token context and subsequent logon. [Access tokens](https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens) · [Event 4672](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4672) · [Back up files and directories](https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/back-up-files-and-directories)
- Collection commands. [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5) · [whoami](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/whoami) · [secedit export](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/secedit-export)

Next, follow enabled and disabled states in [Windows token privilege adjustments]({{ '/wiki/windows-token-adjustment-evidence/' | relative_url }}).
