---
title: "Group Policy Loopback · Prove Which User Policy Won"
description: "Distinguish Normal, Merge and Replace on shared Windows computers, and reconcile client evidence with eight offline controls."
category: active-directory
tags: [Active Directory, Group Policy, GPO, Loopback Processing, Windows Logs, Blue Team, DFIR]
level: Beginner
updated: "2026-12-03"
translation_url: /ko/wiki/gpo-loopback-evidence/
---

The same employee sees the staff interface on a personal workstation and a training-room interface on a shared PC. The user account did not move. The workstation may be using **Group Policy loopback processing**, which changes where Windows looks for user policy on a particular computer. To explain a difference, establish the effective mode, the eligible GPOs, and the client-side result for the same user and computer.

## 1. Separate the setting, its source and its target

A **Group Policy Object (GPO)** can contain a Computer Configuration section and a User Configuration section. A **link** places a GPO in scope at a site, domain or organizational unit (OU). An OU is an Active Directory container through which administrators organize policy scope. For any policy, a link is a candidate. Inheritance, link state and order, GPO section status, security permissions and WMI filtering influence the result.

The loopback mode is itself a **computer policy**. In Group Policy Management, its setting is **Configure user Group Policy loopback processing mode**, under Computer Configuration → Policies → Administrative Templates → System → Group Policy. Once effective for a domain-joined computer, it changes the source list for **user** settings. Even when the computer's location supplies a user setting, it is applied to the session's user. For the directory and SYSVOL halves of a GPO, start with [Group Policy application evidence]({{ '/wiki/gpo-application-evidence/' | relative_url }}).

| Mode | Source of eligible user settings | Meaning for a user setting that conflicts |
| --- | --- | --- |
| Normal | GPOs selected through the user's policy scope | The ordinary user list and the setting's processing rules determine the result. |
| Merge | Normal user list, followed by the eligible user settings from GPOs selected through the computer's scope | A conflicting eligible setting from the computer-derived list takes precedence. |
| Replace | The eligible user settings from GPOs selected through the computer's scope | The normal user list is omitted for this user policy processing. |

This table describes the source lists for domain users and computers in one AD forest. It starts after eligibility and precedence within each list have been worked out. An absent setting in the computer list means no declaration from that list. On a real client, other mechanisms, prior preference state and client-side extension behavior can still affect what the user sees.

## 2. Follow an expected training-room logon

In a fictional domain, `Staff-Baseline` is in the staff user's normal scope. Its two illustrative user settings are the label `Staff session` and a help tip marked `On`. `Room-Baseline` is in the training computer's scope. Its User Configuration declares the label `Training room` and leaves the tip unspecified. Assume the relevant sections and filtering permit these GPOs, and a computer policy on the training PC has already made the loopback mode effective.

1. On a normal desktop, the user list yields `Staff session` and the help tip.
2. On the training PC in **Merge**, the computer-derived user setting wins for the label. The staff tip remains in the resulting list because the room baseline does not declare it.
3. On the training PC in **Replace**, the room list yields `Training room`. The staff list contributes no tip from that source. Confirm the live tip state separately if the setting can persist or be provided elsewhere.

<figure>
  <img src="{{ '/assets/diagrams/gpo-loopback-en.svg' | relative_url }}" alt="Normal uses the user-derived list. Merge processes the user list and then the computer-derived user settings. Replace uses only the computer-derived user settings. All three paths produce settings for the user.">
  <figcaption>Compare the source of User Configuration in each mode. The computer policy that selects the mode is evaluated separately.</figcaption>
</figure>

## 3. Collect and reconcile a single processing instance

| Evidence location | What to retain | What it establishes |
| --- | --- | --- |
| Affected Windows client | User and computer identities, UTC collection and logon times, both RSoP scopes, Group Policy Operational events with the relevant ActivityID | Effective computer mode and the recorded user processing. Match the correct user session and pass. |
| AD/GPMC and SYSVOL | Both object locations, GPO GUIDs, links, section status, filters, delegation and GPC/GPT versions on the relevant DC | Why each GPO was a candidate or filtered, and which version was available at the observation point. |
| Setting or component | Approved read-only observation of final setting, source attribution or extension output where available | Whether Windows and the application actually used the resulting setting. |

**RSoP** is Resultant Set of Policy, a report of recorded policy results. On the affected computer, use the relevant signed-in user context for the user report. For the computer report or another user's data, use authorized administrative access where required. Run the following in Windows PowerShell on a supported domain-joined Windows system. Preserve the outputs instead of triggering a policy refresh before collection.

```powershell
gpresult /scope user /r
gpresult /scope computer /r
gpresult /h "$env:TEMP\gpo-loopback.html"
$log = 'Microsoft-Windows-GroupPolicy/Operational'
Get-WinEvent -ListLog $log | Select-Object LogName, IsEnabled, RecordCount
```

Use a new report filename when one already exists. The HTML report can contain internal usernames and policy details. Preserve it in approved storage. In the Operational log, take the relevant `System/Correlation/@ActivityID` from an event's XML and collect other events on that client with the same ID. Computer and user policy processing and later refreshes can have separate IDs. Record the event channel, time, record ID and client alongside the correlation ID. Use the start, processing and end events plus warnings and errors. If the log is disabled, expired or inaccessible, record the gap. An RSoP report collected after another refresh cannot stand in for the prior pass.

Check computer **Read** access and applicable **Apply Group Policy** rights separately. Since the June 2016 MS16-072 change, supported Windows retrieves user policy in the computer's security context. That retrieval context does not turn user settings into computer settings. In particular, Microsoft cautions against using denial of computer rights on the loopback-policy GPO as a way to filter which user settings loopback applies. Check the actual result and documented configuration instead of inferring a missing setting from a single permission.

## 4. Triage unexpected scope

An unexpected OU move, link change, mode change or edited user section can change what users see on a whole class of shared PCs. This can be caused by an approved rollout or unauthorized tampering. In Replace, a control that was declared only by the ordinary user list can lose that source on the affected computer. In Merge, a conflicting setting can take precedence without any edit to the user's normal GPO. Neither outcome establishes a bypass or compromise by itself.

Compare the same approved test user on a known-good workstation and the affected computer. Keep user identity, time and policy revision comparable. Check the current and historical computer/user object locations, mode, eligible lists, one named DC's versions, and relevant change tickets. Corroborate an unexpected source with the directory or SYSVOL audit trail where enabled and with application results. Respond through the domain change or incident process, preserving links, versions and client reports before restoring the approved policy. Validate the restored user and computer policy on a scoped pair and record any missing historical coverage.

## 5. Run eight offline controls

Download [gpo_loopback_lab.py]({{ '/assets/labs/gpo_loopback_lab.py' | relative_url }}) and run on a system you own or may use. Python 3 is the only dependency. The two lists consist of synthetic, already evaluated eligible GPOs ordered from lower to higher precedence. The settings are fictional scalar values. No Windows policy is created or changed.

```sh
python3 gpo_loopback_lab.py
```

| Cases | Expected result |
| --- | --- |
| G01–G03 | Predict Normal, Merge and Replace for the label and help tip before running. |
| G04–G05 | An observed empty computer-derived list leaves only the normal list in Merge and leaves no declarations in Replace. |
| G06 | A later eligible computer-derived declaration wins and names its GPO. |
| G07–G08 | A missing list or an unknown mode leaves insufficient evidence for a prediction. |

Expect `8 controls passed.` If a modified sample fails, verify the effective mode, distinguish `None` (missing evidence) from `[]` (an observed empty list), and check the order supplied within each list. The synthetic controls ran on Linux with Python 3.12.16. Windows commands and behavior were reviewed against Microsoft documentation. The exercise does not compute link eligibility, model client-side extensions or verify a domain-joined client.

## 6. Check your understanding

1. **Why can the same staff user see different settings?** The computer's effective mode may select user settings through a different scope. Compare that mode and the same user's recorded policy on both computers.
2. **In Merge, does the computer list replace everything from the user?** No. An eligible conflict from that list takes precedence. A non-conflicting user declaration can remain.
3. **Does no computer-derived data in an export prove the eligible list was empty?** No. Check collection and the client instance. A missing source and an observed empty list support different conclusions.

Complete the chapter when you can predict all eight controls, explain both lists' roles, and identify one source record and one client result that would support your conclusion for a real setting.

## Official references

Reviewed on 2026-12-03. Guidance describes supported Windows environments unless indicated. Confirm the deployed Windows build and the client-side extension relevant to the setting.

- Microsoft Learn. [Group Policy processing for Windows](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-processing) and [loopback processing, KB 231287](https://learn.microsoft.com/en-us/troubleshoot/windows-server/group-policy/loopback-processing-of-group-policy).
- Microsoft Open Specifications. [MS-GPOL policy source mode](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpol/b5141776-8bf0-4cba-b3b9-0355b5983ab8) and [policy application](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpol/595ec4ac-95eb-4d56-bec6-aed0e47fb202).
- Microsoft Learn. [Computer read permissions and the June 2016 behavior change](https://learn.microsoft.com/en-us/troubleshoot/windows-server/group-policy/cannot-apply-user-gpo-when-computer-objects-dont-have-read-permissions).
- Microsoft Learn. [Group Policy troubleshooting and ActivityID](https://learn.microsoft.com/en-us/troubleshoot/windows-server/group-policy/applying-group-policy-troubleshooting-guidance) · [gpresult](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/gpresult) · [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent).

Previous · [Group Policy application evidence]({{ '/wiki/gpo-application-evidence/' | relative_url }})  
Next · [Trace AD replication and attribute changes]({{ '/wiki/ad-replication-change-evidence/' | relative_url }})
