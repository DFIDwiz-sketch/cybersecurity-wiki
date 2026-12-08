---
title: "Windows Lock and Unlock · Read Events 4800–4803"
description: "Distinguish desktop locks, unlocks and screen saver activity, then pair Windows Security records without crossing boots or sessions."
category: dfir
tags: [Windows, Windows Security, Event Logs, Blue Team, DFIR]
level: Beginner
updated: "2026-12-09"
translation_url: /ko/wiki/windows-lock-unlock-evidence/
---

A workstation recorded a screen saver event five minutes before an inventory job accessed a local file. Was the display locked at the time? A screen saver record alone cannot answer that question. This chapter follows the desktop state using Security events 4800 through 4803 and shows how to compare those records with evidence of actual activity.

**Learning path** · [Windows Security events]({{ '/wiki/windows-logs/' | relative_url }}) → Lock and unlock evidence → [RDP session evidence]({{ '/wiki/rdp-session-evidence/' | relative_url }}) · [Windows log gaps]({{ '/wiki/windows-log-continuity/' | relative_url }})

## 1. Separate authentication, session and display state

A Windows **logon session** is the security context created for an authenticated identity. Its **Logon ID** is local to the computer and boot period. A desktop or Remote Desktop Services **Session ID** identifies the Windows session containing interactive work. The two identifiers have different purposes. One account can have multiple logons or desktop sessions.

A **lock** requires authentication to return to the protected desktop, while work in that session can continue. A **screen saver** is a separate feature with its own start and dismissal events. Depending on policy, it can be associated with locking. An **unlock** marks a return to an accessible desktop, while a **logoff** ends a logon session. An **RDP disconnect** detaches the client from a session, which can remain available for reconnection.

| Security event | Meaning | Important boundary |
| --- | --- | --- |
| **4800** | Workstation locked | Does not establish whether a person initiated it or a policy triggered it |
| **4801** | Workstation unlocked | Does not identify the human at the keyboard, exact credential method or work performed afterward |
| **4802 / 4803** | Screen saver invoked / dismissed | Screen saver state alone cannot establish a protected lock interval |
| **4624** | Successful logon audit. Type 2 is Interactive, type 7 is Unlock, type 10 is RemoteInteractive | Read the type and event scope before counting a new desktop sign-in |
| **4647 / 4634** | Account initiated logoff / logon session ended | Separate the initiation record from the termination record |
| **4779 / 4778** | Window Station session disconnected / reconnected | Can provide RDP context and also occurs in other scenarios. Disconnect does not establish logoff |

<figure>
  <img src="{{ '/assets/diagrams/windows-lock-unlock-en.svg' | relative_url }}" width="440" height="360" alt="Event 4800 changes an accessible desktop to locked. Event 4801 returns it to accessible. Screen saver events run on a separate track, and event 4634 records logon-session end.">
  <figcaption>Track lock and unlock within the session lifetime. Track the screen saver separately and confirm session termination from its own evidence.</figcaption>
</figure>

## 2. Reconstruct a normal work interval

Here is a synthetic timeline. A workstation called `desk-a.example` stayed on the same boot. A test user already had an interactive logon. At **02:15 UTC**, 4800 recorded `TargetLogonId=0xA41` and `SessionId=3`. At **02:20**, 4801 recorded `0x0a41` and `3` with the same security identifier (SID). Those two hexadecimal strings denote the same value. The observed lock-to-unlock interval is **five minutes**. An inventory process read a file at 02:18. Background work can continue during a lock and the inventory job has separate execution records.

For 4800 through 4803, keep the XML fields `TargetUserSid`, `TargetUserName`, `TargetDomainName`, `TargetLogonId`, and `SessionId` where present. Use the source `System.Computer` and event-generation UTC time. Resolve host identity and boot boundaries from reliable source or endpoint records. An available 4608 is a startup clue from Security audit initialization. Treat it as one clue and corroborate boot history if collection is incomplete. Never use the collector server name as the workstation name. Preserve the original hexadecimal text alongside a normalized comparison value.

| Observation | Defensible reading |
| --- | --- |
| Matching 4800 and 4801 on the same host, boot, SID, Logon ID and Session ID | A pair supports an observed lock interval when intermediate records and clocks are consistent |
| 4802 and 4803 without lock records | A screen saver interval was observed. Check effective policy and lock audit coverage separately |
| 4800 with no matching 4801 in the collected window | An unlock was not observed in that window. Check later records, logoff, restart, and collection before extending the interval |
| More than one plausible pairing, a reused ID across boots, or missing scope | Preserve the individual observations and withhold duration until the ambiguity is resolved |
| Process activity during the interval | Check its process identity, token context, session and parent. The times alone do not establish hands-on use |

A lock boundary is more precise than an inference from a screen going dark. Even with a clean pair, it measures the interval between recorded state changes. It does not give an attendance duration or identify the person who unlocked the desktop.

## 3. Collect, detect and respond

1. **Verify effective settings on the source.** Events 4800 through 4803 belong to **Audit Other Logon/Logoff Events**. Enable and verify **Success** auditing through the approved policy process before expecting them. For related events, verify the applicable subcategories separately, including Audit Logon for 4624 and Audit Logoff for 4634 and 4647. Preserve policy and device time context, retention and forwarding coverage. The inactivity limit controls when the desktop should lock. Microsoft also documents that with this policy configured, screen saver activation or a display turning off under power settings can lock the device. Verify those settings rather than assuming 4800 identifies the trigger. The audit policy controls whether the action is recorded.
2. **Collect the actual sequence.** Preserve original XML or EVTX with host, channel, provider, event record ID and UTC timestamp. Keep source and collector arrival times separate. Establish the host and boot before pairing. Check account SID and both IDs. Review event order, clock changes, possible duplicates from the same source record, and gaps before calculating time. A 4801 without its earlier 4800 can reflect the selected time window or a collection gap.
3. **Investigate changes and suspicious activity.** A workstation left accessible or used under a valid account can expose already authorized resources. For a workstation with an after-hours unlock outside approved work, compare normal usage, remote support tickets, process creation and resource access. For lock-policy verification, use an approved device with known idle behavior and compare source events against the effective inactivity settings. Intentional or accidental changes can both change the result. One lock or unlock event is insufficient for attribution.
4. **Respond using independent evidence.** Involve the workstation and identity owners if an unexpected unlock coincides with confirmed unauthorized actions. Preserve relevant logs before they roll over, establish affected resources and follow your incident handling procedure. For a visibility fault, check the source before changing forwarding and validate the repaired path using a known, authorized lock/unlock cycle.

On an authorized Windows workstation with read access to the local Security log, this read-only PowerShell example retrieves recent audit records and displays their XML. It requires the relevant events to have been generated and retained. A query that returns nothing or a permission error needs investigation. The command was reviewed against Microsoft documentation and was not run on Windows for this chapter.

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    ProviderName = 'Microsoft-Windows-Security-Auditing'
    Id = 4800, 4801, 4802, 4803
    StartTime = (Get-Date).AddHours(-2)
} | ForEach-Object { $_.ToXml() }
```

## 4. Practice with synthetic XML

On your own or explicitly approved system, download <a href="{{ '/assets/labs/windows-lock-evidence.py' | relative_url }}" download>windows-lock-evidence.py</a> and run it with Python 3.8 or later. It parses embedded XML examples, with synthetic boot labels supplied separately. It does not read a real Security log, modify audit policy or change workstation state.

```bash
python3 --version
python3 windows-lock-evidence.py
```

| Controls | Expected result |
| --- | --- |
| `same session` | **300 seconds**, despite differences in hostname case and hex formatting |
| `screen saver only` | No lock/unlock pair |
| Different host, boot, logon, session or SID and missing boot or session data | Refuse the pairing and keep the scope incomplete or mismatched |
| `reversed time` | Check event order and timestamp precision before calculating |

All ten synthetic controls passed under cloud Python 3.12.16. Live Windows event generation and settings were reviewed against Microsoft’s documentation. If the script cannot open, verify the current directory and filename. If an edited fixture does not match, inspect the boot label and the XML names for the two IDs. The lab checks supplied pairs and does not assign new boots or build a complete session timeline.

## 5. Check your reasoning

1. **A screen saver starts and stops with no 4800 or 4801. Was the desktop locked?** The screen saver interval is supported. Establish the lock using additional state evidence and effective policy.
2. **Can the same Logon ID on the same workstation link records after a restart?** Start a new comparison scope at the boot boundary. The numbers can be reused.
3. **A process created a file during a measured lock interval. Does that disprove the lock?** No. A lock limits interactive access. Verify the process, identity and session to explain the action.
4. **Does a 4801 with a user SID identify who physically used the keyboard?** It associates an account with an unlock event. Physical attribution requires independent corroboration.

Complete the chapter by pairing the example 4800 and 4801 by host, boot, SID and both IDs, calculating the interval, and naming one source that would explain the file operation.

## Official references

Reviewed 2026-12-09. Microsoft’s legacy Windows event pages provide event XML examples and field descriptions. The advanced audit policy guidance covers Windows Server 2016 through 2025 and was updated 2025-05-29. Check applicable versions and the endpoint’s effective configuration.

- Lock, unlock and screen saver event XML. [4800](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4800) · [4801](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4801) · [4802](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4802) · [4803](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4803)
- Current advanced audit policy description and logon types. [Advanced Audit Policy Configuration](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration) · [4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- Logon ID scope and startup clue. [4634](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4634) · [4608](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4608)
- Policy behavior and read-only query syntax. [Machine inactivity limit](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/interactive-logon-machine-inactivity-limit) · [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent)
