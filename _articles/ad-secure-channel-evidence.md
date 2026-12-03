---
title: "Active Directory Secure Channel · Investigate Netlogon Trust Failures"
description: "Distinguish DC discovery, machine trust and computer account changes with nine offline evidence cases."
category: active-directory
tags: [Active Directory, Netlogon, Domain Controller, Windows Logs, Blue Team, DFIR]
level: Beginner
updated: "2026-12-04"
translation_url: /ko/wiki/ad-secure-channel-evidence/
---

A domain-joined workstation reports that its trust relationship failed. Before rejoining it, identify the DC it tried to reach and find out whether discovery, connectivity or machine authentication failed. This extends [computer account and domain join evidence]({{ '/wiki/ad-computer-domain-join-evidence/' | relative_url }}) into the life of a device after it joins.

## 1. What the secure channel establishes

A **domain member** is a computer joined to a domain. A **domain controller (DC)** provides domain services. The member has an AD **computer account**, often displayed with a trailing dollar sign. The member and AD maintain the machine account password used by Netlogon to establish an authenticated **secure channel**. The channel supports domain operations. Keep this machine authentication separate from a user's sign-in and from that user's permissions on an application or share.

The member discovers a DC through domain locator mechanisms, which rely on working AD DNS and can select a controller according to site and availability. The member then contacts the DC and attempts Netlogon authentication. A failed discovery or connection can prevent reaching authentication at all. The device's existing AD object and a previous successful join establish historical facts. A current channel test answers a narrower question about this member, this path and this time.

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/ad-secure-channel-en.svg' | relative_url }}" width="360" height="336" alt="A domain member discovers a controller, reaches it, attempts machine authentication over Netlogon and records the channel test result.">
  <figcaption>Figure 1. Follow the member and the selected DC through all stages when interpreting a failure.</figcaption>
</figure>

## 2. Compare Windows evidence

| Observation | Where to look | What it supports and what to verify |
| --- | --- | --- |
| Netlogon 5719 | Affected member's System log | An attempt could not establish a domain session. Check the event text, discovery, network readiness and later outcomes |
| Netlogon 5722 | Reporting DC's System log | This DC reported a failed session setup associated with a named computer. Compare account state, status, whether access actually failed and whether the event coincided with normal account maintenance |
| Security 4742 | DC's Security log with successful Computer Account Management auditing | An audited computer account change. Read the target, subject and changed attributes. A password-last-set time supports timing and does not reveal the password |
| `Test-ComputerSecureChannel` | An authorized domain member | Reports the result of the present check. Record when and against which DC. Microsoft warns of false positive errors when using this cmdlet on a DC |

Netlogon System messages and Security account-management events come from different channels. A collector may subscribe to one and miss the other. Preserve the original XML and rendered message, because event text and status carry context that an ID alone cannot provide.

## 3. Normal operation and suspicious symptoms

**Fictional normal case.** A laptop starts before the network finishes initializing and reports a 5719. After network access returns, the same member passes a channel test with DC-01. Record both times. The later result establishes current operation, while the earlier event may reflect startup network readiness. Windows domain members normally initiate machine-password changes on their configured schedule. Microsoft documents 30 days as the default on Windows clients. A machine-password update can be legitimate.

**Fictional investigation.** A workstation fails repeated channel tests against reachable DCs and a DC records an unexpected change to the matching computer account. Investigate the actor and approved activity. Restore of an older VM image, a mistaken account reset, a duplicate device identity or inconsistent DC state can also explain the symptoms. Unauthorized account changes can disrupt trust and justify incident triage. One event, a nearby update or a failed test cannot identify motive or prove who made a change.

## 4. Collect and validate

1. Start on the affected member. Record host, domain, time, boot context, DNS resolver, site or VPN context, and the original event. Preserve event provider, channel, event ID, record number and message. Check whether DC discovery and the necessary service paths work from this member.
2. From an authorized, domain-joined **member**, run the following with Windows PowerShell using diagnostic access. Replace the example name with an approved DC. Capture stdout, errors and timestamps. The command is used here as a test only.

```powershell
Test-ComputerSecureChannel -Server 'dc01.example.test' -Verbose
```

3. Confirm the DC used and compare the same member and time window across relevant DCs if results differ. Preserve their original System and Security records. Join on the computer account identity, time and relevant DC. Where available, compare object identifiers and track any attribute version or origin with [AD replication evidence]({{ '/wiki/ad-replication-change-evidence/' | relative_url }}). A successful connection to one DC does not demonstrate every DC is consistent.
4. Before changes, preserve the evidence and compare approved computer account, restore and deployment activity. Route reachability issues to network and AD DNS owners. Treat unexpected account changes as potential incidents until corroborated. Use the organization's approved recovery process and verify a fresh channel test plus the original business symptom. Maintain timelines for both.

## 5. Offline practice

On an authorized system with Python 3.10 or later, download [ad_secure_channel_lab.py]({{ '/assets/labs/ad_secure_channel_lab.py' | relative_url }}) and run:

```bash
python3 ad_secure_channel_lab.py
```

The inputs are fictional and already normalized. In the lab, “reachable” is a supplied observation about the relevant DC path. Production teams need to verify the applicable discovery and service paths.

| Cases | Expected reading |
| --- | --- |
| Healthy member or earlier warning followed by success | Working channel at test time |
| Unreachable DC | Check discovery and connectivity |
| Reachable DC and channel failure, with or without a correlated change | Check account and trust evidence before remediation |
| DCs disagree, or one succeeds while another is unreachable | Compare DC state and paths |
| Warning with no probe, or no probe result | Insufficient channel evidence |

Expect `9 fictional cases passed`. Python 3.12.16 matched all nine. An assertion names the case and mismatched result. If the program cannot start, check the filename and interpreter version. Windows commands, event collection and multi-DC behavior were reviewed using Microsoft documentation.

## 6. Knowledge check

1. **Is a 5719 alone a machine-password mismatch?** It reports a failed domain session attempt. Check discovery, network timing and follow-up authentication.
2. **One DC test succeeded and another failed. Can the case close?** The success establishes one path. Compare both controllers and their respective paths and account states.
3. **Does a 4742 prove the computer account was attacked?** It identifies an audited change. Verify who initiated it, approved maintenance and downstream effects.

**Completion criteria.** Classify the nine scenarios. For a new case, separate the last DC discovery, machine authentication result and subsequent resource access. Identify which event or test would change your conclusion.

## Official references

Reviewed 2026-12-04. The current Microsoft troubleshooting article applies to supported Windows Server versions. The older 5722 knowledge-base article and Windows event schema explain the event context. The command example follows the Windows PowerShell 5.1 reference.

- [Microsoft Learn · Secure channel problems detected](https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/secure-channel-problems-detected) and [Netlogon 5722 context](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/event-id-5722-logged-on-domain-controller).
- [Microsoft Learn · Test-ComputerSecureChannel](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/test-computersecurechannel?view=powershell-5.1) and [machine account password age](https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/domain-member-maximum-machine-account-password-age).
- [Microsoft Learn · Security 4742](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4742).
- [Microsoft Learn · Verify DC Locator DNS SRV records](https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/verify-srv-dns-records-have-been-created).
