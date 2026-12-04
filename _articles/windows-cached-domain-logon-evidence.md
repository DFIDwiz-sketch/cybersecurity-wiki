---
title: "Windows Cached Domain Logon · Investigate Type 11"
description: "Separate workstation access from domain validation and resource access. Correlate Security event 4624 type 11 with endpoint and account-state evidence."
category: active-directory
tags: [Windows Security, Active Directory, Windows Event Logs, Blue Team, DFIR]
level: Beginner
updated: "2026-12-05"
translation_url: /ko/wiki/windows-cached-domain-logon-evidence/
---

A domain account was disabled in the morning. Later, its name appears in a laptop's successful logon event. Before treating the two records as a failed offboarding control, establish what the laptop authenticated locally, what the domain controller recorded, and whether a protected resource accepted any later request.

[Previous · Windows Security logs]({{ '/wiki/windows-logs/' | relative_url }}) · [Next · Active Directory account lifecycle evidence]({{ '/wiki/ad-user-account-lifecycle-evidence/' | relative_url }})

## 1. Why a domain-joined device can admit a user offline

A **domain controller (DC)** authenticates domain users and records some changes to their Active Directory accounts. A **domain-joined workstation** can retain logon information from an earlier successful domain authentication, subject to its effective policy and the credential scenario. That information gives Windows a local way to verify a sign-in when an appropriate DC cannot be contacted. This is useful on mobile devices and during connectivity loss. The desktop session can be created even though the DC did not validate this logon. The cache is a verifier for local sign-in. Kerberos ticket caches, saved application credentials and a local SAM account are separate mechanisms.

The policy **Interactive logon: Number of previous logons to cache (in case domain controller is not available)** governs storage on the device. Microsoft's Windows 10/11 policy document describes a range from 0 through 50, with 0 disabling the cache, and reports an effective client default of 10. Read the effective policy for the device and the applicable credential type. The count represents capacity for cached user logon information. It is not a number of allowed offline attempts or a duration. The Microsoft Windows Client troubleshooting article, updated 2026-02-12, documents that a more recent domain sign-in can replace the oldest cached entry and that System channel LsaSrv 45058 can record that removal. Evaluate changes through the organization's policy process, including impact on mobile and offline users.

| Security 4624 logon type | What the record supports | What to look for next |
| --- | --- | --- |
| 2 · Interactive | An interactive logon on the recording host. | Identify a local versus domain account using target SID and domain. Establish the authentication path independently. |
| 3 · Network | A network logon to the recording host. | For resource access, check that server's share, application or object audit. Type 3 alone does not establish a specific file was read. |
| 7 / 13 · Unlock / CachedUnlock | An unlock-related category. | Review session history and the effective unlock policy. Keep it separate from a type 11 sign-in. |
| 10 / 12 · RemoteInteractive / CachedRemoteInteractive | Remote interactive logon context. Microsoft documents type 12 for internal auditing. | Check RDP and terminal session evidence. Avoid treating either code as type 11. |
| 11 · CachedInteractive | A successful local logon using locally cached domain logon information. The DC did not verify the credentials for that logon. | Identify the workstation and local session, then separately verify account state and any later remote access. |

<figure>
  <img src="{{ '/assets/diagrams/windows-cached-domain-logon-evidence.svg' | relative_url }}" width="354" height="282" alt="Earlier domain authentication leaves cached logon information. Compare the later endpoint type 11 event with domain account changes and resource server logs.">
  <figcaption>Use independent evidence for the workstation session, domain account state, and later resource access.</figcaption>
</figure>

## 2. Follow a normal example and an incident lead

**Fictional example.** A user signs in to a domain-connected training laptop on Monday. On Tuesday at 08:20 UTC, the user has no route to a DC. The laptop creates a session and logs Security 4624 with `LogonType=11`, `TargetUserSid=S-1-5-21-111-222-333-1104` and `TargetLogonId=0x27ac1`. It can open locally authorized data. There is no new DC validation associated with that particular sign-in. At 08:45 UTC the laptop reconnects and a file server records a separate type 3 for the same account. Check the server's own activity logs to find out whether a request reached a specific share or file.

**Different fictional case.** An approved offboarding ticket is followed by DC Security 4725 at 09:07 UTC. A laptop records `4624/11` for the same SID at 09:25 UTC. This chronology is compatible with a local cached sign-in after the recorded disable. It does not imply the directory accepted a fresh sign-in or that every DC had the same view at both timestamps. Look for a later re-enable, DC or replication coverage gaps, and separate resource use. An online reset or disable is not proof that a disconnected workstation already received or acted on the change.

## 3. Gather evidence from the right system

| Source and condition | Collect | Role in the investigation |
| --- | --- | --- |
| Endpoint Security, with success auditing for **Audit Logon** and the event still retained or forwarded | Original 4624 XML. Record computer, channel, provider, `EventRecordID`, UTC time, `LogonType`, `TargetUserSid`, `TargetDomainName` and `TargetLogonId`. | Identifies the session and account locally. Correlate logon ID only within the same computer and boot context. Use the new-logon fields for the signed-in user. |
| Endpoint System, if available and retained | LsaSrv 45058, machine, time, account named in the event, and original message. Retain effective policy and recent device-management or connectivity evidence. | A cache entry was removed in the documented eviction scenario. This event alone cannot explain every sign-in failure or describe all entries now present. |
| DC Security, with successful **Audit User Account Management** and collection from the relevant DCs | 4725 (disable) and 4722 (enable). Record `TargetSid`, subject identity, recording DC, timestamps and change ticket. | An administrative change for the recorded SID. Do not equate the target with the administrator in the subject fields. Check coverage and replication before inferring the complete directory timeline. |
| DC or other credential authority and destination server, with the applicable audit categories | DC 4768 where Kerberos authentication service auditing provides it, or 4776 where credential validation auditing provides it. Verify outcome. On the resource server, collect its own sign-in and resource records. | A 4768 describes a TGT request/result at a DC. A 4776 is NTLM validation at the authority and does not identify the destination server. Neither proves what an application or file server permitted. |

Read-only Windows PowerShell example for an authorized endpoint with permission to read Security and System. The XPath selects event ID and named XML data together. These examples return at most the newest 50 or 30 matching records. For an incident, use an explicit time-bounded export and preserve originals. Confirm the provider is LsaSrv for 45058 rather than accepting a match on its numeric ID from any provider.

```powershell
$query = "*[System[EventID=4624] and EventData[Data[@Name='LogonType']='11']]"
Get-WinEvent -LogName Security -FilterXPath $query -MaxEvents 50 |
    ForEach-Object { $_.ToXml() }

Get-WinEvent -FilterHashtable @{LogName='System'; Id=45058} -MaxEvents 30 |
    Select-Object TimeCreated, MachineName, ProviderName, Id, RecordId, Message
```

An empty query can mean no matching event, missing host coverage, retention loss, an audit policy gap, or lack of access. Compare native events and collector records before drawing conclusions. Use UTC event times, check clock skew if DC and endpoint observations are close, and retain the queried window and source machines. Compare account **SIDs**, not display names or shared logon ID values across hosts.

## 4. Triage and respond

- **Common benign context.** Laptops can use cached sign-in on disconnected networks, and repeated helpdesk or shared workstation sign-ins can churn a small cache. Compare device role, approved remote work, network/VPN telemetry and policy before treating these as anomalous.
- **Look for corroboration.** Prioritize type 11 on a device reported lost, after a matching 4725 during a sensitive offboarding, or for a privileged account on an unusual workstation. Require independent confirmation of host identity and account SID. Validate that the previous disable is the latest relevant observed change, and check for source or forwarding gaps.
- **Match containment to the evidence.** Coordinate with endpoint and identity owners. Preserve Security/System events and the device's last management check-in. Apply authorized device containment or recovery measures where warranted, and verify that the action actually reached the device. Check resource-side access and revoke or block it where required through the organization's response process. An offline device can be unable to receive management actions. Track delivery and verified outcome separately.
- **Protect local data and limit exposure.** Use managed device controls, disk encryption, and least privilege for roles that might use shared systems. Review the cache requirement and availability trade-off in a test device group before an organization-wide change. A cached-logon alert does not demonstrate that cached credentials were extracted.

## 5. Offline lab · Compare nine XML evidence cases

Download <a href="{{ '/assets/labs/windows-cached-domain-logon-evidence/review-cached-logons.py' | relative_url }}" download>review-cached-logons.py</a>. Run it in a directory you control with Python 3.9 or later. It uses only the standard library and parses **fictional, abbreviated XML**. It checks Event 4624 type 11, compares its `TargetUserSid` with DC `TargetSid`, and considers strictly earlier account changes from the fixture's known DC. It makes no network calls, reads no Windows caches, captures no credentials and changes no policy.

```bash
python3 review-cached-logons.py
```

| Fixture | Expected result |
| --- | --- |
| No related change, same name with different SID, disable later, or unverified administrative source | Cached logon with no earlier matched change in supplied records. |
| Earlier disable with matching SID | Cached logon after **observed disable**. |
| Both disable and a later enable before logon | Cached logon after **observed enable**. |
| No target SID | Cached logon identified, SID correlation unavailable. |
| Type 13 | Outside the type 11 scope. |
| Same recorded time for conflicting changes | Account-change order needs further review. |

Expect `9 checks passed`. Verify the file name and current directory if Python cannot open the file. If a changed fixture produces a surprising result, inspect whether the XML namespace loads, the target SID matches, the event's source is in the known DC list, and the event time is earlier than the logon. The checks ran with Python 3.12.16. Windows commands, live log generation and domain behavior were reviewed against documentation and were outside the execution test. Real investigations also need time bounds, source validation, clock checks and complete records.

## 6. Questions and completion

1. **Does type 11 mean a disconnected laptop had no network traffic?** It shows local verification without DC validation for that logon. Other network connections may have been active. Use network telemetry for connectivity.
2. **Do two account names matching prove the disabled account logged on?** Compare target SIDs and verify the DC and endpoint sources. Then look for re-enable, replication and collection gaps.
3. **Is a 45058 evidence of a successful logon for the user named in it?** In the documented example, it describes removal of that user's cache entry. Identify the separate successful or failed logon through Security and device evidence.
4. **Could the user read a particular SMB file after signing in?** The local logon does not answer that question. Correlate the target server's session, share and file-access evidence where the relevant audits were enabled.

**Completion.** Reproduce all nine classifications. Write a three-line timeline for the offboarding case with a workstation fact, an observed directory fact and a resource-access question. Name one source or time uncertainty to resolve before stating a wider impact.

## Official references

Reviewed 2026-12-05. Scope is classic AD domain logon on Windows, with legacy event-schema references and the current troubleshooting documentation read separately.

- Microsoft event definitions and collection prerequisites. [4624 and logon types](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624) · [Advanced audit policy configuration](https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration) · [4725](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4725) · [4722](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4722)
- Microsoft Windows Client and Windows Server troubleshooting articles, updated 2026-02-12, and Windows 10/11 policy documentation. [LsaSrv 45058](https://learn.microsoft.com/en-us/troubleshoot/windows-client/user-profiles-and-logon/cached-user-logon-fails-lsasrv-event-45058) · [Cached domain logon](https://learn.microsoft.com/en-us/troubleshoot/windows-server/user-profiles-and-logon/cached-domain-logon-information) · [Cache capacity policy](https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/interactive-logon-number-of-previous-logons-to-cache-in-case-domain-controller-is-not-available)
- DC and credential authority evidence, including the updated 4768 schema for supported Windows Server builds after the January 2025 security update. [4768](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4768) · [4776](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4776)
- Microsoft PowerShell 7.5 reference for Windows event retrieval and XPath. [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5)
