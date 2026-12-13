---
title: "Windows Firewall Rule Changes · Separate Local Rules from Group Policy"
description: "Read Security events 4946–4948 and 4954, trace effective rule sources, and verify the firewall decision separately."
category: blue-team
tags: [Windows, Windows Firewall, Group Policy, Windows Event Logs, Blue Team, DFIR]
level: Beginner
updated: "2026-12-13"
translation_url: /ko/wiki/windows-firewall-rule-change-evidence/
---

A workstation records Security event 4947, then 4954. The first names a firewall rule and the second mentions Group Policy. Which settings changed, who changed them, and did traffic become reachable? Each question needs its own evidence.

## 1. Understand the three views

A firewall **rule** describes matching conditions such as direction, protocol, addresses, ports and application. A matching rule can allow or block traffic. A **profile** (Domain, Private or Public) scopes settings to network conditions. A rule may cover several profiles. A profile listed in a change event describes the rule's scope in that event.

A **policy store** is a source of configuration. NetSecurity calls the persistent store on the local computer `PersistentStore`. `ActiveStore` is the computer's current resultant firewall policy from the stores that apply. A local rule may be recorded even though local merge settings prevent it from contributing to the effective policy on the relevant profile. Local Group Policy has distinct merge behavior in Microsoft's guidance. Identify the actual source instead of treating every setting configured on the endpoint as a PersistentStore rule.

A **WFP decision** is a separate observation from Windows Filtering Platform for matching traffic at a filtering layer. A successful rule change establishes an operation in the configuration path. Use relevant WFP telemetry and the application outcome to check the effect on traffic.

<figure>
  <img src="{{ '/assets/diagrams/windows-firewall-rule-change-en.svg' | relative_url }}" alt="Local change events 4946 through 4948 identify a rule. Event 4954 signals Group Policy application or refresh. Compare policy sources with ActiveStore, then look for a separate traffic decision." width="620" height="354">
  <figcaption>Correlate configuration events, current policy and traffic observations. A timestamp shared by two records alone leaves the relationship open.</figcaption>
</figure>

## 2. Read the event fields before comparing timelines

The following Security records use provider `Microsoft-Windows-Security-Auditing`. Microsoft documents them under **Audit MPSSVC Rule-Level Policy Change**. Collect successful audit events for this subcategory on the affected hosts through your approved audit policy and log pipeline.

| Record | Meaning in Microsoft's event reference | What to collect next |
| --- | --- | --- |
| 4946 | A rule was added locally. The documented event excludes additions through Group Policy. | Capture a snapshot of the rule's source, enabled state and matching conditions. |
| 4947 | A rule was modified locally. The documented event excludes modifications through Group Policy. | Compare before and after state. The XML fields identify the rule and profile scope and leave the setting-level delta open. |
| 4948 | A rule was deleted locally. The documented event excludes deletions through Group Policy. | Preserve the prior snapshot and determine whether another applicable rule covers the same traffic. |
| 4954 | Firewall Group Policy settings were applied or Group Policy refreshed. Microsoft's reference describes a refresh even when firewall settings were unchanged. | Compare client policy reports, actual GPO versions and relevant rule snapshots. The documented event XML has no rule data. |
| 5156 or 5157 | WFP allowed or blocked a connection under **Audit Filtering Platform Connection**, a separate subcategory. | Join with process identity, tuple and filter evidence. Check the application or service outcome. |

For 4946–4948, find named XML fields `RuleId`, `RuleName` and `ProfileChanged`. Preserve provider, source computer, UTC time, channel, event version and record ID with the raw XML. Group by host and rule identity. Display names can repeat and can change. Check how the logged identifier maps to the rule's `Name` and originating store on that host. The documented event XML lacks a Subject account or the modifying process. `System/Execution` describes event generation and should not be used to identify the editor.

## 3. Follow a normal change and an unexpected lookalike

The examples are **synthetic** and use UTC.

1. At 10:00 a workstation records 4946 for a local telemetry rule during approved installation. At 10:01 it records 4947. A before-and-after snapshot shows that the installer narrowed the rule's remote address scope. The 4947 message alone did not identify the field change.
2. At 10:02 a second rule appears with the same display name and another ID. At 10:03 a 4948 names the first ID. The second rule still exists. Treating the display name as the identity would make the history ambiguous.
3. At 10:04 the host records 4954. The client report and GPO revision stayed the same and the rule snapshots show no GPO change. The event supports processing activity in this example. It does not establish a changed firewall rule.
4. On another workstation an unapproved local rule might attempt to make an internal service reachable. An approved installer, a management agent and a manually created rule can all generate a similar local event. Check the expected change record, compare the rule's current conditions and trace its source. Review what the host actually allowed before escalating the incident.

A matching current allow rule still leaves other rules, profile state, service binding and the rest of the network path to check. Even if a later WFP decision is allowed, that record alone cannot prove a remote application completed a session. Use the [WFP connection investigation]({{ '/wiki/windows-wfp-connection-evidence/' | relative_url }}) for the traffic evidence.

## 4. Collect, detect and respond

On the approved Windows endpoint, use an account authorized to read the Security log, view the computer's Group Policy result and query NetSecurity. The first example bounds the time to the previous two hours for interactive triage. Use an explicit incident window when exporting evidence, and preserve the source UTC times before normalizing.

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    ProviderName = 'Microsoft-Windows-Security-Auditing'
    Id = 4946,4947,4948,4954
    StartTime = (Get-Date).AddHours(-2)
}
```

The following commands require the NetSecurity module. Run both snapshots before remediation when feasible, and record collection time. For a known rule, query its associated port, address, application and service filters. Port values are exposed through the associated port filter, so a rule-name-only inventory is insufficient to check exposure.

```powershell
Get-NetFirewallRule -PolicyStore PersistentStore
Get-NetFirewallRule -PolicyStore ActiveStore -TracePolicyStore
gpresult /scope computer /r
```

Inspect `Name`, `DisplayName`, `PolicyStoreSource`, `PolicyStoreSourceType`, `Enabled`, `Direction`, `Action` and `Profile` in the returned rule objects. The snapshots reflect collection time. Recover historical state from versioned GPO data, configuration backups or previous snapshots. Use [Group Policy application evidence]({{ '/wiki/gpo-application-evidence/' | relative_url }}) to compare the applicable GPO revision and client application. Installer or endpoint telemetry may provide the modifying process and user context when present. A nearby process or logon is a candidate to corroborate and does not establish causation.

Triage unexpected local additions, modifications and deletions by affected host, actual rule source and sensitive service scope. Investigate reduced protection only after comparing the before-and-after conditions and effective profile. Route a lone 4954 to policy context and check for a real configuration delta. If logs appear absent, separately check the endpoint's effective audit settings, source retention and forwarding subscription. Preserve the original XML and snapshots before applying approved remediation. Verify recovery with a fresh effective policy snapshot and a controlled connectivity check with relevant WFP and application evidence.

## 5. Authorized offline exercise

Save the <a href="{{ '/assets/labs/windows-firewall-rule-change-lab.py' | relative_url }}" download>Python lab file</a> and <a href="{{ '/assets/labs/windows-firewall-rule-change-fixture.xml' | relative_url }}" download>synthetic XML fixture</a> in the same folder. Run Python 3.11 or later. This exercise reads local teaching data and does not connect to a Windows host. The fixture uses a simple wrapper around namespaced event records. Its input is the accompanying XML fixture.

```sh
python3 windows-firewall-rule-change-lab.py
```

| Input in the fixture | Expected result |
| --- | --- |
| Same host, first ID, records delivered out of order | `added -> modified -> deleted` in the displayed history. |
| Same host, a second ID with the same display name | A separate `added` history. |
| A different host reporting the first ID | A separate `modified` history without inferring any missing earlier addition. |
| Two 4954 records with empty event data | Two policy signals, rule delta unknown. |
| A 4947 number under another provider/channel | One excluded record. |

The final line should report `PASS`. If it fails, check file names, the namespace URI and the event provider/channel. For an extra control, remove a rule ID from a copy of the fixture and run the script in that folder with the original filename. It should fail with the affected host and event ID instead of joining by display name. Python 3.12 was used to verify the fixture and the missing-ID control. The Windows commands and event references were reviewed against Microsoft documentation. The exercise used offline XML.

## 6. Check your reasoning

- **Does 4947 tell you the application opened an inbound port?** It reports a rule modification. Compare snapshots and associated filters, then check the actual profile and traffic decision.
- **Can two 4954 records prove two GPO changes?** They establish two policy-processing signals. Compare GPO and client records to find any delta.
- **How do you determine who changed a rule?** Keep the host, rule ID, time and source. Match those to change management, installer or endpoint evidence. Keep the actor unconfirmed until records link that actor to the operation.

Finish by producing the lab's three histories and a short assessment that separates what the audit record establishes, what the effective snapshot shows, and what traffic evidence supports.

## Official references

Reviewed 2026-12-13. The individual event schemas below are Microsoft Windows 10 references last updated in 2021. For current collection, use the Windows Firewall and NetSecurity documentation and validate generation and forwarding on the Windows builds you support.

- Microsoft Learn [Audit MPSSVC Rule-Level Policy Change](https://learn.microsoft.com/windows/security/threat-protection/auditing/audit-mpssvc-rule-level-policy-change), [4946](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4946), [4947](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4947), [4948](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4948) and [4954](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4954).
- Microsoft Learn [Windows Firewall rules and policy merge](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/rules), [Get-NetFirewallRule](https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallrule?view=windowsserver2025-ps), [Get-NetFirewallPortFilter](https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallportfilter?view=windowsserver2025-ps), and [gpresult](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/gpresult).
- Microsoft Learn [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-5.1) and [Audit Filtering Platform Connection](https://learn.microsoft.com/windows/security/threat-protection/auditing/audit-filtering-platform-connection).
