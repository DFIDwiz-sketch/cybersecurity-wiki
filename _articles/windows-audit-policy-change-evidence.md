---
title: "Windows Event 4719 · Audit Policy Changes and Coverage"
description: "Read a system audit policy delta, distinguish missing source events from collection gaps, and verify recovery with seven offline cases."
category: dfir
tags: [Windows, Event Logs, Audit Policy, Group Policy, Blue Team, DFIR]
level: Intermediate
updated: "2026-12-03"
translation_url: /ko/wiki/windows-audit-policy-change-evidence/
---

An incident review finds that new process events stopped arriving from one workstation. A 4719 record appeared just before the gap. First determine which audit setting changed. Then check the source and collector separately. This chapter expands the policy-change branch of [Windows Security log gaps]({{ '/wiki/windows-log-continuity/' | relative_url }}).

## 1. Policy intent, effective settings and observed events

A **category** groups audit settings. A **subcategory** is more specific. For example, **Detailed Tracking** includes **Process Creation**. Success and Failure are separate audit settings. Each subcategory defines the activity and outcomes it can report. In Process Creation, the success audit event 4688 reports that a process was created.

A **baseline** is the expected setting for a host role. A Group Policy object (GPO) or local policy expresses intended settings. A current system audit policy query shows the resulting system settings on that host at query time. Keep the expected configuration, effective snapshot and actual source records as separate evidence. Consider applicable per-user policy and any additional event-specific requirements where relevant.

Legacy category settings and advanced subcategory settings can coexist in configuration. Microsoft documents a security option that gives advanced subcategories precedence over legacy categories. Check the host's effective configuration and applicable policy rather than inferring settings from a GPO editor screenshot.

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/windows-audit-policy-change-en.svg' | relative_url }}" width="360" height="320" alt="Compare the approved baseline with an effective policy snapshot and the 4719 change. Check the source Security log first, then match the same event on the collector.">
  <figcaption>Figure 1. Keep the change record, policy snapshot and end-to-end coverage together in the incident timeline.</figcaption>
</figure>

## 2. What 4719 records

Microsoft describes Security event **4719**, from `Microsoft-Windows-Security-Auditing`, as a system audit policy change logged regardless of the **Audit Policy Change** subcategory setting. This describes generation at the source. A forwarding filter, retention loss or a permission problem can still keep the event out of an investigation.

| Read | Use | Corroborate with |
| --- | --- | --- |
| Source computer, channel, time and record ID | Anchor the record within its source log lifecycle | Original EVTX/XML and independent ingest time |
| `SubjectUserSid` and `SubjectLogonId` | Identify the recorded security context | Same host and boot context, the relevant 4624 session where logged, and policy-management records |
| `SubcategoryGuid` | Identify the setting across locales | Host's subcategory catalog and approved baseline |
| `AuditPolicyChanges` | Read the success and failure changes independently | Rendered labels and raw XML, followed by a dated effective snapshot |

A record can include multiple changes, such as success added and failure removed. Preserve each change. Raw XML can carry message resource tokens like `%%8448` rather than display labels. Preserve the original value, confirm your parser against the source's rendered text, and mark unknown tokens as unresolved. The event describes a delta, so earlier settings and later policy reapplication may matter.

## 3. Read a normal rollout and a suspicious gap

**Fictional normal example.** At 09:00 UTC a workstation applies its standard GPO. The source Security log shows 4719 with Process Creation and **Success added**. The actor context is Local System. A change record names the GPO revision and target group. At 09:03 a responder starts an approved test application, finds its 4688 at the source, then finds that same source record in the collector. The observed chain establishes coverage for that action at that time.

**Fictional suspicious example.** A high-value server reports **Success removed** for Process Creation outside the known rollout window. New 4688 records stop appearing in the SIEM. A privileged policy change can reduce generation of process evidence, so responders should raise priority and preserve nearby records. Unapproved changes, baseline drift, policy collisions and delivery failures can present overlapping symptoms. Local System identifies a security context. Identify the initiating person or management service through control-plane records and change approvals.

| What you can confirm | Working interpretation | Next evidence |
| --- | --- | --- |
| Removal on the affected host and an effective snapshot showing Success off | A source coverage change is supported | Establish earliest/latest bounds with prior snapshots and later restoration |
| A known 4688 exists at the source and the same record cannot be found downstream | Delivery or ingestion gap for that record is possible | Read subscription eligibility, collector receipt, parser status and index time |
| Success added; no known qualifying action occurred | A setting changed and functional recovery is unmeasured | Run an approved benign probe and trace it at each stage |
| 4719 references an unrelated subcategory | The record concerns a different setting | Check the target subcategory and source event prerequisites |

## 4. Collect, triage and confirm recovery

1. Preserve original Security records around the window. Save source computer, channel, EventRecordID, UTC time, provider and raw event data. Record the collector and SIEM times independently. Use the original source identity and Security log lifecycle to join records. Check boot context separately when linking logon sessions.
2. Capture the effective system policy as soon as authorized. Compare it with the last known snapshot and change ticket. If centrally managed, collect policy application results, target scope, GPO revision and management audit history. Check the source host first and use [Group Policy application evidence]({{ '/wiki/gpo-application-evidence/' | relative_url }}) to trace the applied settings.
3. Build detections around removals that affect critical subcategories for each host role. Keep additions available to investigate repairs or unexpected churn. Compare matched host, scope, subcategory and scheduled deployment. Route unknown values to review. Avoid suppressing every change under Local System.
4. Preserve evidence before remediation when practicable. Restore the approved policy through its authoritative channel, re-check effective settings and run a harmless qualifying action on an authorized test host. Confirm generation and receipt while honoring normal collection latency. Record the affected interval as a range if snapshots or events are missing.

The following are read-only checks for an approved Windows host. Run in PowerShell using an account with access to the Security log and read access to the audit policy object. Adjust the time range to the incident. The system policy output describes the query time.

```powershell
auditpol /get /subcategory:*
auditpol /list /subcategory:* /v
Get-WinEvent -FilterHashtable @{
  LogName = 'Security'
  ProviderName = 'Microsoft-Windows-Security-Auditing'
  Id = 4719
  StartTime = (Get-Date).AddHours(-24)
} | ForEach-Object { $_.ToXml() }
```

For a process probe, confirm Process Creation Success and inspect 4688. Command-line data has a separate policy requirement and may be sensitive. Use only the fields you need. If the query returns nothing, confirm the selection window, channel readability and retention. When 4688 is present at the endpoint, follow [Windows Event Forwarding delivery]({{ '/wiki/wef-delivery-evidence/' | relative_url }}).

## 5. Offline lab and expected results

Download [windows_audit_4719_lab.py]({{ '/assets/labs/windows_audit_4719_lab.py' | relative_url }}) and run it with Python 3.10 or later on a system you own or are authorized to use. The fixtures use fictional hosts and pre-normalized evidence. They assume the source and forwarded records refer to one Security log lifecycle and that each supplied source probe was independently identified. The script performs no network or policy operations.

```bash
python3 windows_audit_4719_lab.py
```

Compare the first two results. They have the same coverage evidence and different approval context. In the recovery case, the source and collector observations match. In the next case, the same record number on a different computer does not establish delivery. The different-subcategory case still has a successful probe. In the final two cases, missing evidence remains unconfirmed. If the file fails to start, check the filename, that the download is Python text and that Python is at least 3.10. An assertion includes the case and the unexpected result. Seven synthetic cases passed on Python 3.12.16. Windows commands, GPO application and WEF behavior were reviewed through documentation.

## 6. Check your interpretation

1. **Does 4719 with Success removed prove who disabled auditing?** It shows a delta and a subject security context. Use independent session and management records to establish who initiated the change.
2. **A matching 4719 adds Success, but there are no new 4688s. Is recovery established?** Compare the effective setting and generate a known test process. Match its source record downstream.
3. **Is a same-number collector record from another host sufficient?** Record numbers are scoped to the original channel and lifecycle. Match the source identity and verify the record against the test action.

**Completion criteria.** Explain what 4719 says about a delta, distinguish policy intent from current coverage, and classify all seven lab cases. For an approved Windows validation, retain the snapshot, source record and downstream match for a known action.

## Official references

Reviewed 2026-12-03. The 2021-era event references describe schemas and collection prerequisites. The current command reference lists supported platforms, including Windows 11 and Windows Server 2025. Check the deployed release and policy before interpreting production events.

- [Microsoft Learn · 4719 event reference](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4719) and [4688 event reference](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688).
- [Microsoft Learn · Advanced Audit Policy Configuration](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration) and [legacy category precedence setting](https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/audit-force-audit-policy-subcategory-settings-to-override).
- [Microsoft Learn · auditpol get](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/auditpol-get) and [auditpol list](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/auditpol-list).
- [Microsoft Learn · Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent).

## Compare system audit policy with an object's SACL

[Windows Event 4907 evidence]({{ '/wiki/windows-4907-sacl-evidence/' | relative_url }}) shows how an object audit change can affect visibility and how to test the source and collector.
