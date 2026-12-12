---
title: "AD User Account Lifecycle · Follow the SID Through Changes"
description: "Reconstruct Windows AD user creation, rename, enablement, disabling and deletion using source events and SID."
category: active-directory
tags: [Active Directory, Windows Security Events, SID, Account Management, Blue Team, DFIR]
level: Beginner
updated: "2026-12-02"
translation_url: /ko/wiki/ad-user-account-lifecycle-evidence/
---

An account called `eva.ops` is deleted at 09:08. A new account with that name appears one minute later. Did the original identity return? First compare the security identifiers (SIDs). Then check which system logged the changes and what access the account actually exercised.

## 1. Separate names, principals and sessions

A **security principal** is an identity Windows can authenticate or authorize. Its **SID** is the identifier Windows uses in access-control decisions. In the same domain, a rename keeps the account SID. Ordinary new account creation assigns a new SID, even when a previous account used the same name. A **domain controller (DC)** holds and serves Active Directory Domain Services (AD DS) data. A local account belongs to its own computer’s account authority. Keep its records in that scope. Cross-domain moves, SID history and restoration require separate evidence, so use a directory object GUID as a second identifier when available.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/ad-user-account-lifecycle-evidence.svg' | relative_url }}" width="360" height="350" alt="A rename keeps the same SID. Deletion ends the first lifecycle. Creating a new account with the same name starts a different SID timeline. Verify directory state and access separately." />
  <figcaption>Follow the target SID across changes. A reused name can connect two timelines only as a name.</figcaption>
</figure>

An account event records that a system observed a particular administrative operation. Current **directory state** is what a specified DC returns at query time. A **session** is established on a host or service. Each answers a different question.

## 2. Read the event by role and scope

| Event | What the event records | Follow-up evidence |
| --- | --- | --- |
| 4720 | User account creation | Check `TargetSid`, initial account flags and the provisioning record. Creation alone leaves enablement open until you inspect the flags or a later explicit event. |
| 4722 / 4725 | Enablement / disablement | Verify the target SID and account class. These IDs can apply to domain computer objects as well. Check directory state at the relevant DC. |
| 4781 | Account name change | Compare `OldTargetUserName`, `NewTargetUserName` and `TargetSid`. This is evidence of the account name change, not a general report of all display-name or UPN changes. |
| 4738 | User account change | Inspect the populated fields. A record can show dashes in all changed attributes and some changes emit no 4738. For an exact AD attribute, 5136 can supplement it if the relevant SACL and Audit Directory Service Changes were already in place. |
| 4740 | Account lockout | Follow the lockout investigation for authentication failures. A lockout and an administrative disable are different states. |
| 4726 | User account deletion | Record the exact SID and compare both the approved request and any later creation. |

In these account-management events, the **Subject** is the account that performed the operation and the **Target** is the account affected. Keep both SIDs. An automation identity may be the Subject even when a person approved the change. To correlate a Subject session, look for 4624 on the **same source computer and boot window**, with `SubjectLogonId` from the change matching `TargetLogonId` in 4624 and a compatible SID and time. The 4624 on a resource host for the affected account answers a different question. A missing match leaves the session unresolved.

## 3. Work a normal sequence and a suspicious lookalike

In a fictional joiner workflow, DC1 records 4720 then 4722 for SID ending in **1501**. DC2 later records a 4781 from `eva` to `eva.ops` with the same SID. After a separate lockout at 09:04, DC1 records an approved disable at 09:06. DC2 records deletion at 09:08. A 4720 at 09:09 with SID ending in **1920** starts a second timeline. A workstation’s 4725 for its own `eva.ops` belongs to a third scope. Check the ticket, role and directory object for each change.

Unexpected reactivation can restore opportunities to authenticate, and a new account with a familiar name can be confused with an approved identity. Look for an unexplained 4722 after 4725 on the **same SID**, a newly issued SID under a sensitive reused name, or a rename without its expected approval. Reconcile approved rehires, service workflows and collection gaps first. A 4738 alone cannot establish which security attribute changed. Similarly, a 4725 records the state change at its source. Previously issued tickets and established sessions may remain usable depending on the service and policy. Validate containment at the resource.

## 4. Collect and respond

1. Verify effective **Advanced Audit Policy → Account Management → Audit User Account Management → Success** on relevant DCs and on endpoints if local accounts are in scope. Check Security log retention and forwarding coverage for the interval. Events originate where the operation is processed. AD replication can spread state without reproducing a matching administrative event on every DC.
2. Preserve raw Security event XML with provider, channel, original `Computer`, UTC time, record ID, subject and target fields. Use forwarding source metadata to distinguish the originating host from the collector. Deduplicate repeated exports on origin, channel and record identity within a continuous log segment. Record IDs can repeat across hosts or after log resets. For multi-DC timing, check clock offset and ingestion delay before asserting exact order.
3. Compare the event timeline with provisioning records and a version-appropriate directory query. The read-only example below runs on an authorized Windows source, or against an approved export after adapting the query to its path. The example uses the current host’s Security channel and a four-hour window, with permission to read Security. Set `$dc` and `$targetSid` to the authorized DC and the exact SID. The AD query requires the ActiveDirectory module and read access. Record query time and DC. If a deleted SID cannot be read by `Get-ADUser`, preserve that result and corroborate with history or appropriate deleted-object evidence. A lookup failure alone does not prove deletion.

```powershell
$filter = @{
    LogName = 'Security'
    ProviderName = 'Microsoft-Windows-Security-Auditing'
    Id = 4720, 4722, 4725, 4726, 4738, 4740, 4781
    StartTime = (Get-Date).AddHours(-4)
}
Get-WinEvent -FilterHashtable $filter
Get-ADUser -Identity $targetSid -Server $dc |
    Select-Object SID, SamAccountName, Enabled, DistinguishedName
```

4. If approvals do not explain a change, preserve the original records, review the Subject role/session, compare DC state and check subsequent sign-in, group and resource events for the exact account. Coordinate approved scope and account/session containment with identity and service owners. Verify each affected resource separately. An absent event can also reflect collection or retention gaps.

## 5. Replay 13 fictional records offline

Use Python 3 in a directory you own or have approval to use. Download <a href="{{ '/assets/labs/ad-user-account-lifecycle-evidence/ad-lifecycle-cases.csv' | relative_url }}" download="ad-lifecycle-cases.csv">ad-lifecycle-cases.csv</a>, save the code as `review_ad_lifecycle.py` in the same folder and run `python3 review_ad_lifecycle.py`. The CSV is normalized, fictional and limited to one domain and one Security log segment per source. Its scope is supplied by the fixture. In a real case, infer scope from the source, SID authority and directory evidence. The replay sorts UTC timestamps and tracks the last **explicit** transition per target SID. It does not infer final Windows state, parse Windows XML, or connect to a DC.

```python
import csv
from datetime import datetime
from pathlib import Path
import sys

TRANSITIONS = {
    "4720": ("created", "unknown"),
    "4722": ("enabled", "enabled"),
    "4725": ("disabled", "disabled"),
    "4726": ("deleted", "deleted"),
}


def replay(rows):
    known = {}
    seen = set()
    for row in sorted(rows, key=lambda event: datetime.fromisoformat(
        event["time_utc"].replace("Z", "+00:00")
    )):
        record = (row["source"], row["record_id"])
        sid = row["target_sid"]
        event_id = row["event_id"]
        if record in seen:
            yield row, "duplicate", "-"
            continue
        seen.add(record)

        if row["scope"] != "domain":
            yield row, "local-scope", "-"
            continue
        if not sid:
            yield row, "missing-sid", "-"
            continue

        name, state = known.get(sid, ("", "unknown"))
        if event_id in TRANSITIONS:
            kind, state = TRANSITIONS[event_id]
        elif event_id == "4781":
            kind = "rename" if name and name == row["old_name"] else "rename-gap"
        elif event_id == "4740":
            kind = "lockout"
        elif event_id == "4738":
            kind = "attribute-change"
        else:
            raise ValueError(f"Unexpected event ID: {event_id}")
        known[sid] = (row["target_name"] or name, state)
        yield row, kind, state


def main(path):
    with path.open(encoding="utf-8", newline="") as fixture:
        rows = list(csv.DictReader(fixture))
    failures = 0
    for row, kind, state in replay(rows):
        match = (kind, state) == (row["expected_kind"], row["expected_state"])
        failures += int(not match)
        label = "OK" if match else "MISMATCH"
        print(f"{label} {row['source']} #{row['record_id']}: {kind}, last={state}")
    return int(failures > 0)


if __name__ == "__main__":
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("ad-lifecycle-cases.csv")
    raise SystemExit(main(path))
```

| Cases | Expected interpretation |
| --- | --- |
| Rename and duplicate | The SID timeline continues after 4781. A repeated source/record is discarded, and the same record number on a different host stays distinct. |
| Lockout and generic change | Neither row changes the last explicit enable/disable transition. |
| Deletion and same-name creation | The old SID remains deleted in the replay. The new SID starts with unknown enablement until 4722. |
| Local scope, missing SID, unexplained rename | The first two rows do not alter the domain timeline. The last row flags a gap between the logged previous name and the collected history. |

Expect 13 `OK` lines. If the file is not found, run in the download folder or pass a CSV path. On a copy of the fixture, change `expected_kind` in the 09:13 row from `rename-gap` to `rename`. Run `python3 review_ad_lifecycle.py altered.csv` to see a mismatch and exit status 1. The Python replay was run. The Windows collection example and event schemas were checked against Microsoft documentation.

## 6. Check your reasoning

1. **Two records use the same name with different SIDs. How do you record them?** Keep separate timelines, then compare whether the reuse was approved.
2. **Can the same record number on two DCs be a duplicate?** The number alone cannot establish duplication. Compare origin, channel and record identity.
3. **Is 4725 evidence that every old session ended?** It records disablement. Verify service tickets and resource-side session evidence separately.

Complete the chapter when you can follow a rename by SID, distinguish account scope, and explain which evidence supports an operation, present directory state and actual resource access.

## Official references

Reviewed **2026-12-02**. Scope is on-premises AD DS and Windows Security auditing. Current Windows Server guidance and Windows Server 2025 module docs support the collection context. Microsoft’s archived Windows 10 event pages supply field schemas, including sample XML from 2015. Verify actual audit coverage and event versions on deployed systems.

- [Windows Server · Advanced audit policy](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration)
- [Windows Server · Security identifiers](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-identifiers)
- [Windows Server 2025 · Get-ADUser](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-aduser?view=windowsserver2025-ps)
- [Windows PowerShell · Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-5.1)
- [Microsoft · 4720](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4720)
- [Microsoft · 4722](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4722)
- [Microsoft · 4725](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4725)
- [Microsoft · 4726](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4726)
- [Microsoft · 4738](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4738)
- [Microsoft · 4740](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4740)
- [Microsoft · 4781](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4781)
- [Microsoft · 5136](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5136)
- [Microsoft · 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [Microsoft · Kerberos ticket lifetime](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/maximum-lifetime-for-user-ticket)

[Previous · Active Directory fundamentals]({{ '/wiki/active-directory-fundamentals/' | relative_url }}) · [Next · Account lockout evidence]({{ '/wiki/ad-account-lockout-evidence/' | relative_url }}) · [Windows Security log guide]({{ '/wiki/windows-logs/' | relative_url }})

[Correlate cached domain logon with account state]({{ '/wiki/windows-cached-domain-logon-evidence/' | relative_url }})

## Check the primary group alongside explicit links

[Active Directory primary groups]({{ '/wiki/ad-primary-group-evidence/' | relative_url }})
