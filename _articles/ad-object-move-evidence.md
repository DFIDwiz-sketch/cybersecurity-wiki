---
title: "Active Directory Object Moves · Event 5139 and Group Policy Evidence"
description: "Follow a computer object across organizational units, correlate the recorded actor, and verify policy effects separately. Includes ten fictional XML cases."
category: active-directory
tags: [Active Directory, Windows Security, Group Policy, Audit Logs, Blue Team, DFIR]
level: Beginner
updated: "2026-12-12"
translation_url: /ko/wiki/ad-object-move-evidence/
---

When a workstation's Active Directory object moves to another organizational unit, the computer can keep the same name and identity while its position in the Group Policy hierarchy changes. This chapter follows one computer within a single AD DS domain. It distinguishes the recorded move, the resulting directory state and what the workstation actually applied.

[Previous · Active Directory fundamentals]({{ '/wiki/active-directory-fundamentals/' | relative_url }}) · [Related · AD account lifecycle]({{ '/wiki/ad-user-account-lifecycle-evidence/' | relative_url }}) · [Next · AD replication evidence]({{ '/wiki/ad-replication-change-evidence/' | relative_url }})

## 1. Read identity and location separately

- An **organizational unit (OU)** groups directory objects. Administrators can delegate management in an OU and link **Group Policy Objects (GPOs)**, which contain settings for computers or users. An OU and a security group are different directory objects.
- A **distinguished name (DN)** describes a directory object's location. In `CN=WS-014,OU=Managed,DC=lab,DC=example`, the first component names the object and the remaining components identify its parent path. The DN can change when the object moves or is renamed.
- The **object GUID** (`objectGUID`) is a stable identifier for the same directory object through a move or rename. Follow it across snapshots in a trusted directory context. A newly created object can reuse a name and receives its own GUID.

| Evidence | Question it answers | What still needs corroboration |
| --- | --- | --- |
| DC Security event 5139 | Which object did the DC record as moved, from where to where, under which security context? | Current state on other DCs and the resulting policy. |
| A GUID-matched directory read | Where did the queried DC report this object at the collection time? | The origin of the move, its approval and what other DCs or endpoints saw. |
| Group Policy result for the affected workstation and scope | What did the endpoint report applying during the observed processing cycle? | Whether the change was authorized and whether later cycles produced the same result. |

<figure>
  <img src="{{ '/assets/diagrams/ad-object-move-en.svg' | relative_url }}" alt="Event 5139 records the same object GUID with old and new distinguished names. A read from a known domain controller checks its location. Endpoint Group Policy results show what applied during a specific cycle.">
  <figcaption>Follow the object by GUID and check the workstation separately for policy effects. <a href="{{ '/assets/diagrams/ad-object-move-en.svg' | relative_url }}">Open the full-size diagram</a>.</figcaption>
</figure>

## 2. Follow a normal move

In this fictional change, work order CHG-5142 authorizes an operator to move computer `WS-014` from `OU=Migration` to `OU=Managed` within `lab.example`, between 08:00 and 08:15 UTC.

1. **Recorded operation.** At 08:05, the Security log from `DC01.lab.example` reports successful event 5139. The relevant directory audit policy and destination SACL captured the action.
2. **Directory view.** At 08:08, a GUID-based read from DC01 returns the new DN. Another DC can still return the older DN until replication reaches it. Record the DC and collection time for both reads.
3. **Endpoint result.** At 08:20, the workstation reports a computer-policy processing cycle. Its resultant policy report shows which GPOs actually applied or were filtered. Compare it to the expected settings from the change and capture the affected configuration if you need to prove a particular control was effective.

This fictional excerpt shows selected XML fields rendered as text. The audit event stores the subject and the moved object in separate fields.

```text
EventID       5139
Computer      DC01.lab.example
ObjectClass   computer
ObjectGUID    {459a772a-0040-4b81-86c8-43def3707ae8}
OldObjectDN   CN=WS-014,OU=Migration,DC=lab,DC=example
NewObjectDN   CN=WS-014,OU=Managed,DC=lab,DC=example
SubjectUserSid S-1-5-21-1111-2222-3333-1105
SubjectLogonId 0x2a51
```

## 3. Audit prerequisites and interpretation

Event 5139 comes from Microsoft-Windows-Security-Auditing in the writing DC's **Security** log. Configure and verify success auditing for **Audit Directory Service Changes** on the DCs. A **system access control list (SACL)** specifies which audited accesses produce evidence. For event 5139, Microsoft documents an applicable successful **Create** audit entry on the destination object for the relevant class, such as **Create Computer objects** on the destination OU. Include each monitored destination and review applied inheritance. Audit settings and authorization are separate. A SACL records activity and does not grant permission to move the object.

Preserve the original event XML. Collect the DC identity, UTC time, record ID, `ObjectClass`, `ObjectGUID`, `OldObjectDN`, `NewObjectDN`, and `SubjectUserSid` and `SubjectLogonId`. The matching 4624, if collected, uses `TargetLogonId` for the new logon. Join within the same reporting DC and a relevant time and boot context. A logon ID from another DC is insufficient. Examine the logon type and available source fields before attributing the operation to a particular workstation or person. Where available, `OpCorrelationID` can group related Directory Service Changes events from an operation. It does not replace the object GUID or establish human intent.

If the new location is visible but no move event is available, check possible writing DCs, collection and retention, the audit policy and the destination OU's effective SACL for the relevant class. A later directory read and a gap in telemetry can coexist.

## 4. Detect and respond

An identity with delegated move rights might place a computer outside the OU where a required control is linked. An approved migration, inventory cleanup and a mistaken operator action can produce the same route. The route and absence of approval are reasons to investigate. Assess the specific policies rather than assuming the move disabled a control.

1. Select Security records from the expected Windows provider with Event ID 5139 and the chosen object class. Maintain an inventory of sensitive parent OUs, such as managed or quarantine paths. Parse DNs using directory-aware tooling before matching exact parents or configured subtrees. Commas can be escaped in an RDN, and a string match for `Managed` also finds names such as `Managed-Old`.
2. Compare the forest and object GUID, actor SID, source and destination, and time with approved work. Check both **entry into** and **exit from** sensitive OUs as required by policy. Assign unknown parent paths to inventory review. Preserve the raw record and change ticket for repeatable decisions.
3. Verify relevant branches of the user or computer policy hierarchy. A GPO's applicability can depend on site, domain, OU hierarchy, enforcement, blocked inheritance, security or WMI filtering, and workstation refresh timing. If collected after the relevant cycle, a `gpresult` report on the affected Windows computer can show its resultant policy. Use the appropriate computer or user scope and collection permissions. Compare against expected controls and verify endpoint configuration if outcome matters.
4. Preserve the change trail, per-DC observations and policy evidence. Ask the directory and workstation owners to confirm intent. If the move was unauthorized, coordinate containment and restoration of the approved state with the owners. Record replication and client policy processing after corrective work instead of relying on the restored DN alone.

## 5. Offline validation

Use the [Python lab file]({{ '/assets/labs/ad-object-move-lab.py' | relative_url }}){: download="ad-object-move-lab.py" } on a workstation or sandbox you control. It needs Python 3.10+ and only the standard library. It generates small fictional XML records. It has no directory connection and makes no changes to Windows, AD DS or Group Policy.

```bash
python3 ad-object-move-lab.py
```

The cloud run on Python 3.12.16 returned `10/10 fictional cases matched.` Expect an approved move and the escaped-comma variant to match, a quarantine exit and unexpected actor to require review, and a near-match OU to require inventory lookup. An absent GUID leaves insufficient evidence. The lab uses exact fixture parent strings after finding the first unescaped separator. It is deliberately limited to the fictional formats and does not implement general LDAP DN equivalence rules or real ticket checks. The fixture's approval set is already scoped to one forest and time window.

For a negative control, change `approved = {(LAB_GUID, ACTOR, MIGRATION, MANAGED)}` to `approved = set()` in a copy. The previously approved examples should fail and the process should exit with status 1. Restore the original to get ten passes. If the real collection has blank fields, compare the source XML namespace and named event data with the collector's mapping. A missing field can reflect ingestion, not the original event. Windows audit generation and client policy processing were reviewed in documentation.

## 6. Check your understanding

1. **The object has the same GUID at two different DNs. What does it mean?** In the same directory scope, the observations identify the same object at different locations or names. A move record and timestamped, DC-specific views help explain the difference.
2. **5139 shows a computer moving into an OU with a security GPO. Did the setting take effect?** Check scope and filtering, then observe the affected computer's relevant policy cycle and resulting configuration.
3. **A 4624 on another DC has the same hexadecimal ID. Is it the actor's session?** Match the 5139 subject logon ID to a compatible new logon record on the same reporting DC, where the timing and boot context support it.
4. **An OU name looks similar to a sensitive path. Should a substring match trigger the same classification?** Use a directory-aware parent or subtree comparison. Send paths outside the inventory for review.

**Completion criterion.** Pass all ten cases, produce the expected negative-control failure and explain what evidence would confirm a policy effect after the fictional move.

## Official references

Reviewed 2026-12-12. Microsoft documents 5139 as event version 0 with a Windows Server 2008 minimum. This chapter uses that documented schema and the current Windows Server guidance for Group Policy. It does not treat the older event reference as a statement about current Windows support.

- [Microsoft Learn · Event 5139](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5139)
- [Microsoft Learn · Audit Directory Service Changes](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-directory-service-changes)
- [Microsoft Learn · Event 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [Microsoft Learn · Group Policy processing](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-processing)
- [Microsoft Learn · gpresult](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/gpresult)
- [IETF RFC 4514 · LDAP distinguished names and escaping, June 2006](https://www.rfc-editor.org/rfc/rfc4514)
