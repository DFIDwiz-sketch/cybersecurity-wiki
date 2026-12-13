---
title: "Kerberos Ticket Hashes: Correlate Windows Events 4768 and 4769"
description: "Follow ticket issuance and presentation across domain controllers. Interpret matching hashes, missing records and service-side evidence."
category: active-directory
tags: [Kerberos, Active Directory, Windows Security Events, Blue Team, DFIR]
level: Beginner
updated: "2026-12-13"
translation_url: /ko/wiki/kerberos-ticket-hash-evidence/
---

A domain controller shows a successful service ticket request. A different controller issued a ticket with the same fingerprint earlier. What does that link establish? This chapter follows the individual ticket through the Windows audit fields, then shows how to investigate an apparent break in that chain.

Read [Kerberos authentication]({{ '/wiki/kerberos-authentication/' | relative_url }}) first. If a cache contains a ticket with a different expiry or fingerprint than expected, continue with [ticket renewal evidence]({{ '/wiki/kerberos-ticket-renewal-evidence/' | relative_url }}).

## 1. Follow the same ticket across two exchanges

The **Key Distribution Center (KDC)** is the Kerberos service on a Windows domain controller (DC). A client obtains a **ticket-granting ticket (TGT)** from the authentication service (AS), then presents the TGT to the ticket-granting service (TGS) to request a service ticket. The client can present the resulting service ticket to the application in a separate exchange. The file server or application has its own authorization checks.

A **ticket hash** in these events is a logged fingerprint of a ticket. Compare fingerprints exactly in the direction they traveled. The log value is distinct from the ticket, an account's password hash and a key. Protect it as audit data because it links authentication activity. This example covers ordinary same-realm requests. Renewed tickets, referral TGTs and delegation paths require additional context.

<figure>
  <img src="{{ '/assets/diagrams/kerberos-ticket-hash-evidence-en.svg' | relative_url }}" alt="DC-A issues TGT fingerprint A in event 4768. DC-B receives A in event 4769 and returns service ticket B. The application logs acceptance and authorization separately." width="640" height="420">
  <figcaption>Compare the 4768 response to the 4769 request. The 4769 response identifies the ticket returned by that second exchange.</figcaption>
</figure>

| Artifact | What to read | What it can establish |
| --- | --- | --- |
| Successful Security event `4768` | `ResponseTicket` in the updated XML example, `Status=0x0`, source DC and time | The KDC returned a TGT with this fingerprint. |
| Security event `4769` request | `RequestTicketHash`, client account and address, target service, `Status` | The KDC received a request carrying the ticket represented by this fingerprint when the field is available. |
| Successful Security event `4769` response | `ResponseTicketHash` and `Status=0x0` | The KDC returned a ticket. Its fingerprint describes this response. In the ordinary scenario here, that is a service ticket. |
| Application or server audit | Service acceptance, session or request ID, authenticated principal and outcome, where logged | Whether the service received and accepted the authentication, and what access it subsequently allowed. |

Microsoft documents expanded 4768 and 4769 events for Windows Server 2016 and later after the January 14, 2025 or later security cumulative update. The expanded Microsoft XML examples show `System/Version=2`. Older schemas and collectors can omit fields. Inspect the raw provider XML, since the rendered captions and SIEM field names differ. In particular, Microsoft calls the 4768 field “Response ticket hash” in prose, but names it `ResponseTicket` in its XML. Confirm mappings on each supported DC and parser before relying on an index.

## 2. Work through a normal example

These values and names are synthetic. `TGT-A` and `SVC-B` stand for complete fingerprints. Production comparisons use the full, case-sensitive field values.

| UTC | Source | Evidence |
| --- | --- | --- |
| 08:00:00 | `dc-a.lab.example` | 4768, status `0x0`, `ResponseTicket=TGT-A` for an account in `LAB.EXAMPLE`. |
| 08:02:00 | `dc-b.lab.example` | 4769, status `0x0`, `RequestTicketHash=TGT-A`, `ResponseTicketHash=SVC-B` for the file service. |
| 08:02:03 | File server audit | A Kerberos-authenticated session is accepted. Its application audit records a later read denial. |

From the first two records, the observed TGT issuance and presentation are consistent. A single TGT can support multiple 4769 requests. Index the join by realm and fingerprint, and keep the DC name for provenance rather than requiring the same DC on both rows. Service-side logs establish acceptance and denial in the third row. A nearby server log alone does not bind a specific ticket fingerprint to the session. Record the actual linking evidence, such as service identity, correlation ID, account and timing, and note where you lack a stronger identifier. A cached service ticket can also be used again without a fresh 4769.

## 3. Collect, detect and investigate

1. **Establish coverage.** On the DCs in scope, verify Security audit subcategories **Kerberos Authentication Service** for 4768 and **Kerberos Service Ticket Operations** for 4769. Check success and failure coverage separately. Record effective policy, patch and event versions, raw XML field availability, forwarding delay, retention, clock health and which DCs are searchable. Test parsing with a known ordinary sign-in in an authorized environment. Kerberos auditing can produce high event volume.
2. **Preserve both time and scope.** Retain `TimeCreated`, collector arrival time, emitting DC, channel, event record ID, schema version, status, raw hash fields, domain context, address and service account. Use authoritative domain or realm mapping. Windows may represent the same domain using different name forms. Preserve the originals when mapping them. Deduplicate known repeat deliveries with source provenance and account for log resets before relying on a record ID. Keep distinct issuances distinct.
3. **Correlate eligible rows.** Start with a successful 4769 in the scoped realm and a usable request hash. Look for an earlier successful 4768 with the same complete response value in that realm. Use a window justified by deployed ticket policy, cache and renewal behavior, and measured collection delay. Keep matches with contradictory time or identity evidence for review. Treat clock error, missing coverage, stale cached tickets, renewals and cross-realm referrals as separate reasons a simple join may fail. A missing value or placeholder never enters the join.
4. **Prioritize corroboration.** A sudden change in the set of services reached by a known account, or a matching ticket appearing from an unexpected source, may merit review. Compare address changes with device inventory, VPN or VDI egress, NAT, travel and approved administrative work. Stolen ticket reuse can allow a valid fingerprint to appear in multiple requests. A matched fingerprint does not identify the machine or person operating the session. Conversely, an unmatched row alone cannot establish that a ticket was forged.
5. **Document a response decision.** Preserve the original DC and application records. Check healthy DC coverage, configuration changes and endpoint session metadata. Ask the service owner to verify the observed request and authorization outcome. If independent evidence indicates credential or ticket misuse, follow the incident process for scope, containment and recovery. Keep known logging gaps separate from the decision to contain.

The hash correlation answers a provenance question. Encryption fields answer different questions. In 4769, `TicketEncryptionType` describes the ticket encryption and `SessionKeyEncryptionType` describes the session key's encryption type. Neither field can substitute for a fingerprint or a service audit. For RC4 dependency investigation use Microsoft's separate guidance and record its applicable update phase for the actual DCs. An encryption type alone does not establish abuse.

## 4. Offline defense validation

Download the [Python lab file]({{ '/assets/downloads/kerberos-ticket-hash-lab.py' | relative_url }}). Run it in a practice directory you control with Python 3.10 or later. It reads embedded synthetic Windows event XML with the standard library. It makes no DC, account or network changes.

~~~sh
python3 kerberos-ticket-hash-lab.py
~~~

The lab expects nine distinct classifications or controls, including a cross-DC match, duplicate delivery, ambiguous issuance, missing or absent hashes, failed and out-of-scope records. The final line should read `9/9 cases passed`. Its 7,200-second lookback is a teaching parameter. Synthetic records have a known clock, known realm and source-generated record ID. Production correlation must account for source clock uncertainty, actual field mappings and collection lags.

If a case fails after you edit the fixtures, check the Windows event XML namespace and exact `Data Name` keys first. Then compare the event ID, UTC timestamps, status, realm and untruncated values. If the file does not open, verify its name and current directory. The downloadable file was executed with synthetic XML. Windows DC, WEF and SIEM behavior were reviewed against the cited documentation and were outside live execution testing.

## 5. Review and completion

1. **Which fields do you join?** Join the 4768 `ResponseTicket` and the 4769 `RequestTicketHash`. The 4769 response is the ticket returned after that request.
2. **Can the two rows come from different DCs?** Yes, within the ordinary realm scenario. Identify both emitting DCs and verify their collection. The join is about the ticket, not the server that logged it.
3. **Does a match prove a file was opened?** It links two KDC observations. Use file-server or application evidence for session acceptance and the specific access decision.
4. **What if you have only a 4769?** Confirm the field and status, then record the issuing event as unobserved in your current search scope. Check overall DC coverage, realm, source time, retention and renewal before drawing a security conclusion.

Finish by reproducing the nine results and writing an incident note that lists both event sources, names the matched or missing fields, states the service evidence you have, and distinguishes remaining hypotheses.

## Official references

Reviewed 2026-12-13. RFC 4120 describes the protocol exchanges. Windows audit field names are scoped to Microsoft's updated 4768 and 4769 examples and January 2025 or later DC security updates as documented. Use the policies and patch levels in your deployment.

- RFC 4120 §§3.1–3.3, Kerberos authentication, application and ticket-granting exchanges (July 2005). [RFC Editor](https://www.rfc-editor.org/rfc/rfc4120)
- Microsoft Security event XML examples and field definitions. [Event 4768](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768) · [Event 4769](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769)
- Microsoft audit policy and encryption migration guidance. [Kerberos Authentication Service audit](https://learn.microsoft.com/windows/security/threat-protection/auditing/audit-kerberos-authentication-service) · [Kerberos Service Ticket Operations audit](https://learn.microsoft.com/windows/security/threat-protection/auditing/audit-kerberos-service-ticket-operations) · [Detect and remediate RC4 usage](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)

Next, compare expiry and renewal limits in [Kerberos ticket renewal evidence]({{ '/wiki/kerberos-ticket-renewal-evidence/' | relative_url }}).
