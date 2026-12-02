---
title: "SMTP TLS-RPT Aggregates · Read Session Counts Without Double-Counting"
description: "Identify the reporting sender, UTC window and policy, then interpret SMTP TLS session counts and investigate a failed MX path."
category: network
tags: [SMTP, TLS-RPT, Email Security, TLS, Blue Team, DFIR]
level: Intermediate
updated: "2026-12-03"
translation_url: /ko/wiki/smtp-tlsrpt-aggregate-evidence/
---

A TLS-RPT dashboard jumps from ten failures to twenty after a report is delivered again. Before declaring an SMTP outage, check report identity, scope and counting unit. This chapter extends [MTA-STS and TLS evidence]({{ '/wiki/smtp-mta-sts-evidence/' | relative_url }}) from a single mail hop to a stream of aggregate reports.

## 1. Identify whose observation it is

**SMTP TLS Reporting (TLS-RPT)** lets a receiving domain request aggregate observations about transport security. The domain publishes a TXT record at `_smtp._tls.<domain>` with `v=TLSRPTv1` and a reporting destination in `rua`. A participating **sending MTA** (message transfer agent) attempts delivery to the receiver's **MX** (mail exchanger) and submits the report. TLS-RPT collects observations. MTA-STS and DANE supply policies that senders can evaluate.

| Part of the report | What it describes | What to keep with it |
| --- | --- | --- |
| `report-id` and `date-range` | Report identifier and UTC reporting interval | Authenticated or otherwise verified source identity, intake time and transport |
| `policy` | The policy type, domain and encoded policy reported by the sender | Policy contents and applicable MX patterns. Preserve distinct policy variants |
| `summary` | Successful and failed connection counts for that policy entry | Denominator and matching source/window. These are sessions, not messages |
| `failure-details` | Observations grouped by failure type and other reported attributes | Type, count and receiving MX/IP when present. A field can be absent |

The schema has policy types `sts`, `tlsa` and `no-policy-found`. The last value describes what that sender found for that observation. It cannot by itself prove that the receiver had published no policy throughout the interval. A report is normally a full UTC day. Use its actual start and end fields for correlation, since receipt can happen later.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/smtp-tlsrpt-aggregate-en.svg' | relative_url }}" alt="Validate the report source and interval, check report identity for duplicates or conflicts, then compare policy summaries with failure details and MX evidence.">
  <figcaption>Resolve report identity before summing session counters. Use detailed rows to decide what to inspect at the receiver.</figcaption>
</figure>

## 2. Follow a routine certificate rotation

A fictional reporter observes 90 successful and 10 failed sessions for an `sts` entry for `receiver.example` on October 2 UTC. It lists six `certificate-expired` failures at `mx-b.receiver.example`. For this row, the failure share is `10 / (90 + 10) = 10%`. The six detailed observations point to an MX and a failure class. They do not replace the ten failures in the summary. Investigate why the counts differ rather than inventing an explanation for the other four.

The reporter retransmits an equivalent JSON document with the same identifier and interval. Count it once after deciding that both copies refer to the same observation. Another reporter sends its own report with identifier `r-1`, which happens to match the first reporter's identifier. Keep it separate. A reused ID with a different interval should be flagged for provenance checks and should not be collapsed into the original interval.

The receiver finds the rotation ticket and certificate deployment record for `mx-b`. Those records may explain the expired-certificate pattern. Other possibilities include inconsistent edge nodes, name or trust problems, a sender-specific view, or hostile interference. A TLS-RPT aggregate records how the sender classified the result. To establish a specific delivery outcome, use sending queue records and receiving SMTP logs.

## 3. Collect, detect and respond

1. **Verify and preserve the input.** Save the raw report or transport message, received time, verification results, and decompressed report separately with access controls. A mailbox report is untrusted until verified. RFC 8460 requires a valid reporting-domain DKIM signature for SMTP-delivered reports and rules out signatures using `l=`. A JSON `organization-name` or contact address is self-reported. For HTTPS intake, retain the receiver's actual transport and source attribution evidence. Apply bounded decoding and schema checks, and avoid automatically fetching URLs from report detail fields.
2. **Deduplicate before aggregation.** A practical intake key is validated reporter identity, report ID and stated interval. Preserve the original file digest for provenance. Compare normalized content to recognize equivalent JSON, and quarantine conflicting copies rather than adding both or silently accepting the last copy. For different IDs with overlapping reporting windows, verify the reporter's reporting contract and actual population before combining them. This is an operational method, not a mandated RFC deduplication algorithm.
3. **Inspect rates and coverage.** Use the summary's success plus failure counts as the denominator. A zero denominator is unknown, and a missing report is a coverage gap. Identify the exact reporting senders and time windows in your metric. Compare like-for-like policy entries and follow differences in failure reasons, node or address. Session retries and batches can break any apparent one-to-one relationship with individual messages. A percentage of reported sessions cannot describe all external mail.
4. **Corroborate the stage.** For a spike on one MX, inspect approved configuration and DNS change records, then compare certificate dates, SAN, chain and destination node with the failure class and reported period. Use DNSSEC/TLSA evidence for DANE and policy fetch/cache plus MX matching for MTA-STS. Inspect sender/receiver SMTP status and queue records with authorized message or queue identifiers to determine whether a message was retried, deferred, accepted elsewhere or rejected. A different MX may have accepted it.
5. **Verify restoration.** After an approved fix, check the affected MX from an allowed vantage point and compare subsequent report windows for those reporters. If a reporter vanishes, verify ingestion and availability before inferring recovery. Avoid lowering a TLS requirement in response to an uncorroborated report.

## 4. Approved offline lab · seven controls

Download <a href="{{ '/assets/labs/review_tlsrpt.py' | relative_url }}" download>review_tlsrpt.py</a> and run with Python 3. The input is embedded and synthetic. A source label stands in for an already validated reporter. The script reads no mail, fetches no detail URLs, handles no compressed input, and does not implement a production parser or full schema validation.

~~~bash
python3 review_tlsrpt.py
~~~

| Control | Expected result |
| --- | --- |
| Repeated equivalent document | Collapse the duplicate for one reporter, ID and interval |
| Another reporter with the same ID | Retain that reporter's own summary |
| Different payload for the same key | Hold both versions for review and exclude the disputed count |
| 90 successes, 10 failures, six detail counts | Use 10% for the summary rate |
| `no-policy-found` entry | Retain the policy type separately |
| Zero denominator | Leave the rate unknown |
| Same source and ID, different interval | Keep the separate observation and review ID reuse in production |

Expect `7 controls passed.` If a control fails, check the file against the published download and run it with Python 3. This test verified the rules in Python 3.12.16 on cloud Linux. Real SMTP delivery, DKIM verification and report transport were reviewed from the standard and vendor documentation.

## 5. Check your understanding

- **Do ten failed sessions mean ten undelivered messages?** No. A message can be retried, multiple messages can share a session, and another MX can accept the delivery.
- **A report names an expired certificate. Can you replace it immediately based on that alone?** First establish the time, MX and failure context. Verify the certificate actually served at the affected node and review the approved change process.
- **Does the absence of a new report prove all failures stopped?** No. Check participation, report timing and the receiving pipeline.
- **Why keep the reporting window when deduplicating?** The same sender can submit observations for separate periods. Treat suspicious reuse as a provenance question rather than silently merging periods.

**Completion criterion.** Reproduce the seven controls. Explain the 10% result, identify which observation needs escalation, and name the additional evidence needed to determine one message's final delivery status.

[Previous · MTA-STS and TLS-RPT]({{ '/wiki/smtp-mta-sts-evidence/' | relative_url }}) · [Continue · SMTP DANE]({{ '/wiki/smtp-dane-evidence/' | relative_url }})

## Official references

Reviewed December 3, 2026.

- IETF, [RFC 8460 §§3–4](https://www.rfc-editor.org/rfc/rfc8460.html#section-3), September 2018. Report transport, DKIM requirements, session counts and failure schema.
- IETF, [RFC 8461](https://www.rfc-editor.org/rfc/rfc8461.html), September 2018. MTA-STS policy retrieval, caching and MX validation.
- Microsoft Learn, [Exchange Online outbound messages in transit security report](https://learn.microsoft.com/en-us/exchange/monitoring/mail-flow-reports/outbound-messages-in-transit-security-report), current documentation at review. The product report describes outbound mail-flow evidence. Its counts should be interpreted using its own definitions.
