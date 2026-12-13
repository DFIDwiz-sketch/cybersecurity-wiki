---
title: "SMTP Delivery Status Notifications · Correlate Outcomes Per Recipient"
description: "Read a DSN's machine-readable MIME part, distinguish retry state from diagnostic code, and corroborate claims with trusted transport evidence."
category: network
tags: [Email Security, SMTP, MIME, Blue Team, DFIR]
level: Beginner
updated: "2026-12-05"
translation_url: /ko/wiki/smtp-dsn-recipient-evidence/
---

One failure notice appears to say a message never arrived. Yet the same report may describe different outcomes for different recipients, and the displayed subject is only a summary. This chapter shows how to read the machine-readable part and find the original transaction in your mail system.

[Previous · SMTP delivery evidence]({{ '/wiki/smtp-delivery-evidence/' | relative_url }}) · [Next · Authentication-Results provenance]({{ '/wiki/mail-authentication-results-evidence/' | relative_url }})

## 1. Know which record you are reading

A **delivery status notification (DSN)** is a report message about an earlier mail transaction. A failure report is often called a **bounce** or **non-delivery report (NDR)**. Providers can format notifications differently. A synchronous `550` reply in a server log is a response to one SMTP command on one hop. A DSN is a separate message that can be generated later by a **mail transfer agent (MTA)**. A receiving server can accept a message and a later handling stage can fail.

An ordinary RFC 3464 DSN uses the MIME container `multipart/report` with `report-type=delivery-status`. RFC 6522 describes the report container. Its first part is for humans, the second ordinary DSN part is `message/delivery-status`, and the optional third part holds the returned original or its headers. Inside the machine-readable part, a per-message block precedes one or more per-recipient blocks, separated by blank lines. Do not merge a field from one recipient with the next. RFC 6533 covers internationalized DSN variants such as `message/global-delivery-status`. Check the actual MIME type and parser support.

<figure>
  <img src="{{ '/assets/diagrams/smtp-dsn-recipient-evidence.svg' | relative_url }}" width="354" height="280" alt="Read each recipient’s Action and Status in the outer MIME report and corroborate them with a trusted message trace or queue log.">
  <figcaption>A well-formed report still needs an independent transaction and outcome check.</figcaption>
</figure>

| Field or identifier | Where to look | How to use it |
| --- | --- | --- |
| `Reporting-MTA` | Per-message block | The reporting MTA's asserted identity. It need not be the remote system that issued the diagnostic. Corroborate provenance. |
| `Original-Envelope-Id` | Optional per-message field | A transaction identifier derived from the envelope when available. Do not match it to the original header `Message-ID` or the DSN's own `Message-ID` as if they were the same namespace. |
| `Original-Recipient` and `Final-Recipient` | Optional original and required final field in an ordinary per-recipient block | Record both when available. The reporting system might see a rewritten address. `Final-Recipient` is the reported address, not proof of human receipt. |
| `Action` and `Status` | Required per recipient | `Action` describes what the reporting MTA did. `Status` is the enhanced code for the reported outcome. Preserve the pair. |
| `Remote-MTA`, `Diagnostic-Code`, `Will-Retry-Until` | Optional per-recipient fields | Keep the remote server and diagnostic text together when available. Only a delayed report can carry `Will-Retry-Until`. It is an expectation from that MTA, not proof of later retries. |

When both systems support the SMTP DSN extension, an `EHLO` response advertises `DSN`. The sending client can use `ENVID` and `RET` with `MAIL FROM`, and `ORCPT` and `NOTIFY` with `RCPT TO`. The first pair supplies a transaction identifier and a return-content preference. The second preserves a recipient identity and requests notification conditions for that recipient. These fields are optional evidence in a real trace. One link advertising DSN does not guarantee equivalent downstream support, retention or delivery of the report itself.

## 2. Read Action and Status together

| Action | What the report claims | Limit |
| --- | --- | --- |
| `delivered` | The reporter says delivery to the addressed recipient succeeded. | A successful delivery can include delivery to a mailing-list exploder. It does not prove a person opened the message. |
| `delayed` | This reporting MTA intends to keep trying. | Check subsequent queue activity or a later report. |
| `failed` | This MTA stopped trying for this recipient. | The reported underlying status can still be in class `4.x.x`, for example after it gives up on temporary failures. |
| `relayed` | The message moved into an environment that does not take responsibility for a success DSN. | The report does not establish final delivery. |
| `expanded` | The recipient address was expanded to additional addresses. | The result is nonterminal. Later reports can describe delivery problems. |

The code class expresses a category such as success (`2.x.x`), persistent temporary failure (`4.x.x`) or permanent failure (`5.x.x`). The IANA registry gives meanings for enhanced codes. A remote diagnostic can contain another code or free text. Keep it separate from the per-recipient status and check the generating product and stage. In particular, do not schedule a retry from the first digit alone when the MTA has already stopped.

## 3. Work through an ordinary mixed report

**Fictional example.** At 09:05 UTC an application submits transaction `training-tx-42` with three recipients. The synthetic report generated at 10:15 UTC contains the following teaching records. The deadlines and decisions are fixtures, not default retry policy for a mail product.

1. `accepted@receiver.training.invalid` has `delivered / 2.0.0`. Record reported delivery for that address. The result has no bearing on whether a recipient read the mail.
2. The original `help@receiver.training.invalid` is reported as final `team@receiver.training.invalid` with `delayed / 4.2.0`. The diagnostic includes a remote `451 4.2.0`. Check authorized alias or routing records for the rewrite and check later queue results for that address. Do not reuse the first recipient's outcome for this row.
3. `expired@receiver.training.invalid` has `failed / 4.4.7`. The underlying code reports an expired delivery window and the action says the reporter is done. Find the original failure in previous retry logs if available. The final summary may not name the first network or mailbox problem.

The original application message and this DSN can have separate header IDs and queue IDs. If the sending service recorded `ENVID`, use it as one join key and verify the sending system, approximate time, and recipient. If it did not, use multiple independent dimensions, such as the original header `Message-ID` if preserved, the system's local queue ID, and envelope-recipient history. Queue IDs are meaningful within the relevant MTA and its time scope.

## 4. Detect misuse and verify independently

A syntactically valid report can still be fabricated. An unexpected bounce can also be **backscatter**: a genuine MTA sends a report to an address that was supplied as the original envelope sender without that address owner's involvement. A normal no-return envelope for DSNs helps prevent reporting loops. It does not authenticate the visible sender or the claimed earlier transaction. A legitimate or fabricated message may include the old headers, original content, a link or an attachment. Preserve the raw record and inspect an approved copy without opening embedded content. Keep both the DSN and the original message in view.

| Source | Collect and qualify | What it can prove |
| --- | --- | --- |
| Received DSN | Raw approved `.eml`, receive time, outer message ID, trusted receiving-hop metadata, and the structured fields for each affected recipient. Handle returned original content as potentially sensitive. | The claims the received report contains and which system accepted the report into your environment. |
| Original submission and sender queue | Authenticated submitter or application, envelope sender and recipients, original message ID, local queue IDs, retry times and SMTP responses. | Whether an authorized service sent the message and what each observed hop saw. The absence of a record means little until coverage and retention are checked. |
| Receiver or hosted message trace | Authorized tenant scope, exact recipient, UTC window, event details, original and DSN references when present, plus any quarantine or forwarding events. | The disposition reached within that service. It does not show all downstream hops, a human read, or an unlogged local action. |

In Exchange Online, use the authorized Message trace for the **original** message. Set a narrow time range, sender and recipient, then inspect related transport events. Where Extended reports are available, Microsoft documents the DSN/original message cross-reference in the `reference` field. Check the direction of the linkage for the row being read. Do not rely on the user-facing NDR summary or an external server's free text alone.

For detection, watch a burst of unexpected failure reports by recipient domain and reporting source, and repeated delivery failures from an approved service. Correlate with authentic outbound submission counts, known changes and trusted message traces before assigning a cause. If there is matching unauthorized outbound mail, follow the organization's account and service incident procedure and preserve evidence before changing state. If there is no original match after checking coverage, investigate spoofing or a misleading report and isolate it under mail-security procedures. Avoid re-sending content to a destination based only on a report's request or a single status code.

## 5. Offline lab · Parse a real MIME structure with synthetic content

Save <a href="{{ '/assets/labs/smtp-dsn-recipient-evidence/review-dsn.py' | relative_url }}" download>review-dsn.py</a> and <a href="{{ '/assets/labs/smtp-dsn-recipient-evidence/training-dsn.eml' | relative_url }}" download>training-dsn.eml</a> in the same directory. Use Python 3.9 or later with the standard library. The sample only uses reserved `.invalid` names. Read it as a file and do not send it. The exercise parses ASCII top-level ordinary DSNs up to 1 MiB. It extracts selected fields as JSON and ignores the optional returned original. It does not process internationalized DSNs, validate authenticity, contact a mail service, or implement a complete MIME conformance checker.

```bash
python3 review-dsn.py training-dsn.eml --self-test
```

Expect three output rows with `delivered / 2.0.0`, `delayed / 4.2.0` and `failed / 4.4.7`, followed by `9 checks passed`. The controls check the envelope ID, distinct original/final addresses, a folded diagnostic and the reported terminal result despite a 4-class status. Duplicate action, missing final recipient, malformed status and an attached/nested report are intentionally rejected. Use the untouched fixture for self-tests. For a path error, confirm both filenames and your current directory. For a missing report part, check the outer MIME type, boundary lines and blank line between field blocks. These checks ran with Python 3.12.16. SMTP delivery, product logs and live Exchange trace were reviewed against documentation and were outside the execution test.

## 6. Questions and completion

1. **The status starts with 4. Why did the reporter stop?** `Action: failed` records the reporter's final disposition. A persistent temporary issue can outlast its retry window.
2. **Two recipients share an envelope ID. Can you apply the same result to both?** No. That ID scopes the original transaction. The per-recipient block scopes the outcome.
3. **An NDR matches your domain. Did your system send the first message?** Verify original submission or trace records at a known logging boundary. A genuine bounce can be backscatter.
4. **Does `delivered` prove an employee saw the message?** No. Delivery is a mail-system event. Human access requires separate evidence.

**Completion.** Reproduce the nine checks. Write a note for the delayed recipient and the expired recipient with the reporting MTA, original and final addresses when known, action/status pair, and one independent log to request. State whether each conclusion is a report claim or an observed transport event.

## Official references

Reviewed 2026-12-05. The RFC publication dates describe the standards. The registry and product references reflect documentation available at review time.

- IETF, January 2003 and January 2012. SMTP extension parameters, DSN fields/security, and the current multipart/report revision. [RFC 3461](https://www.rfc-editor.org/rfc/rfc3461.html) · [RFC 3464](https://www.rfc-editor.org/rfc/rfc3464.html) · [RFC 6522](https://www.rfc-editor.org/rfc/rfc6522.html)
- IETF, February 2012, and the current IANA registry. [RFC 6533 internationalized DSNs](https://www.rfc-editor.org/rfc/rfc6533.html) · [SMTP enhanced status codes](https://www.iana.org/assignments/smtp-enhanced-status-codes/smtp-enhanced-status-codes.xhtml)
- Microsoft Exchange Online documentation. [NDRs and SMTP errors](https://learn.microsoft.com/en-us/exchange/mail-flow-best-practices/non-delivery-reports-in-exchange-online/non-delivery-reports-in-exchange-online) · [Message trace and Extended reports](https://learn.microsoft.com/en-us/exchange/monitoring/trace-an-email-message/message-trace-modern-eac)
- Python 3.12 standard library. [email.parser](https://docs.python.org/3.12/library/email.parser.html)

[Investigate SMTP routing with MX and Null MX evidence]({{ '/wiki/smtp-mx-routing-evidence/' | relative_url }}).

[SMTP PIPELINING and ordered replies]({{ '/wiki/smtp-pipelining-reply-evidence/' | relative_url }}) shows how to align grouped commands to logical replies and separate recipient decisions from final acceptance.
