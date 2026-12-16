---
title: "Email Authentication-Results · Verify Who Wrote the Verdict"
description: "Trace an email authentication report to its trust boundary and correlate it with gateway evidence before relying on a pass or fail."
category: network
tags: [Email Security, SPF, DKIM, DMARC, Blue Team, DFIR]
level: Beginner
updated: "2026-12-04"
translation_url: /ko/wiki/mail-authentication-results-evidence/
---

**Learning goal.** Given an original mail export and a receipt record, identify which receiver evaluated the message, which identity it evaluated, and what the evidence supports. Start with [email sender authentication]({{ '/wiki/mail-auth-evidence/' | relative_url }}) for SPF, DKIM and DMARC. Continue with [ARC and forwarding]({{ '/wiki/arc-forwarding-evidence/' | relative_url }}) when an earlier handler's assessment matters.

To determine which relays you can verify independently, follow [SMTP Received headers and corroborated mail hops]({{ '/wiki/smtp-received-trace-evidence/' | relative_url }}).

## 1. What an authentication result tells you

`Authentication-Results` is a receiver-side report carried in the message headers. The first value, the **authentication service identifier** (`authserv-id`), names the service claiming to have written it. It often resembles a host or domain name. Check your organization's approved service identifiers and mail routes to interpret it.

The **trust boundary** is the set of mail handlers and routes your organization has authorized to share and consume these reports. It can include a managed filtering provider and exclude some routes operated by the same company. A connector that receives from a known service and an internet-facing connector can have different trust rules. The service name in a header still needs independent provenance, meaning evidence of where that specific report came from.

This distinction matters during phishing triage and delivery troubleshooting. Two genuine receivers can reach different results when a forwarder changes the SMTP envelope or modifies signed content. A claimed result can also arrive from an untrusted source. Combining them into a single message-wide verdict loses the evaluation context.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/mail-authentication-results-evidence-en.svg' | relative_url }}" alt="Inbound mail reaches a receiving trust boundary. The gateway applies header policy, evaluates the message and records handling. The analyst matches the report to that gateway's records.">
  <figcaption>The analyst checks the report against evidence from the receiving route and its own evaluation records.</figcaption>
</figure>

## 2. Read a normal report line by line

The following is a **fictional excerpt** from a receipt delivered through an approved gateway. Continuation lines start with whitespace. Read them as part of the same header.

```text
Authentication-Results: mx.receiver.test;
 spf=pass smtp.mailfrom=mailer.vendor.test;
 dkim=pass header.d=orders.shop.test;
 dmarc=pass header.from=orders.shop.test
```

| Part | What to record | How to interpret this example |
| --- | --- | --- |
| `mx.receiver.test` | Claimed writer | Correlate it with the approved inbound path and receipt records |
| `spf=pass` | Method, result and `smtp.mailfrom` | The receiver reports that the connecting IP was authorized for the vendor envelope domain |
| `dkim=pass` | Method, result and `header.d` | The receiver reports a valid signature from the shop domain for the content covered by that signature |
| `dmarc=pass` | Method, result and `header.from` | The shop's passing DKIM domain exactly matches the author domain, so it supplies an aligned pass |

Collect the full From address separately. The example uses a different vendor envelope domain and shop author domain, so this SPF result does not supply alignment. Where a receiver reports `smtp.helo`, record that identity as reported. SPF can use HELO in the evaluation associated with an empty MAIL FROM. Labels and the level of detail vary by implementation. Several DKIM checks may appear, so keep each result beside its own signing domain.

In a fictional gateway audit record, capture `cap-01` is tied to an inbound transaction handled by `mx.receiver.test`. That transaction records the same DMARC evaluation and a separate recipient action of **delivered**. An analyst can then report that the inbound gateway evaluated DMARC as pass and the recipient copy was delivered. A message trace that confirms only delivery supports only the delivery part of that statement.

## 3. Distinguish evidence from similarly named fields

| Field or record | What it represents | What to verify |
| --- | --- | --- |
| `Authentication-Results` | An authentication service's reported checks | The specific writer, route, evaluation stage and tested identities |
| `ARC-Authentication-Results` | A handler's assessment within an ARC set | The ARC instance, chain validation and receiver policy toward that sealer |
| `Received-SPF` | A receiver's SPF evaluation record | The trusted reporting hop, checked identity and connecting IP if present |
| `Received` | A receiving hop's trace claim | Start with a hop you control or can verify independently |
| Gateway or delivery log | A system's record of evaluation or handling | Which fields that log actually captures and which recipient or copy they describe |

A validated ARC chain can associate an earlier assessment with a sealer. Trust in that sealer and the final receiver's own assessment are separate. In Microsoft 365 cloud mail, `compauth` is Microsoft's composite result. Interpret its reason code using the product documentation, and consult a separate trace for handling. See the references for the documented product scope.

## 4. Where things go wrong

RFC 8601 §5 requires a conforming MTA to remove a discovered result that claims to be from within its trust boundary when it did not arrive directly from another trusted MTA. In an organization, document where this policy applies and how external reports and service-provider routes are handled. A legitimate prior result can have diagnostic value when kept with its origin.

A familiar `authserv-id` can appear in text that an external system supplied. Misconfigured or bypassed ingress processing can allow that claim to survive into a mailbox export. Header order can guide investigation when you know the route and its insertion rules. It cannot establish provenance by itself. Switching from “first result wins” to “last result wins” still leaves that gap.

A legitimate change can also create disagreement. An approved filter may receive the original message, then relay it to another gateway that sees a different connecting IP. Internal processing may add another report. Confirm the stage and copy associated with each result before treating the difference as policy failure.

## 5. Collect, detect and respond

1. **Preserve the original view.** Obtain the raw message or full headers through an approved collector. Record the UTC receipt window, recipient or stable internal reference, and acquisition source. Screenshots and inline forwards often omit full headers. Restrict originals that contain user data.
2. **Anchor to the ingress path.** Find the trusted receiving host or connector and its transaction or queue ID. Use a queue ID with the system that assigned it. If you have only `Message-ID`, combine it with recipient, receipt time and route since the same value may be reused or copied. Reconcile aliases and recipient-specific actions.
3. **Correlate the report.** Record the claimed writer, method, result and identity for each relevant field. Compare them with the gateway's own evaluation record or a trusted capture that attributes the report. A trace can document delivery without logging SPF, DKIM or DMARC. Mark the report unconfirmed when the match lacks sufficient detail.
4. **Investigate discrepancies.** Alert for review when an ingress record identifies an externally supplied report using a local service identifier, or when a report attributed to a known boundary disagrees with the matching evaluation record. The first rule needs the original route or a reliable record of header policy actions. The second needs method-level records and an unambiguous match. Duplicate names and mismatched values alone are leads. Compare connector rules, forwarding and processing stage before escalating.
5. **Scope actions to the evidence.** When policy failed or malicious content is corroborated, find other affected recipient copies, preserve evidence and follow the organization's containment procedure. Check delivery, quarantine, removal and interaction as separate events. If a trusted connector is implicated, review who can use it and where header handling occurs before changing rules.

A verified DMARC pass supports a statement about domain alignment during one evaluation. A lookalike domain can pass its own authentication. A legitimate sending account can send harmful content. Use independent content and interaction evidence for those judgments.

## 6. Offline exercise · reconcile seven synthetic cases

Use a directory you control and Python 3. Download <a href="{{ '/assets/labs/mail-authentication-results/interpret.py' | relative_url }}" download>interpret.py</a>, <a href="{{ '/assets/labs/mail-authentication-results/observations.csv' | relative_url }}" download>observations.csv</a> and <a href="{{ '/assets/labs/mail-authentication-results/gateway-records.csv' | relative_url }}" download>gateway-records.csv</a> into that directory. Keep the filenames. The CSVs contain normalized observations from fictional messages. The program opens those local files and prints conclusions. It makes no network requests.

Working by hand first, join each observation to an independent record using the case and observation ID. Confirm the capture reference and check the known source, claimed writer and recorded verdict. The lab supplies the attribution as a separate record. In real systems you may need trusted pre- and post-gateway captures or auditable processing records to establish it.

```bash
python3 interpret.py
```

| Case | Expected output | Why |
| --- | --- | --- |
| `normal` | `confirmed-pass` | A matching record attributes the pass to the trusted gateway |
| `duplicate` | `unconfirmed` | Two similar-looking claims have no corroborating record |
| `external` | `unconfirmed` | The known external source supplies no local verdict |
| `misattributed` | `confirmed-fail` | The independent record attributes the pass to an external source and the fail to the trusted gateway |
| `arc-only` | `no-local-report` | The observations contain an ARC assessment and no direct report |
| `wrong-capture` | `unconfirmed` | The local service and verdict match but the capture reference differs |
| `multiple-local` | `review-multiple-local-reports` | Two reports have local evidence. Identify the applicable stage or copy |

If Python reports a missing file, confirm the downloads retained their filenames and sit beside the script. If a conclusion differs, compare the exact case, observation, capture reference, source and verdict columns. In a fresh copy of the gateway CSV, change `normal`'s capture reference and rerun. Its result should become `unconfirmed`. Restore the reference to recover the baseline.

**Verification scope.** The Python exercise was run with the synthetic dataset. It demonstrates reasoning about provenance. The script works on prepared CSV columns and does not parse arbitrary RFC headers, perform SPF/DKIM/DMARC or ARC checks, or verify a production gateway or Microsoft 365 tenant. Microsoft 365 behavior was reviewed in the vendor documentation.

## 7. Check your understanding

1. **Two fields say `mx.receiver.test`. One says pass and one says fail. What can you report now?** Record both claimed results and the unknown source. Verify the ingress path and match a particular report to independent evidence.
2. **A matching gateway log confirms DMARC pass. Does that establish inbox delivery?** Check recipient-specific handling or mailbox evidence separately. The matching log establishes the gateway's authentication assessment.
3. **An ARC assessment reports pass and the local gateway reports fail. Which result do you keep?** Keep both with their evaluation points. Check chain validation, sealer trust and local disposition separately.

**Completion criteria.** Explain the four parts of the worked report, reproduce the seven conclusions, and write a case note containing the verified writer, method and identity, what happened to the recipient copy if known, and what remains unconfirmed.

## References

Reviewed 2026-12-04.

- IETF RFC 8601, May 2019. Header grammar, trust-boundary handling and security considerations in §§2, 5 and 7. [RFC 8601](https://www.rfc-editor.org/rfc/rfc8601.html)
- IETF RFC 9989, May 2026. DMARC alignment and receiver evaluation. It supersedes RFCs 7489 and 9091. [RFC 9989](https://www.rfc-editor.org/rfc/rfc9989.html)
- IETF RFC 8617, July 2019. Experimental ARC protocol, ARC sets and chain validation in §§4–5. [RFC 8617](https://www.rfc-editor.org/rfc/rfc8617.html)
- Microsoft Learn, cloud mailbox product documentation as viewed on the review date. Composite authentication results and reason codes. [Anti-spam message headers in cloud organizations](https://learn.microsoft.com/en-us/defender-office-365/message-headers-eop-mdo)

[Correlate per-recipient results in the original DSN]({{ '/wiki/smtp-dsn-recipient-evidence/' | relative_url }})
