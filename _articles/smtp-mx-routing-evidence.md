---
title: "SMTP MX and Null MX · Explain Where Delivery Stops"
description: "Distinguish recipient routing, intentional no-mail policy and DNS failure with eleven offline evidence cases."
category: network
tags: [SMTP, DNS, Email Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-08"
translation_url: /ko/wiki/smtp-mx-routing-evidence/
---

**Learning path** · [SMTP delivery evidence]({{ '/wiki/smtp-delivery-evidence/' | relative_url }}) → MX routing evidence → [Per-recipient delivery status notifications]({{ '/wiki/smtp-dsn-recipient-evidence/' | relative_url }}).

## 1. Start with the envelope recipient and the sending hop

You operate the outbound mail queue. One recipient gets an immediate failure, and another message stays queued. Both destinations have working websites. To explain the difference, find the envelope recipient domain from the SMTP transaction or trusted message trace. The visible `To:` header can differ, for example after forwarding or when a sender uses Bcc.

**MX** (Mail Exchanger) is the DNS record an SMTP sender uses to discover which hosts handle mail for a domain in direct delivery. The record contains a preference number and an exchange hostname. Lower numbers are preferred. Equal-preference destinations are normally randomized when there is no clear reason to favor one. **A** and **AAAA** records supply IPv4 and IPv6 addresses for a host. An **RRset** is the set of records of the same name, class and type.

An authenticated submission server or a configured outbound relay can be the first hop. Identify which system decides the recipient route before comparing a host's DNS result with its queue log. A connector with a fixed next hop can explain why the application's server connected somewhere other than a public MX.

<figure>
  <img src="{{ '/assets/diagrams/smtp-mx-routing-evidence-en.svg' | relative_url }}" alt="For direct delivery, check the envelope recipient MX answer. Ordinary MX uses the listed hosts. A confirmed empty MX answer permits an address lookup on the recipient domain. A lone MX 0 dot declares no mail. DNS failures are separate.">
  <figcaption>Read the MX reply before interpreting any A or AAAA record. The figure covers direct delivery after any recipient-domain alias has been resolved.</figcaption>
</figure>

## 2. Interpret the DNS answer before the SMTP result

| Observation for the effective recipient domain | What direct delivery can infer | What to check next |
|---|---|---|
| `NOERROR` with ordinary MX records | Resolve addresses for the listed exchanges. Use preference order across usable targets. | Compare the selected exchange and address with the next-hop log. |
| `NOERROR` and confirmed absence of MX (NODATA) | Treat the name as an implicit MX pointing to itself. Look for an address on that name. | Resolve A and AAAA. Verify that this was a completed negative answer for MX, especially if aliases appear in the answer chain. |
| Exactly one MX record, `0 .` | **Null MX** declares that the domain does not accept SMTP mail. The dot means the DNS root and supplies no exchange host. | Confirm the complete RRset and the sender's failure record. A web address on the same name has no bearing on this result. |
| `NXDOMAIN` | The queried name does not exist in this DNS view, after following any relevant alias. | Report a DNS name error and check for a typo, split DNS or a recent zone change. |
| `SERVFAIL` or a timeout | The lookup did not yield a usable answer. A timeout supplies no DNS response code. | For a temporary error, look for queue deferral and retry. Check resolver health and, when relevant, DNSSEC validation. |
| Ordinary MX exists but all exchanges are unusable | The domain's own web A or AAAA records do not provide an implicit fallback. | Investigate each exchange's address resolution and connection results. Determine whether the fault is temporary. |
| `0 .` alongside an ordinary MX | The RRset violates the Null MX specification. | Preserve the exact response and inspect the zone. The mixed set is not a clean no-mail declaration, and product behavior can vary. |

**Worked example.** In a fictional zone, `mail.example.test.` has MX 10 `mx1.example.test.` and MX 20 `mx2.example.test.`. The outbound MTA logs a connection to the resolved address of `mx1` and later a 250 reply after message data. The DNS records establish there was a candidate. The after-data SMTP reply establishes handoff to that hop. Delivery into a mailbox requires downstream evidence. The MX 20 entry is a lower-preference candidate. Its existence does not prove that a retry used it.

Meanwhile, `web.example.test.` has a web A record and only `MX 0 .`. This is an explicit no-mail policy. RFC 7505 recommends `556 5.1.10` if a submission or relay server rejects an envelope recipient because of a Null MX. Depending on when the failure is detected, you might see a local queue diagnostic or a DSN instead of an SMTP reply from a remote MX. The code and reporting hop both matter.

## 3. Collect and correlate before changing DNS

1. **Start at the sending system.** Record UTC time and zone, envelope recipient, queue or trace ID, configured relay, lookup or connection error and remote reply if available. For a DSN, read the per-recipient action, status and diagnostic fields. A failure reported by the first hop is not evidence of a remote exchange conversation.
2. **Capture the resolver's view.** Keep the exact query name and type, resolver identity, DNS response status, returned MX records and TTLs, and negative authority data when available. Compare with the approved authoritative view and change history. A present-day result may differ from what the queued attempt saw because of caching, split DNS or an intervening change.
3. **Investigate changes against a baseline.** Baseline the authorized MX targets, preferences and intentional no-mail domains. Alert on unapproved exchange changes, mixed root/ordinary MX sets, or operational domains switching to a lone Null MX. Correlate with the registrar or DNS provider audit trail, approved migration record, resolver observations and mail queues. Unauthorized MX redirection can affect mail confidentiality and delivery. A changed RRset alone does not prove diversion, receipt or compromise.
4. **Respond at the confirmed failure point.** Verify the authorized record through the DNS owner, preserve evidence, and coordinate a reviewed correction. Inspect attempts during the affected window for the destinations actually used. Check the intended DNS view after the change and account for cached answers. In an approved environment, confirm a positive and negative mail outcome and record the hop that observed each.

The following **read-only lookup** requires BIND `dig`, a name you are authorized to investigate and reachability to the resolver the MTA actually uses. Replace both shell placeholders with approved values. Run the address queries only after deciding which name to inspect from the table. Preserve output with its query time and server identity. A lack of output from `+short` alone cannot distinguish the DNS cases above.

```sh
dig @"$resolver" "$recipient_domain" MX +comments +answer +authority
dig @"$resolver" "$selected_name" A +comments +answer +authority
dig @"$resolver" "$selected_name" AAAA +comments +answer +authority
```

**Adjacent controls.** Null MX describes inbound transport for a domain. SPF evaluates whether a sender is authorized for a domain identity at a particular hop. A null SMTP reverse path (`MAIL FROM:<>`) is an envelope value used for notifications such as DSNs. Those three signals answer different questions.

## 4. Offline lab · Eleven synthetic routing observations

Download [review-mx.py]({{ '/assets/labs/smtp-mx-routing-evidence/review-mx.py' | relative_url }}){: download="review-mx.py"} and [mx-cases.json]({{ '/assets/labs/smtp-mx-routing-evidence/mx-cases.json' | relative_url }}){: download="mx-cases.json"} into the same approved training directory. Run Python 3.8 or later. The fixture stores normalized, fictional DNS observations. The script has no DNS or SMTP client, sends no traffic, and evaluates only the routing evidence in those observations.

```sh
python3 review-mx.py
```

| Cases | Expected reading |
|---|---|
| `explicit-with-backup`, `implicit-address`, `null-with-web-address` | Three distinct outcomes. Find the preferred ordinary exchange (10), the implicit candidate and the no-mail declaration. |
| `nonexistent-domain`, `resolver-failure`, `resolver-timeout` | Distinguish a nonexistent name from temporary lookup failures. |
| `broken-explicit`, `exchange-lookup-failure`, `mixed-root-exchange` | Distinguish unusable exchange addresses, temporary address lookup failure and a nonconforming RRset. |
| `implicit-followup-missing`, `configured-relay` | Identify missing address evidence or a route whose decision must be checked at the relay. |

Expect eleven lines and exit status 0. In a copy of the fixture, change the first expected value to `implicit-candidate` and pass that file to `python3 review-mx.py your-copy.json`. Expect a mismatch and exit status 1. If Python cannot read the fixture, confirm both downloads, their names and UTF-8 JSON syntax. The positives and deliberate mismatch ran on cloud Linux with Python 3.12. The `dig` flags and protocol interpretation were reviewed against documentation. No live MTA, DNS zone or delivery integration was exercised.

## 5. Check your understanding

1. **Why does the website still work after a domain publishes Null MX?** The MX record describes mail handling. Web clients use address resolution and their own application protocol.
2. **A queue shows a temporary error with no MX in the output. Can you switch to the recipient's web address?** A successful MX lookup with confirmed absence permits an implicit candidate. A temporary lookup failure calls for retry and investigation.
3. **Can you declare a compromise after an unexpected exchange change?** Treat it as a lead. Compare the authorized change record and determine from trusted mail traces whether an affected message reached the unexpected exchange.

Finish when you can explain the eleven cases and write a short finding that names the recipient domain, decision-making hop, DNS view, evidence of an attempt and any gaps in the record.

## Official references

Reviewed **2026-12-08**. RFC 5321 and RFC 7505 describe the published routing rules. The December 2026 consolidation was still an Internet-Draft at review time.

- IETF, October 2008, SMTP destination lookup and retry semantics. [RFC 5321 §5.1](https://www.rfc-editor.org/rfc/rfc5321.html#section-5.1)
- IETF, June 2015, Null MX syntax and reply guidance. [RFC 7505](https://www.rfc-editor.org/rfc/rfc7505.html) · [RFC 7504](https://www.rfc-editor.org/rfc/rfc7504.html)
- IETF, March 1998 and December 2023, DNS negative answers and resolution failure caching. [RFC 2308](https://www.rfc-editor.org/rfc/rfc2308.html) · [RFC 9520](https://www.rfc-editor.org/rfc/rfc9520.html)
- ISC, BIND 9.20 documentation as reviewed. [dig manual](https://bind9.readthedocs.io/en/stable/manpages.html#dig-dns-lookup-utility)
- IETF EMAILCORE, 2 December 2026, draft revision 45. [SMTP consolidation Internet-Draft](https://datatracker.ietf.org/doc/html/draft-ietf-emailcore-rfc5321bis-45)
