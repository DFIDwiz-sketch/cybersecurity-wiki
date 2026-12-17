---
title: "SMTP REQUIRETLS · Verify Protection Across Mail Relays"
description: "Follow a sender-requested TLS requirement through post-TLS EHLO, SMTP envelopes, relay queues and delivery evidence."
category: network
tags: [SMTP, REQUIRETLS, Email Security, TLS, Postfix, Blue Team, DFIR]
level: Beginner
updated: "2026-12-17"
translation_url: /ko/wiki/smtp-requiretls-evidence/
---

A sender marks a report for protected transport. The first relay logs TLS and accepts the submission, yet the message is never delivered. The questions are which hop accepted the requirement, where it was enforced and which hop could not continue.

## 1. Read the policy at the right layer

A **mail transfer agent (MTA)** sends or relays mail. A **hop** is one connection from a sending MTA to its immediate peer. The **SMTP envelope** carries transport information, including the return path in `MAIL FROM` and the recipients in `RCPT TO`. The **message headers** travel inside the message data. **STARTTLS** upgrades a connection to TLS. **REQUIRETLS** is an ESMTP extension that expresses a sender-requested restriction for an individual message and can carry it across supporting relays.

| Mechanism | Scope | Evidence to look for |
| --- | --- | --- |
| Opportunistic STARTTLS | The immediate connection where TLS can be negotiated | TLS result and its verification level. Ordinary TLS alone provides no evidence of onward enforcement. |
| MTA-STS or SMTP DANE | Recipient-domain policy and next-hop identity | Valid MTA-STS policy and MX/PKIX checks, or DNSSEC-validated TLSA data and matching TLS identity, as applicable. |
| SMTP REQUIRETLS | A message's sender-requested transport policy | Sender-side state, peer capability after TLS, envelope option and evidence of propagation at each relay. |
| `TLS-Required: No` | A message header requesting delivery priority when the recipient's TLS policy cannot be met | An exception request under RFC 8689. A simultaneous envelope REQUIRETLS request takes precedence. Check local mandatory policy separately. |

REQUIRETLS protects SMTP hops that implement and apply it. End-to-end message encryption, recipient access and the behavior of systems that re-originate mail are separate concerns. A mailbox server may also have a different connection for webmail or message retrieval.

## 2. Follow a protected handoff

**Synthetic example.** The submitting system records a REQUIRETLS request for one recipient, `reader@recipient.example`. Relay A queues it under `Q-A17`. To reach Relay B, A establishes a trusted route. RFC 8689 uses MTA-STS to validate the server name when the MX lookup lacks a valid DNSSEC signature. The sending MTA also establishes TLS and authenticates the peer certificate using the applicable trust path or DANE. Route trust, TLS negotiation and peer authentication answer different questions.

After STARTTLS, the client sends EHLO again and checks whether the server advertises REQUIRETLS **inside TLS**. A successful check permits A to send the message with the REQUIRETLS option on `MAIL FROM`. B accepts after message data with a final `250` and records its own queue ID. B now evaluates its next hop for the same requirement.

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/smtp-requiretls-evidence.en.svg' | relative_url }}" width="360" height="382" style="max-width:100%;height:auto" alt="A relay trusts the route and authenticates the TLS peer, checks the new EHLO response and envelope option, then records acceptance by its immediate peer.">
  <figcaption>The sending relay repeats the check on each SMTP handoff for the tagged message.</figcaption>
</figure>

| Synthetic event | What it establishes |
| --- | --- |
| A's queue `Q-A17` retains the required policy | Sender intent survived submission at A. |
| A validates B, observes post-TLS REQUIRETLS, and sends the envelope option | The handoff from A to B has evidence at every policy gate. |
| B accepts after DATA and records `Q-B93` | B took responsibility for the message. A `250` in response to RCPT is a different stage. |
| B finds no eligible onward peer because its next MX omits REQUIRETLS after TLS | B's next-hop TLS session alone cannot satisfy the message policy. Final mailbox delivery remains unconfirmed. |

## 3. Interpret failure and misuse

With strict RFC 8689 forwarding, a candidate that fails the required checks cannot receive the tagged message, and the sender tries the remaining eligible MX candidates. When none qualify, the specification calls for a non-delivery notification. It recommends enhanced status `5.7.30` for missing REQUIRETLS support and `5.7.10` for inability to establish the required TLS session. A diagnostic may be generated locally; preserve the producer and SMTP stage. A product or service can report a temporary queue condition, so read the observed queue outcome and later attempts as well.

An unexpected success with a missing envelope option can point to policy loss at a filter, a gateway's intentional exception, or incomplete telemetry. Distinguish a documented absence from an unobserved encrypted command. Capability stripping or relay misconfiguration can disrupt delivery, but an absent capability by itself does not identify an attacker. Compare the trusted peer's deployment version and policy history. Mailing lists and application gateways may originate a new message. Verify the policy and queue identity that the new message actually acquired.

## 4. Collect, detect and respond

1. **Start at submission.** Record the sender-side request, UTC time, MTA hostname, queue ID and envelope recipient. Keep identifiers scoped to each relay. Correlate successive records with the trusted handoff, time, recipient and any remote queue reference. Shared Message-ID alone is insufficient.
2. **Read the relay decision.** Collect the selected MX, route verification result, TLS handshake and peer authentication, the post-TLS capability, and envelope/queue policy from authorized MTA telemetry. Passive capture can usually show early negotiation and endpoints, while later SMTP verbs are encrypted. Preserve verified feature and policy status without adding message payloads to general logs.
3. **Look for acceptance under a policy gap.** Investigate tagged mail accepted without an expected enforcement result. Distinguish rejection before message data, acceptance by the next relay, and delivery recorded by the mailbox system. Compare peers by queue disposition and retry stage. Review recent certificate, route, filter and transport policy changes before escalating. Where an exception or regression is confirmed, align the relay configuration with approved policy and verify with an approved test message on managed infrastructure.
4. **Trace the return path separately.** A missing bounce cannot settle the forward path. RFC 8689 includes confidentiality requirements for non-delivery notices, which may themselves fail to return. Use the generating relay's queue and DSN evidence.

For **Postfix 3.11**, the maintainer documents support in the SMTP server and client and TLS feature status in delivery logging. Authorized administrators can check the active instance's main configuration with this read-only command. Review per-service overrides, policy maps and filter behavior separately. Settings and behavior outside the 3.11 family may differ.

~~~bash
postconf mail_version requiretls_enable smtp_requiretls_policy smtp_log_tls_feature_status
~~~

## 5. Offline lab · classify 12 synthetic hop records

[Download the Python lab]({{ '/assets/labs/smtp-requiretls-evidence.py' | relative_url }}). Run it with Python 3.10 or later in a directory you control.

~~~bash
python3 smtp-requiretls-evidence.py
~~~

Expect **`12/12 matched`**. Compare `requiretls-not-advertised` (known absent after TLS) with `enforcement-unconfirmed` (the necessary evidence is missing). Compare `acceptance-with-policy-gap` with `verified-hop-accepted`. Both cases show peer acceptance, and only the second has matching evidence for all checks in the model. If Python cannot find the script, change to the download directory. These cases use normalized synthetic observations and perform no network activity. Python 3.12 executed the cases. Postfix configuration, the mail exchange and TLS enforcement were reviewed in documentation.

## 6. Check your understanding

1. **The peer's EHLO advertises REQUIRETLS before STARTTLS, but the new EHLO does not. Can the tagged message proceed on this strict hop?** No. Use the capability learned after TLS. Check remaining eligible peers and queue evidence.
2. **The remote relay replies `250` after DATA. What should the investigation say?** That relay accepted the message. Consult its onward queue or final mailbox record to establish later delivery.
3. **A message contains `TLS-Required: No` and its envelope carries REQUIRETLS. Which request applies at a supporting server?** The envelope takes precedence. Keep message headers, envelope options and locally mandatory policy in separate fields.

**Completion.** Reproduce all twelve results. For the synthetic two-relay example, list the evidence for A-to-B protection and explain which evidence is still missing for mailbox delivery.

## 7. Official references

Reviewed **17 December 2026**. Use the IETF documents for protocol semantics and the Postfix 3.11 material for product behavior.

- Scope, protected forwarding, return path and re-origination, November 2019. [RFC 8689 §§2–6](https://www.rfc-editor.org/rfc/rfc8689.html#section-2)
- TLS upgrade and recipient-domain policy. [RFC 3207, February 2002](https://www.rfc-editor.org/rfc/rfc3207.html) · [SMTP DANE, October 2015](https://www.rfc-editor.org/rfc/rfc7672.html) · [MTA-STS, September 2018](https://www.rfc-editor.org/rfc/rfc8461.html)
- Postfix 3.11 support introduced March 2026. [3.11.0 release](https://www.postfix.org/announcements/postfix-3.11.0.html) · [REQUIRETLS guide](https://www.postfix.org/REQUIRETLS_README.html) · [SMTP client manual](https://www.postfix.org/smtp.8.html)

[Previous · SMTP delivery evidence]({{ '/wiki/smtp-delivery-evidence/' | relative_url }}) · [Next · MTA-STS and TLS-RPT]({{ '/wiki/smtp-mta-sts-evidence/' | relative_url }}) · [Related · SMTP DANE]({{ '/wiki/smtp-dane-evidence/' | relative_url }})
