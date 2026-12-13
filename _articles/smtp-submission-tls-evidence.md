---
title: "SMTP Submission Evidence · STARTTLS, Implicit TLS and AUTH"
description: "Trace a mail client's submission handshake, distinguish TLS and authentication failures, and verify seven loopback controls."
category: network
tags: [SMTP, Email Security, TLS, SMTP AUTH, Blue Team, DFIR]
level: Beginner
updated: "2026-12-03"
translation_url: /ko/wiki/smtp-submission-tls-evidence/
---

A reporting app says it cannot send email. Its administrator checks the recipient's MX logs and finds nothing. First determine whether the app ever reached its configured **submission server**, and whether it passed TLS, session authentication, message acceptance and queueing. Each stage leaves different evidence.

## 1. Identify the service before reading the port

A **Mail User Agent (MUA)** is the sending client, such as an app or a mail program. A **Mail Submission Agent (MSA)** accepts submitted messages under the provider's policy. A **Mail Transfer Agent (MTA)** relays them onward. SMTP is used in both roles. A **TLS handshake** negotiates a protected connection. **SMTP AUTH** is an extension for authenticating the SMTP session using a supported SASL mechanism. The server certificate is checked against the configured submission hostname and trusted roots. A valid server certificate does not authenticate the SMTP user.

| Typical TCP port | Role and order | Evidence to look for |
| --- | --- | --- |
| 587 | Submission with STARTTLS, where supported and required by policy | An SMTP greeting and initial EHLO, advertised STARTTLS, TLS negotiation, then new EHLO and authentication as configured |
| 465 | Submission with implicit TLS | TLS handshake immediately on connect, followed by SMTP greeting and EHLO inside TLS |
| 25 | Normally MTA-to-MTA SMTP relay | Separate relay handshake and delivery policy. Check the actual listener role. |

Ports are standard conventions. A listener can be configured differently. For submission, match the service provider's configured hostname, port, TLS mode and authentication method. Require TLS and certificate validation before sending credentials. RFC 8314 favors implicit TLS for submission. It also describes correctly configured, required STARTTLS as providing equivalent security properties for that purpose. RFC 8997 updates the baseline by deprecating TLS versions below 1.2 for email submission and access. SMTP relay policy for a recipient domain is separate from client submission policy.

<figure>
  <img src="{{ '/assets/diagrams/smtp-submission-tls-en.svg' | relative_url }}" alt="With STARTTLS, SMTP greeting and first EHLO precede TLS, then the client sends EHLO again. With implicit TLS, the handshake precedes the SMTP greeting and EHLO. Authentication can follow inside validated TLS.">
  <figcaption>STARTTLS and implicit TLS differ in which bytes the client and server expect first. Both paths reach authenticated submission only after the required checks pass.</figcaption>
</figure>

## 2. Follow a successful submission

1. A fictional report sender connects to `submit.example.test` on its provider's STARTTLS submission service. A `220` greeting indicates that the service is ready to speak SMTP. The client's `EHLO` asks what extensions are available. It requires the STARTTLS feature instead of continuing without it.
2. The server accepts `STARTTLS`, then the client negotiates TLS and validates the certificate. RFC 3207 requires both peers to discard pre-TLS knowledge after the handshake. The client sends `EHLO` again to get capabilities for the protected session. RFC 4954 allows the advertised AUTH mechanisms to change after STARTTLS.
3. The client authenticates via a mechanism allowed by the provider. In this example `235` indicates SMTP authentication succeeded. Later, the server accepts the message after its content stage, returns a success reply and assigns an internal queue identifier. Follow that identifier through the provider's logs where available. A successful submission does not establish recipient-mailbox delivery. Continue with [SMTP delivery evidence]({{ '/wiki/smtp-delivery-evidence/' | relative_url }}).

Connection setup, TLS, SMTP identity and permission to use a particular sender address can all fail separately. For example, Exchange Online documents SMTP AUTH settings at the organization and mailbox levels and supports OAuth for the protocol. Check current tenant configuration, policy and supported authentication method before attributing a rejection to a bad password.

## 3. Separate failure and misuse signals

| Observation | Likely stage | What to verify |
| --- | --- | --- |
| Timeout before greeting, or TLS protocol error immediately after connect | TCP connectivity, listener role or mismatch between implicit TLS and STARTTLS | Intended service, port and which side is expected to speak first |
| STARTTLS absent even though required | Initial EHLO or wrong endpoint; an intermediary may have altered capabilities | Compare the expected listener configuration and observations from approved capture points. Stop the submission attempt without sending credentials. |
| Certificate chain or name validation fails | TLS peer verification | Configured hostname vs certificate names, trust store, time, certificate and any authorized proxy |
| `535` at AUTH | Authentication failure at the server that emitted the reply | Enabled mechanisms, account state, submission policy and auth logs. Identify the mechanism without retaining its payload. |
| AUTH succeeds, but sender or message is rejected later | Authorization or submission policy | Envelope sender and intended app identity, send permissions, later SMTP reply and queue result |

A malicious intermediary could interfere with opportunistic upgrade or present an untrusted endpoint. Keep the transport requirement and expected hostname enforced. Conversely, a verified connection and authenticated session can still carry unauthorized traffic if credentials or tokens are misused. Compare submission rate, recipient patterns, app identity and approved network origins to normal behavior. A changed IP, a `535`, or a spike alone is an investigation lead.

## 4. Collect evidence and respond

- **Client and gateway:** Retain UTC event time, configured destination name and port, TLS mode, trust decision and failure class. Capture negotiated version and certificate identity or fingerprint where your tooling exposes them. Keep pre- and post-TLS capabilities distinct. A passive network sensor without TLS decryption cannot read SMTP commands inside TLS. Avoid collecting AUTH payloads, OAuth tokens or email content in routine diagnostics.
- **Submission service:** Correlate timestamps, connection or session ID, authenticated identity, envelope sender and recipients as allowed, SMTP reply stage, and local queue or message-trace identifier. Confirm log availability, retention, and clock offsets. Auth or submission logs may be separate from relay or mailbox logs.
- **Triage and response:** Compare with recent certificate rotation, app or tenant policy changes, and the intended endpoint. Escalate a sourced authentication anomaly separately from transport errors. Scope the affected messages with confirmed submission evidence. If credential misuse is supported, follow the organization's response process to contain the app identity and review sent mail. Check whether unauthorized submissions actually entered the queue before claiming an impact.

## 5. Run seven loopback checks

Download [smtp_submission_tls_lab.py]({{ '/assets/labs/smtp_submission_tls_lab.py' | relative_url }}). Use an authorized host with Python 3.12 or compatible, OpenSSL 3.x and permission to bind IPv4 loopback. The script creates a disposable certificate for `localhost` and binds only to `127.0.0.1` on OS-assigned ports. Its trusted client uses only the explicit temporary certificate for this test. The negative control uses an empty trust context with verification enabled. No real credentials or mail are submitted. AUTH appears only as a synthetic EHLO capability. The test server implements a small SMTP handshake subset and no authentication mechanism or mail delivery.

```sh
python3 smtp_submission_tls_lab.py
```

| Control | What should happen |
| --- | --- |
| Verified STARTTLS | First EHLO advertises STARTTLS. The client discards old capabilities and a fresh EHLO sees the synthetic AUTH feature. |
| Verified implicit TLS | TLS completes before the SMTP greeting. |
| Implicit client against STARTTLS listener | Protocol error because the listener sends a plaintext SMTP greeting. |
| Plain client awaiting an implicit TLS server | Timeout waiting for an SMTP greeting that requires TLS first. |
| Untrusted certificate and wrong hostname | Both tested cases fail certificate verification. |
| STARTTLS required but absent | Client rejects the attempt without authenticating. |

Expect `7 controls passed.` If the script cannot run, check `python3 --version`, `openssl version`, localhost name resolution and loopback permissions. A negative result is expected only for the named control. Recheck TLS mode and the certificate trust/name setup if either positive control fails. The published test ran on Linux with Python 3.12.16 and OpenSSL 3.5.9. Exchange Online behavior and SMTP AUTH beyond capability advertisement were reviewed in documentation.

## 6. Check your understanding

1. **Why does a plaintext client time out on an implicit TLS listener?** The client waits for SMTP text while the listener waits for a TLS handshake.
2. **How do you determine available AUTH mechanisms after STARTTLS?** Validate TLS and issue a fresh EHLO. The pre-TLS list is not authoritative for the new session.
3. **Does successful SMTP authentication prove that the recipient got the message?** No. Check message acceptance and the queue record, then trace relay and mailbox results.

Complete the chapter when you can draw both handshake orders, classify all seven controls and identify the next evidence source after a verified submission.

## Official references

Reviewed 2026-12-03. The 2002–2018 standards define roles and handshakes. Use the later TLS version guidance and current provider requirements for deployed systems.

- IETF. [RFC 6409 Message Submission, November 2011](https://www.rfc-editor.org/rfc/rfc6409.html) · [RFC 3207 STARTTLS, February 2002](https://www.rfc-editor.org/rfc/rfc3207.html) · [RFC 4954 SMTP AUTH, July 2007](https://www.rfc-editor.org/rfc/rfc4954.html).
- IETF. [RFC 8314 TLS for email submission, January 2018](https://www.rfc-editor.org/rfc/rfc8314.html) · [RFC 8997 minimum TLS version update, March 2021](https://www.rfc-editor.org/rfc/rfc8997.html).
- [Python 3.12 smtplib documentation](https://docs.python.org/3.12/library/smtplib.html) · [Microsoft Learn, Exchange Online SMTP AUTH configuration](https://learn.microsoft.com/en-us/exchange/clients-and-mobile-in-exchange-online/authenticated-client-smtp-submission).

Next · [SMTP delivery from queue to mailbox]({{ '/wiki/smtp-delivery-evidence/' | relative_url }})  
Related · [TLS handshake evidence]({{ '/wiki/tls-handshake-evidence/' | relative_url }})

[SMTP PIPELINING and ordered replies]({{ '/wiki/smtp-pipelining-reply-evidence/' | relative_url }}) shows how to align grouped commands to logical replies and separate recipient decisions from final acceptance.
