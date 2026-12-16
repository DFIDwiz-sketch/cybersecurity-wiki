---
title: "Email MIME Attachment Evidence · Hash the Right Bytes"
description: "Preserve the original message, map its MIME parts, and compare decoded attachment hashes without opening or executing files."
category: network
tags: [Email Security, MIME, DFIR, Blue Team, Phishing]
level: Beginner
updated: "2026-12-16"
translation_url: /ko/wiki/email-mime-attachment-evidence/
---

Two employees report the same attachment name. Their exported messages have different SHA-256 values. Before deciding whether they received different content, identify what each hash represents. The whole message can differ while the bytes of one attachment match exactly.

## 1. Map the message and the attachment

An **original message export**, usually saved as `.eml`, contains headers and a body. The sender, recipients, `Received` fields and MIME structure are all part of the exported bytes. Some acquisition tools rewrite headers or normalise line endings. Record the source and export method, and calculate SHA-256 on the unmodified file you actually acquired. An export hash identifies that artifact. It does not establish that the export is identical to what originally crossed the wire.

**MIME** describes how a message carries text and other content. A `multipart` entity uses boundary lines to separate its children. Each child can have its own headers and can itself contain more parts. For a leaf part, `Content-Type` supplies the declared media type, `Content-Disposition` can signal presentation such as `attachment` or `inline`, and a filename parameter suggests a display or storage name. RFC 2231 specifies ways to encode and extend parameter values such as names. Use a MIME parser rather than splitting the message at a string that happens to resemble a boundary.

**Content-Transfer-Encoding** describes a representation such as Base64 or quoted-printable. Decode that representation before hashing the attachment. Base64 is an encoding. The decoded bytes are the comparison input. Character-set conversion, line-ending rewriting, archive extraction or format conversion changes the input and needs a separately labelled derived hash. Save the original export even when you can decode the payload.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/email-mime-attachment-evidence-en.svg' | relative_url }}" alt="The same preserved message is hashed as acquired and parsed into MIME parts. A selected leaf part is transfer-decoded and its decoded bytes are hashed separately.">
  <figcaption>Whole-message and decoded attachment hashes answer different questions. Record which part and which acquisition point produced each value.</figcaption>
</figure>

## 2. Know what the fields establish

| Artifact or field | What it tells you | What to check next |
| --- | --- | --- |
| SHA-256 of the acquired .eml | Byte identity of this export | Source, acquisition time and any export transformations |
| Sender-supplied filename, media type and disposition | How the message describes or presents the part | Part path, decoded size and safe content identification |
| SHA-256 of decoded leaf bytes | Byte identity of that payload within the scope of the decoder | File hash from the gateway, mailbox or endpoint using the same algorithm |
| Authentication or sandbox result | What a particular control evaluated at a point in time | Control scope, policy and evidence of delivery, opening or execution |

A file described as `inline` can still contain bytes worth investigating. A filename and media type are declarations, and two parsers or clients may handle a malformed message differently. A hash mismatch can reflect transformation or a different MIME part; a hash match shows byte identity, not safety, sender identity or execution.

## 3. A normal example and an investigation decision

In the fictional lab, both copies contain a small text attachment with exactly the same bytes. One represents it as Base64, the other as quoted-printable. Their raw SHA-256 values differ and their decoded SHA-256 values match. A separately renamed copy still matches the decoded hash. A different benign text payload with the original filename yields a different decoded hash. This is why matching by name alone can merge distinct files, and matching only the whole export can miss identical attachments.

In an investigation, a gateway could insert a banner or replace an attachment. The journal, quarantine, mailbox and endpoint may then expose different artifacts. A compromised legitimate account can also send messages with passing domain authentication. Check the actual object and the user's interaction before drawing conclusions. Where parser defects or multiple competing interpretations appear, preserve the raw sample, note the tool and version, and use an approved secondary parser or sandbox. Treat uncertain decoding as a gap in evidence.

## 4. Collect, correlate and respond

1. **Preserve the message and its provenance.** Obtain the approved raw export from the mailbox, journal or gateway. Record acquisition point, recipient, UTC time, original system identifiers and raw SHA-256. Avoid forwarding as a substitute for preservation. Headers such as `Message-ID` can repeat or be sender-supplied. Correlate with the provider's transport identifiers and recipient-specific trace.
2. **Inventory MIME parts without launching content.** Record the part path, disposition, display filename, declared media type and transfer encoding. Record decoded size and algorithm with the hash only when decoding is reliable. Treat unsafe names as evidence text, never as extraction paths. Archive children, embedded messages and linked cloud documents need separate identification and collection.
3. **Match like with like.** Use the same digest algorithm over the same file representation at both observation points. A SHA-1 from a gateway cannot be compared directly with a SHA-256 from the lab. In Microsoft Defender XDR, `EmailAttachmentInfo` covers mail processed by Defender for Office 365. When available, correlate `NetworkMessageId`, recipient, time and file fields with the corresponding email event and the same artifact. Microsoft notes that `SHA256` is usually unpopulated in this table. An empty digest is missing telemetry. Where SHA-1 is the only recorded value, treat it as a correlation lead and obtain matching SHA-256 evidence when possible. This is a documentation example, not an executed tenant query.
4. **Establish the outcome.** Use gateway and mailbox records for delivery or quarantine and endpoint/application records for file creation, opening or execution where collected. A delivered message and a matching downloaded file address different stages. When action is warranted, preserve samples and investigate the verified artifact and recipients within approved scope before remediation. Record what each vantage point did and did not capture.

## 5. Offline lab · compare six inert message samples

<a href="{{ '/assets/labs/email-mime-attachment-lab.py' | relative_url }}" download>Download the Python attachment lab</a>

Use Python 3.12 and an approved scratch directory. The script uses only the standard library. Its sample attachments are inert text. It does not write decoded attachments, render an email or use the network. The inspector limits input size and describes malformed examples as undecodable. This teaching tool is for the supplied examples and does not replace a hardened analysis environment for arbitrary mail.

```sh
python3 email-mime-attachment-lab.py --self-test
python3 email-mime-attachment-lab.py --write-fixtures mime-lab
python3 email-mime-attachment-lab.py --inspect mime-lab/base64.eml
python3 email-mime-attachment-lab.py --inspect mime-lab/quoted-printable.eml
```

The first command should report **eight PASS checks**. The next creates a new directory and refuses to overwrite an existing one. For the two inspection commands, compare `message_sha256`, `transfer_encoding` and `decoded_sha256`. The first two fields should differ and the decoded hash should match. The renamed and inline fixtures keep the same decoded bytes. The changed fixture differs despite the same name. With `malformed.eml`, expect a parse defect and a null decoded hash. If results differ, check that you are hashing the intended level, using the unmodified fixture, and preserving the binary result of decoding. Do not re-save the payload as text to make the digests match.

## 6. Check your reasoning

- **Same decoded SHA-256 and different .eml hashes. What matches?** The specific decoded MIME parts match. The exported message bytes differ.
- **An attachment hash matches a mailbox copy and the gateway says delivered. Did a user execute it?** Those observations support payload identity and delivery. An execution claim needs endpoint or application evidence.
- **A parser returns some bytes even though Base64 is malformed. Should they be the definitive attachment hash?** Record the defect and retain the original. A second approved decoder can help explain the discrepancy; any uncertain output needs a clear label.

You have completed the chapter when you can reproduce the eight checks, point to the exact bytes behind either digest, and state the additional evidence required for a delivery or execution claim. See [email sender authentication]({{ '/wiki/mail-auth-evidence/' | relative_url }}) for sender identity and [DKIM body hash evidence]({{ '/wiki/dkim-body-hash-evidence/' | relative_url }}) for a deliberately different hash over a canonicalized message body.

## Official sources

Reviewed 2026-12-16. The MIME RFC dates below identify the underlying standards. The Python lab was executed on Python 3.12. Microsoft Defender XDR behavior was reviewed from its published schema.

- [RFC 2045](https://www.rfc-editor.org/rfc/rfc2045.html) and [RFC 2046](https://www.rfc-editor.org/rfc/rfc2046.html), November 1996, define transfer encoding and MIME body types.
- [RFC 2183](https://www.rfc-editor.org/rfc/rfc2183.html), August 1997, defines Content-Disposition and treats the filename as a suggestion. [RFC 2231](https://www.rfc-editor.org/rfc/rfc2231.html), November 1997, covers MIME parameter encoding and continuations.
- [RFC 5322](https://www.rfc-editor.org/rfc/rfc5322.html), October 2008, defines the Internet Message Format.
- [Python 3.12 email parser](https://docs.python.org/3.12/library/email.parser.html), [Message decoding](https://docs.python.org/3.12/library/email.compat32-message.html#email.message.Message.get_payload) and [parser defects](https://docs.python.org/3.12/library/email.errors.html).
- [Microsoft Learn EmailAttachmentInfo schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-emailattachmentinfo-table), maintained Microsoft Defender XDR reference.
