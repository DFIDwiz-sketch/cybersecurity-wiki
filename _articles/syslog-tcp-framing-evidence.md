---
title: "TCP Syslog Framing · Investigate Split, Merged and Missing Records"
description: "Distinguish syslog message format from TCP framing and trace collection gaps with a small UTF-8 byte-stream exercise."
category: dfir
tags: [Syslog, TCP, Log Collection, SIEM, DFIR, Blue Team]
level: Beginner
updated: "2026-12-04"
translation_url: /ko/wiki/syslog-tcp-framing-evidence/
---

**Learning goal.** Explain why one network read can contain several log messages or only part of one. Decide whether a collection gap starts at the source, the framing decoder or the downstream parser. Review [TCP connection evidence]({{ '/wiki/tcp-evidence/' | relative_url }}) for the transport layer.

## 1. A syslog message needs a boundary on a byte stream

**Syslog** carries event messages from an originator, sometimes through a relay, to a collector. A **message format** determines what is inside an event. RFC 5424 describes fields such as priority, version, timestamp, hostname, app name, process ID, message ID, structured data and a message body. **Framing** tells a receiver where one encoded message ends and the next begins. TCP delivers an ordered byte stream to the receiver. A TCP segment, a sender's write call and a receiver's read call each have their own boundaries.

| Layer or method | How the receiver interprets it | Evidence and limits |
| --- | --- | --- |
| RFC 5424 message | Header, structured data and optional message body | Inspect the whole message after framing |
| RFC 6587 octet counting | ASCII decimal count, one ASCII space, then that many message bytes | Count bytes of the encoded message. Exclude the count and space |
| RFC 6587 non-transparent framing | A trailer, commonly LF, marks the end | Sender and receiver must agree on the delimiter. A delimiter in the content can create ambiguity |
| RFC 5425 syslog over TLS | TLS protects the hop under the chosen authentication policy. Syslog messages are still octet-counted within the protected stream | A passive capture usually cannot read the body or count prefix. Corroborate with authorized receiver evidence |

RFC 6587 is a Historic description of legacy TCP practices. For protected syslog, RFC 5425 describes the TLS mapping. RFC 9662 updated its cipher-suite requirements in October 2024. Use current implementation guidance for cryptographic policy. Port numbers are clues. Verify the actual transport and framing at **each hop** since a relay can change either.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/syslog-tcp-framing-evidence-en.svg' | relative_url }}" alt="The sender adds a byte length, the receiver buffers the TCP stream and extracts one message at a time, and parsing and indexing happen afterward.">
  <figcaption>Trust the agreed message boundary when parsing. Reads can end inside the prefix or message.</figcaption>
</figure>

## 2. Follow two ordinary service messages

At 01:30 UTC an approved health job emits `LAB-A` and `LAB-B`. The second message body says `점검 완료`. In the fixture below, the complete encoded `LAB-B` syslog message is 69 bytes and becomes 59 Unicode code points when decoded, including the UTF-8 byte order mark. The length prefix on the wire is `69 ` followed by all 69 bytes, including the header, structured-data placeholder and body. The collector must finish accumulating those bytes before parsing that message.

| Observation | What to conclude |
| --- | --- |
| Both messages arrive during one read | The decoder should extract two complete records |
| The prefix or UTF-8 content crosses read boundaries | The decoder should buffer until the entire message is available |
| EOF occurs before the final message is complete | Earlier complete frames remain valid. Record the unfinished frame with context |
| The collector expects LF, but the sender is using only length framing | The collector might wait, drop bytes at close or expose a framing error depending on product behavior |

The illustrative wire data is the fixture's own output. In a real investigation, retain actual message IDs with the host, event time, sender IP or authenticated peer and receiver connection. An application can reuse a message ID for a class of messages. It is not necessarily unique. Pair it with independent event identifiers or an authorized canary token when exact matching is needed.

## 3. Turn a mismatch into an investigation

Mismatched framing can merge records, split records or delay parsing even when TCP is connected. Untrusted input containing separator characters can undermine a delimiter-based pipeline. Defensively, preserve original bytes, enforce compatible framing and sender trust, and compare who supplied a field with who forwarded it. A syslog hostname is message content. It can differ from the authenticated network peer, particularly behind a relay. A boundary error alone does not establish tampering.

1. **Map each hop and its effective configuration.** Preserve sender, relay and collector versions, listener, framing, TLS mode, and time range. In rsyslog, review the forwarding action's `TCP_Framing` and the receiving input's octet-counted framing support against documentation for the installed release. Also check size limits, receive errors and the normalized parser. Inspect actual deployment settings when defaults and configurations differ.
2. **Correlate the same benign markers at each stage.** In an approved pipeline test, generate separate usual-format events with unique canary identifiers. Compare source records, receiver output before normalization, queues and the SIEM. Compare two back-to-back records and one with valid multibyte text. For a plaintext legacy hop, an authorized full bidirectional capture can assist stream reconstruction. Preserve interface, UTC, capture length and gaps. For TLS, use endpoint logs or authorized instrumentation before or after encryption. See [capture visibility]({{ '/wiki/capture-visibility/' | relative_url }}).
3. **Separate receipt, parsing and indexing.** TCP acknowledgment or a successful TLS handshake establishes only the relevant transport milestone. It does not acknowledge loading the message into the SIEM. Look for incomplete frames, oversized-message diagnostics, parser rejects, retries, queue delays and index routing. Preserve event time, receive time and index time separately.
4. **Respond to the verified failure.** Coordinate compatible framing or parsing with the pipeline owner and change it in an approved window. Preserve raw or rejected samples as policy permits before restarts or replay. Verify the same controls after recovery and check how duplicate submissions are handled. Mask private payloads in case notes. Never infer the actor from a partial record.

## 4. Offline lab · frame two synthetic records

Save <a href="{{ '/assets/labs/syslog-tcp-framing-evidence/review-syslog-frames.py' | relative_url }}" download>review-syslog-frames.py</a> in a directory you control. Use Python 3.9 or newer. The script generates two harmless, RFC 5424-style messages in memory and passes bytes to a small decoder in different read sizes. It opens no sockets and processes no external input.

```bash
python3 review-syslog-frames.py
```

| Printed check | Expected result |
| --- | --- |
| `LAB-B` length | 69 bytes, 59 decoded characters as counted by Python |
| One read | 2 complete records |
| Three-byte reads | 2 complete records |
| Incomplete end of stream | 1 complete record with the partial frame retained |
| Same stream with an LF-only splitter | 0 delimiters. Neither octet-counted message has a trailing LF |

The decoder's 4096-byte ceiling is an exercise limit. Production transport and product limits must be confirmed separately. If the script runs with a syntax error on an old Python, check `python3 --version`. If an assertion fails using an edited copy, restore the published copy and compare the emitted byte prefix, encoding and omitted final bytes. The last check counts delimiters and does not simulate any specific collector's behavior at EOF.

**Verification scope.** The exercise ran with Python 3.12 against deterministic bytes. TCP segmentation, rsyslog, TLS and SIEM behavior were reviewed from documentation and were not exercised against deployed products.

## 5. Check your reasoning

1. **A read returns half a syslog message. Does the sender need to resend it?** For a live stream, wait for more bytes while enforcing the receiver's safe bounds. If the stream ends early, preserve the incomplete frame as evidence.
2. **The message text looks like 59 characters. What length prefix does the receiver need?** Count the encoded bytes of the full message. The fixture needs 69.
3. **The sender can connect and the receiver sees data, yet the SIEM shows no events. What next?** Check the collector's raw output and framing errors before checking parser, queues and index destination.

**Completion criteria.** Reproduce the five checks and explain the difference between a message format, a transport frame and an indexed event. Identify the additional observation needed to distinguish a framing fault from an indexing gap. See [detection validation]({{ '/wiki/detection-validation/' | relative_url }}).

## Official references

Reviewed 2026-12-04.

- IETF March 2009 standards-track specifications. [RFC 5424 message format](https://www.rfc-editor.org/rfc/rfc5424.html) · [RFC 5425, TLS mapping and octet counting](https://www.rfc-editor.org/rfc/rfc5425.html#section-4.3)
- IETF April 2012 Historic description of legacy TCP syslog framing. [RFC 6587](https://www.rfc-editor.org/rfc/rfc6587.html#section-3.4)
- IETF October 2024 update to cipher-suite requirements for secure syslog. [RFC 9662](https://www.rfc-editor.org/rfc/rfc9662.html)
- rsyslog 8 documentation as viewed on the review date. [Forwarding output](https://docs.rsyslog.com/doc/configuration/modules/omfwd.html) · [TCP input framing support](https://docs.rsyslog.com/doc/reference/parameters/imtcp-supportoctetcountedframing.html)

After confirming message boundaries, use [Syslog timestamp evidence]({{ '/wiki/syslog-timestamp-evidence/' | relative_url }}) to distinguish a header timestamp from receipt at a relay or collector.

## Continue learning

[Syslog Structured Data Evidence]({{ '/wiki/syslog-structured-data-evidence/' | relative_url }}) explains how to trace a structured parameter from the received frame to the SIEM index.

[Trace rsyslog queue pressure and delivery after framing]({{ '/wiki/rsyslog-queue-delivery-evidence/' | relative_url }})
