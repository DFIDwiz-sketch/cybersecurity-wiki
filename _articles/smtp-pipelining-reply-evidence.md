---
title: "SMTP PIPELINING · Match Ordered Replies to the Right Recipient"
description: "Reconstruct SMTP command and reply groups, handle multiline replies, and distinguish DATA readiness from a receiving hop's final acceptance."
category: network
tags: [SMTP, Email Security, Network Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-14"
translation_url: /ko/wiki/smtp-pipelining-reply-evidence/
---

An SMTP relay can return several replies close together. If two `RCPT TO` commands were outstanding, a `250` next to a `550` can represent two different recipients. A capture or log parser that associates replies by timing, packet boundaries or status code can put the rejection on the wrong recipient. This chapter shows how to reconstruct what a single SMTP hop actually decided.

See [SMTP delivery evidence]({{ '/wiki/smtp-delivery-evidence/' | relative_url }}) for the complete relay-to-mailbox path. Here **envelope recipient** means an address submitted via `RCPT TO`, independent of the message's displayed `To:` header. A **reply** is one logical SMTP response, potentially spread across several lines.

## Establish the session state

A server advertises `PIPELINING` in a successful `EHLO` reply. A client that sees it can send permitted groups of commands without waiting for each reply before sending the next command. The replies still correspond to the issued commands in order. In a common group, the client sends `MAIL FROM` and one or more `RCPT TO` commands, then sends `DATA` last. `DATA` is a state boundary. Wait for `354` before sending message content. The end-of-data indicator has a separate final reply. The examples use `DATA` and its end-of-data reply.

Read the ordered TCP byte streams in both directions. In a multiline reply, a line beginning with a three-digit code and hyphen continues the logical response. A line with that code and a space closes it. Receivers should also be prepared for a closing code without text. Count the finished logical reply once. Do not match by response text or code and do not count TCP segments as commands. Exclude the initial server greeting from the command queue. Establish the transaction boundary before matching later replies.

<figure>
  <img src="{{ '/assets/diagrams/smtp-pipelining-reply-en.svg' | relative_url }}" width="640" height="420" alt="The client sends MAIL, two RCPT commands and DATA. In order the server returns 250, 250, 550 and 354. The first recipient is accepted at RCPT, the second is refused. After content and end-of-data, a separate 250 confirms acceptance by this receiving hop.">
  <figcaption>Reconstruct ordered commands and logical replies before drawing recipient conclusions.</figcaption>
</figure>

| Evidence | What it establishes |
| --- | --- |
| `250-PIPELINING` in a complete, successful `EHLO` reply | This server advertises pipelining at this point in the session. The extension line is part of the EHLO reply. |
| `250` or `550` aligned to a particular `RCPT TO` | In the example, the server accepts or refuses that envelope recipient at the recipient step. |
| `354` aligned to `DATA` | The server is ready for message content. Responsibility for the message has yet to transfer. |
| `250` after the DATA terminator | The receiving hop accepted responsibility for the message for the accepted recipients in that SMTP transaction. |
| `4xx` or `5xx` after the DATA terminator | The hop did not accept the message for the transaction. Investigate transient or permanent failure according to the actual reply. |
| Incomplete reply or an unobserved boundary | The observed prefix may be useful. Exact alignment beyond the gap or the final decision can remain unknown. |

## Work a normal mixed-recipient conversation

The following is a synthetic summary of a session in which the complete EHLO reply already advertised `PIPELINING`. The client sent these four commands in order without waiting. Addresses are fictional.

| Command position | Command | Matched reply | Interpretation |
| --- | --- | --- | --- |
| 1 | `MAIL FROM:<sender@example.test>` | `250 2.1.0 Sender OK` | The envelope sender was accepted. |
| 2 | `RCPT TO:<alex@example.test>` | `250 2.1.5 Recipient OK` | Alex was accepted at the RCPT step. |
| 3 | `RCPT TO:<robin@example.test>` | `550 5.1.1 Unknown recipient` | Robin was refused at this hop. |
| 4 | `DATA` | `354 Start mail input` | Content may now be transmitted. |

After the client terminates DATA, the relay replies `250 2.0.0 queued as LAB-42`. The relay has accepted responsibility for the message for Alex. Robin's recipient command was refused. A later mailbox placement or quarantine decision requires separate evidence. If the final reply were `451`, Alex's earlier `250` at RCPT would still be observable, but the message would not have been accepted by this hop. If every recipient was refused, still check the actual DATA reply. RFC 2920 explicitly cautions clients against assuming that reply from the recipient results alone.

For `STARTTLS`, RFC 3207 requires it to be last in a pipeline group. When TLS negotiation succeeds, discard extension knowledge obtained before the handshake and use the post-TLS session state. Verify the new EHLO and the server's new response in authorized endpoint logs. An encrypted capture alone cannot show the SMTP command sequence inside that segment. See [submission TLS evidence]({{ '/wiki/smtp-submission-tls-evidence/' | relative_url }}).

## Collect and investigate defensively

1. **Preserve the observation point.** Identify the sending and receiving mail transfer agents (MTAs), connection or session ID, direction, UTC window, and whether the observation was before or after TLS. Collect redacted SMTP transaction records or a capture you are authorized to inspect. Preserve queue IDs on both hops where available, along with the timestamp and the system that assigned each ID. A queue ID is local to its assigning system. Protect recipient addresses and message bodies.
2. **Reconstruct before alerting.** Reassemble both streams or use complete server-side transaction logs. Separate greeting, EHLO, envelope, DATA prompt, end-of-data result and later transactions. Allow a reply to span segments or share a segment with another reply. If capture starts mid-group, the outstanding-command count may be unknown. If there is evidence of missing bytes, avoid pairing across the gap. A final `421` can indicate channel closure while commands remain outstanding.
3. **Cross-check the recipient and message results.** Compare client attempt logs, receiver queue logs and per-recipient records. Verify an approved test with two known recipient outcomes before trusting a parser or extraction rule. Trigger extra review when reported acceptance counts disagree across adjacent logging stages or when several rows map to the same command unexpectedly. A rejection alone does not establish a malicious sender or explain why other recipients did not receive a copy.
4. **Investigate disagreement between systems.** A gateway, downstream server or analyst parser can disagree about command or message boundaries. Treat inconsistent views as a reason to inspect configuration, version, observation gaps and full session context. Preserve original evidence before changing a parser or reprocessing logs. If a live mail-handling discrepancy is corroborated, coordinate with mail operators and scope the impacted route, time and recipients. [Recipient DSN evidence]({{ '/wiki/smtp-dsn-recipient-evidence/' | relative_url }}) extends the timeline beyond this hop.

## Run an offline grouping exercise

[Download the Python lab]({{ '/assets/labs/smtp-pipelining-reply-evidence.py' | relative_url }}). Use Python 3.9 or newer in a self-owned or explicitly approved environment. The lab reviews already separated synthetic command groups and complete reply lines. It does not connect to a mail server, send any commands, or parse a live TCP stream.

```bash
python3 smtp-pipelining-reply-evidence.py
```

Expect 10 `PASS` lines and `10 synthetic cases passed.` The cases cover mixed recipients, multiline replies, truncated or mismatched reply framing, incomplete groups, excess replies, refused DATA, an absent final result, a temporary final failure, and channel closure. The lab assumes the beginning of the command group is known. For a count mismatch, it withholds conclusions about alignment. If results differ, compare the number of logical replies with the known command count and confirm that the separate final DATA response was captured after the terminator.

## Check your understanding

1. **Two `250-` lines followed by one `250 ` line appeared after EHLO. How many replies is that?** One logical reply. The hyphen-marked lines continue it.
2. **Alex got `250` at RCPT and Robin got `550`. The DATA prompt was `354` but there is no final reply in the capture. What can you conclude?** Alex and Robin's RCPT outcomes are known if alignment is complete. Final acceptance of the message is unobserved.
3. **A `250` appears after DATA completed. Did Robin get the message?** Robin was refused in that transaction. Even for Alex, the final `250` establishes acceptance by this hop, not mailbox delivery.
4. **Can you apply the pre-TLS EHLO capability list immediately after STARTTLS?** No. The session state resets after successful negotiation. Establish the post-TLS capabilities independently.

Finish when you can reproduce the ten cases and document both recipient-stage and end-of-data outcomes with the observation point and remaining gaps.

## Official references

Reviewed 2026-12-14. Sources cover the September 2000 pipelining extension, the October 2008 SMTP base specification and the February 2002 STARTTLS extension.

- Group rules, reply order and continuation lines. [RFC 2920](https://www.rfc-editor.org/rfc/rfc2920.html#section-3)
- Envelope stages, DATA, and reply syntax. [RFC 5321](https://www.rfc-editor.org/rfc/rfc5321.html#section-4)
- STARTTLS boundaries and reset of previous session knowledge. [RFC 3207](https://www.rfc-editor.org/rfc/rfc3207.html#section-4)
