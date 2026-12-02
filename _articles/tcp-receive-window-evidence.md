---
title: "TCP Receive Window · Distinguish Receiver Backpressure from Loss"
description: "Read the advertised window by direction, recognize a zero-window pause, and corroborate it with Linux socket evidence."
category: network
tags: [TCP, Flow Control, Wireshark, Network Security, Blue Team, DFIR]
level: Intermediate
updated: "2026-12-03"
translation_url: /ko/wiki/tcp-receive-window-evidence/
---

A backup client is connected, but throughput drops to zero. A capture includes repeated ACKs and a probe. Before blaming the network, check whether the receiver advertised that it cannot currently accept new data. This chapter covers TCP flow control in one direction at a time. Both sides may send application data on the same connection.

## 1. Read ACK, raw window and scale together

The **cumulative ACK** gives the next byte sequence number expected in the opposite direction. The **advertised receive window** (`rwnd`) describes the range after that ACK the header sender is offering to accept. For ordinary established traffic, before sequence-number wrap, if B sends an ACK with number `a` and effective window `w`, B offers the half-open range `[a, a+w)` for A-to-B data. This is a sequence-space bound. Some bytes in that range may already be in flight, so `w` is not necessarily the amount of new data A can send immediately.

The TCP header carries a 16-bit **raw window**. When both endpoints exchange the Window Scale option in the handshake, use each endpoint's advertised shift for later window fields it sends. The shifts may differ. Calculate `raw × 2^shift`. A SYN or SYN/ACK window field itself is unscaled. If a complete handshake shows no negotiation, use the raw field. If the handshake is missing, a nonzero effective size may be uncertain. A raw zero remains zero under every scale.

| Signal | Who supplies it? | What it limits or shows |
| --- | --- | --- |
| Receive window (`rwnd`) | The receiver of the data, in its outgoing TCP header | Which range of sequence numbers the receiver offers to accept |
| Congestion window (`cwnd`) | The sender's congestion-control state | How much can be in flight under its congestion algorithm. Measure at the sender if available |
| ACK and SACK | The receiver of the data | What has arrived contiguously or in additional ranges. See [ACK and SACK]({{ '/wiki/tcp-sack-evidence/' | relative_url }}) |

The sender obeys both receiver flow control and its own congestion control. A small receive window, a congestion-limited sender and an application with nothing queued can all produce a quiet flow.

## 2. Follow a normal pause and recovery

In this **synthetic** example, A sends backup data to B. B offered shift 6 in its SYN/ACK, and A also offered scaling. Sequence numbers are relative to one capture. During receipt, B's application briefly stops draining its receive buffer.

| Observation | Interpretation |
| --- | --- |
| B → A, `ACK=1001`, raw `1024` | B offers 65,536 bytes from sequence 1001 through 66536 |
| B → A, `ACK=66537`, raw `0` | B acknowledged progress and offers no new sequence space in this direction |
| A → B, probe, then B → A, same ACK and raw `0` | A checks whether B's window has reopened. B remains reachable at the observation point |
| B → A, `ACK=66537`, raw `512` | B offers 32,768 bytes. The window can reopen without the ACK number advancing |
| A → B, new data, then B's ACK advances | This observation supports resumed TCP delivery on the same flow |

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/tcp-receive-window-en.svg' | relative_url }}" alt="The receiver advertises zero; the sender probes and receives an ACK; the receiver later opens its window and data advances.">
  <figcaption>The ACKs from B describe space for data going to B. A probe can be followed by a zero-window ACK or a window update.</figcaption>
</figure>

Zero-window probes allow recovery even if a window update was missed. Exact timing and probe form can vary by implementation and connection state. A long pause may consume service resources and merit investigation. Legitimate processing delays, paused readers, storage stalls and deliberate misuse can leave similar transport evidence. A zero advertisement alone identifies neither the cause of a receiver stall nor an actor.

## 3. Collect, detect and respond

1. **Identify the leg and direction.** Record endpoints and ports, capture location, flow generation, time base and which side advertised zero. A proxy may terminate TCP and open an independent connection. Diagnose the observed leg first. Collect the handshake and both directions when authorized. Preserve capture loss statistics and note offload or truncated header effects.
2. **Validate the segment evidence.** In Wireshark, with TCP sequence analysis enabled and enough bidirectional context, use the display filter below to find candidates. Inspect packet flags, raw window, window scale and ACK at onset, during the pause and at reopening. These labels are generated by the dissector. Packet ordering and capture gaps can change the labels. `Window Full` concerns a data segment that reaches the advertised bound in Wireshark's analysis. Check the receiver's actual zero advertisement independently.
3. **Correlate on both hosts.** With access to the relevant Linux network namespace, use `ss -tnoi` for TCP socket state, timers and available internals. On the sending side, the `persist` timer identifies the zero-window probe timer. On an established receiver, a sustained receive queue while the application stalls can corroborate the hypothesis. Gather process and service identity, application read/service timing, downstream CPU or storage pressure, and matching timestamps. A socket snapshot cannot tell you which request or code path caused the condition.
4. **Define an actionable signal.** Measure elapsed time from the first observed zero advertisement to a confirmed positive window in the same direction and flow. Account for capture gaps, session end and still-open pauses at the end of the evidence. Compare against the service's normal durations and impact. Treat probe count as supporting detail, and check retransmissions or SACK gaps independently. Both conditions can occur in one flow.
5. **Respond at the demonstrated bottleneck.** If receiver service metrics corroborate a stalled consumer, preserve the relevant evidence and follow that service's incident procedure. Check that queue pressure falls, the advertised window reopens, TCP delivery resumes and the application operation completes. TCP progress and application completion are separate observations.

~~~wireshark
tcp.analysis.zero_window || tcp.analysis.zero_window_probe ||
tcp.analysis.zero_window_probe_ack || tcp.analysis.window_update
~~~

Use this as a **display** filter on an existing capture. This chapter's Linux lab observes transport state through `ss`. The Wireshark field names and heuristics were reviewed against the official documentation.

## 4. Authorized loopback lab · fill, wait, drain

Download <a href="{{ '/assets/labs/tcp_receive_window_lab.py' | relative_url }}" download>tcp_receive_window_lab.py</a>. On Linux with Python 3 and iproute2's `ss`, run:

~~~bash
python3 tcp_receive_window_lab.py
~~~

The script uses one connection on `127.0.0.1` at ephemeral ports, requests a small receiver buffer and queues a fixed 64 KiB payload. It waits for `persist` before starting the receiver's reads. No elevated privileges or external destination are required. Socket operations and the observation loop have time bounds.

| Expected observation | What it supports |
| --- | --- |
| A sender socket in `ESTAB` has queued bytes and `timer:(persist,…)` | The sender has entered zero-window probe timing |
| `Recovered 65536 bytes and observed EOF.` | The receiver consumed exactly the test payload after reads resumed, then saw the sending half close |

The script ran three times with Python 3.12.16, Linux 6.18.64 and iproute2 6.15.0. Each run observed `persist` and delivered the exact payload. `ss` printed a netlink permission warning in the cloud environment while still returning the required row. If no row appears, check `ss` access to socket diagnostics in the current namespace. If there is a row but no `persist` before the deadline, the environment did not reproduce the timer under these conditions. Do not derive a window number or packet timing from the socket snapshot. Inspect an authorized capture separately for those values.

## 5. Check your reasoning

- **Who needs investigation first if B sends window zero to A?** B is the receiver limiting A-to-B data. Verify which application and transport leg B represents.
- **What if the SYNs are missing and the raw window is zero?** The zero still has meaning. The scale for nonzero windows remains uncertain.
- **Can the window reopen while the ACK stays unchanged?** Yes. The receiver can free buffer space without accepting more contiguous bytes yet.
- **Does completion of `sendall()` mean all bytes reached the receiver?** No. The later receiver check in this lab establishes exact delivery.

**Completion criterion.** Explain the 65,536- and 32,768-byte windows in the table, identify the limiting endpoint and reproduce both expected loopback observations. Describe one extra observation needed to attribute the stall to an application.

[Previous · TCP handshake and evidence]({{ '/wiki/tcp-evidence/' | relative_url }}) · [Continue · ACK and SACK evidence]({{ '/wiki/tcp-sack-evidence/' | relative_url }})

## Official references

Reviewed December 3, 2026.

- IETF, [RFC 9293 §3.8.6](https://www.rfc-editor.org/rfc/rfc9293.html#section-3.8.6), August 2022, TCP window management and probing. [RFC 7323 §2](https://www.rfc-editor.org/rfc/rfc7323.html#section-2), September 2014, directional scaling. [RFC 5681 §2](https://www.rfc-editor.org/rfc/rfc5681.html#section-2), September 2009, congestion versus receive windows.
- Wireshark, [TCP Analysis](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvTCPAnalysis.html) and [TCP display fields](https://www.wireshark.org/docs/dfref/t/tcp.html), current manuals at review. Match label behavior to the installed version.
- iproute2, [ss(8)](https://man7.org/linux/man-pages/man8/ss.8.html), current upstream manual at review, timer and socket option definitions.
