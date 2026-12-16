---
title: "TCP ECN Evidence · Read Congestion Marks and Feedback"
description: "Separate TCP ECN negotiation, IP congestion marks and endpoint feedback. Decode sample header bytes and compare two capture points."
category: network
tags: [TCP, ECN, Wireshark, Packet Capture, Network Monitoring, Blue Team]
level: Beginner
updated: "2026-12-16"
translation_url: /ko/wiki/tcp-ecn-evidence/
---

A TCP trace shows rising latency and ACKs with an ECN flag. Did the network drop packets, or did it mark congestion and still deliver them? Start by identifying which signal you saw and where it was captured.

## 1. Two header layers, three kinds of evidence

**Explicit Congestion Notification (ECN)** lets capable endpoints learn about congestion from a mark on a delivered IP packet. A router or other network node with suitable queue management can set a congestion mark instead of dropping an ECN-capable packet. ECN does not remove all packet loss. TCP endpoints negotiate how they will send feedback. In **classic TCP ECN**, the receiver uses the TCP **ECE** flag to echo congestion. The sender uses **CWR** to signal that it responded. The sender's actual congestion window is endpoint state, distinct from the advertised TCP receive window.

The low two bits of the IPv4 DS field or IPv6 Traffic Class carry the same four ECN codepoints. The other six bits carry DSCP, which is a separate marking.

| Signal | Meaning in scope | What it cannot establish by itself |
| --- | --- | --- |
| IP `00` · Not-ECT | Packet is not marked ECN-capable | That the entire TCP connection failed ECN negotiation |
| IP `10` · ECT(0) | ECN-capable marking on this packet | That a queue actually experienced congestion |
| IP `01` · ECT(1) | Distinct ECN-capable codepoint, also used by L4S under RFC 9331 | That an end-to-end L4S service is functioning |
| IP `11` · CE | This observed IP header says Congestion Experienced | Which device marked it, or how many packets were dropped |
| TCP ECE / CWR | Setup or feedback signals under classic TCP ECN | Queue depth, actual window size or a count of CE marks |

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/tcp-ecn-evidence-en.svg' | relative_url }}" alt="A sender sends ECT data. Between two capture points a congested queue can mark the packet CE. The receiver can echo congestion in a TCP ACK, and the sender can signal its response with CWR.">
  <figcaption>Classic TCP ECN after negotiation. Direction and capture location determine which part of the exchange is visible.</figcaption>
</figure>

## 2. Follow a normal conversation

This fictional example uses classic ECN without Accurate ECN. Read both directions and tie every packet to the same connection.

1. **Negotiate.** The initiator sends SYN with ECE and CWR both set. A responder accepting classic ECN sends SYN/ACK with ECE set and CWR clear. These are setup flags, with no claim of congestion. A SYN/ACK with neither flag does not accept the classic offer in the simple handshake shown here.
2. **Send and mark.** The initiator sends data with ECT(0). Capture A sees the packet before the relevant path segment. Capture B sees the corresponding packet with CE, and the receiver receives it. Match direction, sequence range, timing and the observation setup before accepting that these are two views of the same packet.
3. **Echo and respond.** The receiver's ACK carries ECE. Under classic feedback, ECE can remain set across ACKs until a CWR is received. Do not count each ECE as a distinct newly marked packet. The sender normally puts CWR on a subsequent new data segment after its congestion response. A receiver-side capture can show the flag arriving. Sender-side telemetry is needed to measure what its congestion control actually did.

The handshake came first, then the IP mark, then feedback. Capture locations and clock offsets can change the apparent ordering in merged traces. Additional packets or independent endpoint evidence may be necessary to tie a particular echoed signal to a mark.

## 3. Treat protocol and observation limits explicitly

RFC 9768 updates TCP feedback and negotiation with **Accurate ECN (AccECN)**. Once negotiated, it uses three TCP header bits as a counter and can use an AccECN option. Applying the classic meanings to those bits can produce a false interpretation. This chapter's exercise covers classic ECN only. For classic-versus-AccECN ambiguity, check the full setup, the dissector version and the relevant RFC. Likewise, RFC 8311 relaxes certain earlier restrictions for separately specified experiments. A baseline observation is not a universal fingerprint for every deployment.

A CE mark can reflect genuine queue pressure. Misconfigured traffic marking, rewriting at a boundary, or a fabricated observation can create misleading evidence. A single mark cannot identify the marking device or an attacker. If captures show a change across a segment, account for NAT, tunnel inner and outer headers, capture loss and clock alignment. Loss, pacing, receiver-window limits and application backpressure can coexist with ECN. Use independent measures before attributing an outage to congestion alone.

## 4. Collect, compare and respond

1. **Establish the connection and mode.** Save authorized traces with interface, clock source, capture loss indicators, timestamps and the connection tuple. Check setup and both directions. Label midstream captures as having incomplete negotiation evidence.
2. **Compare observation points.** Record IP version, ECN codepoint, TCP flag values, direction and sequence range. Match the same transmission across sensors using your capture context; a retransmission can reuse the same sequence range. Do not mix inner and outer tunnel headers. If ECT becomes CE between two matched observations, the pair narrows the marking interval. It does not identify one specific queue if several devices lie between them.
3. **Corroborate symptoms.** Match timestamps with endpoint connection statistics, RTT and retransmission observations, and interface or queue ECN/drop counters when available. Check counter scope, resets and sampling. ECE without a matched CE packet is a feedback observation; the mark could have occurred outside the capture or on another captured packet not yet paired.
4. **Verify changes under controlled conditions.** Compare the same authorized traffic and observation points before and after a queue or policy change. Monitor latency, marked traffic, drops and application outcomes separately. Prefer narrowing which stage changed before adjusting endpoint or network ECN configuration.

For Wireshark 4.x or 5.0, filter an already authorized capture after selecting the connection. `ip.dsfield.ecn == 3 || ipv6.tclass.ecn == 3` finds CE in dissected IP headers. `tcp.flags.ece == 1 || tcp.flags.cwr == 1` finds either TCP flag, including setup packets. Keep the unfiltered trace and inspect SYN/ACK context. Older Wireshark releases may name ECN-Echo `tcp.flags.ecn` instead. The filters were checked against Wireshark's field references and were not run in Wireshark here.

## 5. Offline lab · decode nine header checks

<a href="{{ '/assets/labs/tcp-ecn-header-review.py' | relative_url }}" download>Download the Python ECN lab</a>

Use Python 3.12 in an approved practice directory. The examples are invented header bytes and capture metadata. The program reads no real packets, opens no sockets and writes no files.

```sh
python3 tcp-ecn-header-review.py
```

Expect **nine PASS lines**. The two-point example preserves a nonzero DSCP while changing ECT(0) to CE. The fixture's transmission ID represents a verified observation match and is not a TCP header field. The check rejects a separate transmission even when its sequence and ECN bytes look plausible. Additional cases distinguish setup flags from feedback and guard against using classic TCP logic when an AccECN negotiation bit is present. If a test fails, check the two low bits of the IP field, the TCP SYN/ACK context, the observation point and the packet identity fields. The script demonstrates selected header checks and does not implement TCP, a PCAP parser or an AccECN decoder.

## 6. Check your reasoning

- **SYN has ECE and CWR set. Does that show congestion?** In the classic setup example those flags offer ECN; they are not feedback.
- **The same data packet is ECT(0) at A and CE at B. Can you name the router that marked it?** You can narrow the interval if the packet match and capture points are sound. Device-level counters or more capture points are needed to locate the mark.
- **Several received ACKs carry ECE. How many new marks occurred?** The count is undetermined from classic ECE flags alone. The receiver can echo congestion repeatedly.

Complete the chapter by reproducing the nine checks and describing negotiation, markings, feedback and impact as separate observations. Continue with [TCP ACK and SACK evidence]({{ '/wiki/tcp-sack-evidence/' | relative_url }}) or [packet capture gaps]({{ '/wiki/capture-visibility/' | relative_url }}).

## Official sources

Reviewed 2026-12-16. The Python fixture was executed offline. Wireshark and endpoint behavior were reviewed from documentation.

- [RFC 3168](https://www.rfc-editor.org/rfc/rfc3168.html), September 2001, classic ECN in IP and TCP.
- [RFC 8311](https://www.rfc-editor.org/rfc/rfc8311.html), January 2018, relaxes certain restrictions for separately specified ECN experiments.
- [RFC 9331](https://www.rfc-editor.org/rfc/rfc9331.html), January 2023, L4S use of the ECT(1) identifier. [RFC 9768](https://www.rfc-editor.org/rfc/rfc9768.html), April 2026, Accurate ECN feedback in TCP.
- Wireshark display filter references for [IPv4](https://www.wireshark.org/docs/dfref/i/ip.html), [IPv6](https://www.wireshark.org/docs/dfref/i/ipv6.html) and [TCP](https://www.wireshark.org/docs/dfref/t/tcp.html).
