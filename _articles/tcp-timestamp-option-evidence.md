---
title: "TCP Timestamp Option · Read TSval, TSecr, and PAWS Evidence"
description: "Separate TCP endpoint ticks from capture time, trace delayed ACK echoes, and assess apparently stale timestamps without overclaiming packet drops."
category: network
tags: [TCP, Wireshark, Network Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-14"
translation_url: /ko/wiki/tcp-timestamp-option-evidence/
---

A TCP packet may carry a timestamp even when the host's wall clock is wrong. You may also see an ACK that echoes the timestamp of the first of two data segments. Both are ordinary observations. The TCP timestamp option helps endpoints estimate round-trip time and recognize sufficiently old duplicate segments. To interpret it in a capture, first identify whose clock produced each value and where the packet was observed.

Start with [TCP connections and packet evidence]({{ '/wiki/tcp-evidence/' | relative_url }}) if SYN, ACK, and sequence numbers are new to you.

## Identify the values and the connection

| Field or state | Who supplies it? | How to use it |
| --- | --- | --- |
| `TSval` | The sending endpoint's 32-bit TCP timestamp clock | Compare values from one sender within one connection. Tick rate and starting offset may vary. |
| `TSecr` | The sender echoes a selected timestamp previously received from its peer | Interpret on segments with ACK set. Find candidate `TSval` values in the opposite direction. A repeated tick can match several packets. |
| Capture timestamp | The capture system, with its own clock and tap position | Measure intervals between frames at that observation point. Compare sensors only after checking clock alignment and precision. |
| `TS.Recent` | The receiver's stored timestamp state for this connection | It drives echo selection and the age check described by RFC 7323. It is internal state, which a trace only helps infer. |

In the usual client/server handshake, the client can advertise the timestamp option (`TSopt`) in its SYN. The server can advertise it in SYN-ACK if it received the option in the SYN. When both legs carry it, RFC 7323 requires it for subsequent non-RST segments. RST handling has separate rules. At a midstream tap, the presence of the option is visible even when negotiation history is unavailable. If a segment lacks the option after a fully observed negotiation, inspect the transport path and capture first. RFC 7323 says receivers should silently drop such non-RST segments, while an analyst must still establish what reached the receiver and what its implementation did.

<figure>
  <img src="{{ '/assets/diagrams/tcp-timestamp-option-en.svg' | relative_url }}" width="640" height="400" alt="The client SYN offers timestamp 1000 and the server SYN-ACK echoes it. Client data timestamps 1008 and 1009 are covered by one server ACK, which echoes 1008. The capture timestamps come from a separate sensor clock.">
  <figcaption>Direction tells you whose clock to use. An ACK can cover both data segments and echo the earlier segment’s timestamp.</figcaption>
</figure>

## Work through a delayed ACK

The following frames are synthetic. Sequence and ACK values are illustrative absolute byte positions. The tap is near the client and all times come from that tap.

| Capture offset | Direction and TCP observation | TSval | TSecr |
| --- | --- | ---: | ---: |
| 0 ms | Client → server, SYN, seq 1000 | 1000 | ignored |
| 5 ms | Server → client, SYN-ACK, ack 1001 | 700000 | 1000 |
| 6 ms | Client → server, ACK | 1006 | 700000 |
| 8 ms | Client → server, 100 bytes starting at seq 1001 | 1008 | 700000 |
| 9 ms | Client → server, 100 bytes starting at seq 1101 | 1009 | 700000 |
| 39 ms | Server → client, cumulative ACK 1201 | 700034 | 1008 |

An ACK of 1201 says the server is acknowledging bytes through 1200 in order. The echo of 1008 associates the response with the earlier eligible segment in this delayed-ACK example. Under the RFC echo selection rule, the first data segment can update `TS.Recent` because its sequence is at the last ACK sent. The next starts beyond that ACK, so the echo can stay at 1008 until the receiver acknowledges the two segments. Reordering or a filled gap needs sequence and ACK context as well. The echo field alone does not identify the most recently arrived frame.

Near the client, 39 − 8 gives a **31 ms observed interval** from the first data frame to that ACK. This includes any ACK delay and depends on the tap position. It does not isolate network propagation or reveal the endpoint's smoothed RTT. With RTTM (round-trip time measurement), the endpoint can use a suitable echoed timestamp with its own clock and sampling rules. Subtracting `TSecr` from the same packet's `TSval` generally mixes the two endpoints' clocks. Even where the ticks track milliseconds within this fixture, their starting values are independent.

## Understand what a stale timestamp means

PAWS (Protection Against Wrapped Sequences) helps a receiver distinguish older duplicate segments when TCP sequence numbers can be reused after wrapping. The timestamp comparison is also modular. With a sufficiently recent receiver baseline and the RFC's other conditions, a timestamp can be older even though it is numerically larger. Across the 32-bit boundary, `4294967294 → 2` is four ticks forward. Values exactly half the space apart do not establish an ordering using the RFC's less-than relation. Long-idle connections can invalidate the saved state, so a passive reviewer cannot use an old baseline forever.

A repeated or apparently decreasing `TSval` can reflect normal reordering, retransmission or duplication, wraparound, capture placement, a distinct replacement connection, or a middlebox that terminates TCP. PAWS is a transport safeguard. It does not cryptographically authenticate a host, rule out malicious traffic, or make the wire value a reliable OS fingerprint. A stack can add an offset. For example, the Linux kernel documentation describes an offset per connection for `tcp_timestamps=1`. Record deployed settings if available and avoid inferring uptime or actor identity from one packet.

## Collect and triage a discrepancy

1. **Establish scope.** Preserve the capture, interface, observation side, sensor time source, snap length, and drop counters if available. Capture both directions and the handshake for an authorized connection. Include enough bytes for the full TCP header and its options. When only a flow summary is available, mark the option history unobserved.
2. **Separate connections and clocks.** In Wireshark, select an observed `tcp.stream` value to keep the analysis in one connection as interpreted by that dissector. Within it, inspect `tcp.options.timestamp.tsval` and `tcp.options.timestamp.tsecr`. Using `tcp.options.timestamp.tsval` alone shows only frames that decoded with the field. Clear that filter to check missing options, SYN retransmissions and RSTs. Stream numbers are local to a capture. Across captures, align endpoints, ports, sequence ranges, time windows and any proxy boundary.
3. **Compare before alerting.** For each suspect frame, note direction, TCP flags, sequence and ACK numbers, wire option values, captured versus original length, and frame time. Find eligible echo candidates on the other leg. Look for the same pattern on a known-good connection over the same path. A drop counter can establish sensor pressure, while a truncated frame can explain missing fields. Neither says which missing frames carried a timestamp. If the path terminates TCP, compare both sessions independently.
4. **Record the evidence required for a drop claim.** A passive trace can show an apparently old option value and lack of observed ACK progress. Confirm its delivery with a receiver-side capture, and seek endpoint evidence that can link a rejection to timestamp checking in the deployed stack. Retransmission or an ACK plateau can have multiple causes. Escalate repeated, independently corroborated changes in negotiation or behavior to network and endpoint owners and keep the reference trace with the case.

For multiple observation points, use [PCAPNG timestamps and clock alignment]({{ '/wiki/pcapng-timestamp-evidence/' | relative_url }}). The Wireshark display field names here are documentation-reviewed. No live endpoint drop was induced or validated.

## Run an offline analysis exercise

In an environment you own or have permission to use, open the [Python exercise download]({{ '/assets/labs/tcp-timestamp-option-evidence.py' | relative_url }}). Use Python 3.9+ and run from the directory containing it. The script uses built-in synthetic frame summaries and integer examples. It opens no sockets and creates no packets.

```bash
python3 tcp-timestamp-option-evidence.py
```

Expect 10 `PASS` lines and `10 synthetic cases passed.` The exercise checks an option on both handshake legs, SYN-only advertisement, partial capture, truncation, a delayed ACK echo, repeated ticks with multiple candidates, ignored echo without ACK, forward wrap, an older timestamp, and the exact half-space case. Echo matching reports earlier matching frame numbers. It does not reconstruct the receiver's eligibility or RTT estimator. The arithmetic tests compare two supplied values without modeling PAWS baseline aging. If a case fails, inspect the fixture's direction, ACK flag and option presence first, then check the modular difference against `2^31`.

## Check your understanding

1. **The last frame seen from the client carries 1009 and the server echoes 1008. Did the server necessarily lose the second segment?** No. ACK 1201 covers both example ranges. The echo rule can retain the earlier segment’s timestamp.
2. **One trace starts midstream and shows timestamp values, then one frame has no decoded option. What was negotiated?** Negotiation remains unobserved. Inspect frame length, flags, possible capture loss, endpoints and middlebox behavior before attributing the omission.
3. **The same sender progresses from 4294967294 to 2. Is 2 older?** The modular difference is four ticks forward. Check connection identity and baseline age before drawing any PAWS conclusion.
4. **Can 31 ms in the example be reported as the application's processing time?** It is the observed interval from data to acknowledgement at the tap. It includes network and ACK behavior and does not measure the application.

Finish when you can label the two endpoint clocks and the sensor clock, reproduce the 10 cases, and write a finding that names both what a capture establishes and what still needs receiver-side evidence.

## Official references

Reviewed 2026-12-14. Sources cover the September 2014 TCP extensions standard, the August 2022 base TCP specification, and the live Linux and Wireshark references.

- Negotiation, RTT measurements and PAWS. [IETF RFC 7323 §§3–5](https://www.rfc-editor.org/rfc/rfc7323.html#section-3)
- TCP sequence and acknowledgement semantics. [IETF RFC 9293 §3](https://www.rfc-editor.org/rfc/rfc9293.html#section-3)
- Timestamp configuration and offset behavior. [Linux kernel IP sysctl reference](https://docs.kernel.org/networking/ip-sysctl.html)
- TCP display fields, including TSval and TSecr. [Wireshark TCP display filter reference](https://www.wireshark.org/docs/dfref/t/tcp.html)
