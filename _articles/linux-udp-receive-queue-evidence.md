---
title: "Linux UDP Receive Queue · Locate Drops Before the Application Reads"
description: "Distinguish socket receive-queue overflow from packet capture gaps and a truncated application read using Linux evidence."
category: network
tags: [UDP, Linux, Network Monitoring, Packet Capture, Blue Team, DFIR]
level: Beginner
updated: "2026-12-13"
translation_url: /ko/wiki/linux-udp-receive-queue-evidence/
---

A telemetry sender reports success. A receiver-side capture shows its datagrams, but the collector has gaps. The receiver can discard a datagram before the application reads it. To establish where the gap occurred, compare the receiver socket, the process and the capture for the same time window.

## 1. Follow the datagram through the receiver

A **datagram** is a single UDP message. When Linux delivers it to a bound socket, the socket's **receive queue** holds it until the process reads it. `SO_RCVBUF` controls the socket receive buffer limit. Linux doubles the requested setting to account for bookkeeping and reports the effective value through `getsockopt`. The reported byte limit includes kernel accounting overhead, so dividing it by payload size does not give a reliable datagram capacity.

If datagrams arrive faster than the process drains the queue, incoming datagrams can be discarded during enqueue. A different outcome occurs when a datagram **was** queued but the buffer supplied to one `recvmsg` call is too small. The application receives the prefix with `MSG_TRUNC`. The remainder of that datagram does not become the next read. UDP does not retransmit either loss for the application.

<figure>
  <img src="{{ '/assets/diagrams/linux-udp-receive-queue-evidence-en.svg' | relative_url }}" alt="A receiver-side capture can observe the datagram before the socket queue. A full queue can discard it before any app read. A queued datagram can still be truncated by a short recvmsg buffer." width="620" height="354">
  <figcaption>Queue capacity and a single read buffer are separate. Check where each observation was made.</figcaption>
</figure>

| Observation | What it supports | What to compare |
| --- | --- | --- |
| Successful `send` or `sendto` | The local sender accepted the datagram for sending. | Receiver evidence or an application acknowledgment if the protocol has one. |
| Receiver-side packet capture sees a datagram | It crossed that capture point. | Capture placement relative to the destination namespace, socket and application. |
| `SO_RXQ_OVFL` counter rises on that socket | Linux reports additional drops for the socket since creation. | Queue occupancy, namespace counters, workload timing and application sequence gaps. |
| `MSG_TRUNC` from `recvmsg` | A received datagram exceeded this call's data buffer. | Requested buffer size and expected message size. |
| `MSG_CTRUNC` from `recvmsg` | There was insufficient room for ancillary data, such as socket control messages. | The ancillary buffer and which fields were successfully decoded. |

## 2. Compare a healthy period with an incident

These times and values are **synthetic**. A telemetry collector and an independent receiver-side capture both use UTC. The protocol provides a sequence number per sender, which makes matching individual datagrams possible.

| Time | Evidence | Interpretation |
| --- | --- | --- |
| 10:03:01 | The capture and application both show sender X sequences 501–503. The socket queue drains and the drop counter is stable. | Establishes normal delivery for those datagrams. |
| 10:03:18 | The receiver sees sequences 504–523. The collector's event loop is stalled. Socket drop count rises by eight and the application's records lack eight of those IDs. | Supports receiver-side drops for that interval if the socket identity and input path match. A counter delta alone cannot name the eight packets. |
| 10:03:30 | The reader catches up. One subsequent read has `MSG_TRUNC` and the drop count is unchanged. | That read was too short for the queued datagram. Investigate the application's expected message size. |

High traffic from an unapproved source can stress a UDP collector. Legitimate batching, CPU starvation, and a stalled worker can produce similar symptoms. Measure packet rate as well as bytes, correlate the sender or session identities your protocol actually authenticates, and examine processing latency before attributing intent. A UDP source address by itself is an observation about the packet. Its role in sender attribution depends on the path and protocol controls.

## 3. Collect the three views

1. **Application.** Capture message sequence IDs where available, receive timestamps, read buffer size and `recvmsg` flags. When you control the application, enable `SO_RXQ_OVFL` with `setsockopt` and use an ancillary buffer sized for the control messages you request. Decode the `SOL_SOCKET` message of that type as a native unsigned 32-bit value. Later successfully queued datagrams can carry a newer drop count. A quiet socket or discarded ancillary data can delay or hide the new value. Record missing control messages and keep the last valid baseline.
2. **Socket.** Collect socket endpoint, inode and memory fields repeatedly for the same socket lifetime. `ss -m` exposes receive memory (`r`), the receive buffer limit (`rb`) and socket drop count (`d`). The queue can drain between samples, leaving drops behind. With parallel listeners using `SO_REUSEPORT`, examine individual sockets. Grouping by port alone can conceal one overwhelmed listener.
3. **Namespace and capture.** Take absolute snapshots of UDP counters in the receiving network namespace and compute deltas. For IPv4, `UdpRcvbufErrors` supports an enqueue/receive-buffer failure investigation and `UdpInErrors` is broader. Their increments can overlap. A namespace counter includes other sockets. Capture where the relevant traffic crosses the receiver path and document interface, packet filters, loss statistics and clock alignment.

The following examples are read-only and use the fictional bound port 53000. Run them in the receiving Linux network namespace using installed iproute2 and authorized access to socket diagnostics. Some sandboxed environments disallow the netlink access that `ss` needs. `nstat` uses absolute values here and leaves its saved history alone. These commands were reviewed against their documentation.

```sh
ss -u -a -n -m -e '( sport = :53000 )'
nstat -asz UdpRcvbufErrors UdpInErrors UdpNoPorts
```

`UdpNoPorts` can help test a missing listener hypothesis. Inspect the IPv6 counters separately for IPv6 traffic. When a service runs in a container, host and container namespace exports may describe different stacks. Use the [Linux socket identity investigation]({{ '/wiki/linux-socket-scope-evidence/' | relative_url }}) to establish the scope.

## 4. Detect and respond with matched evidence

For each collector, record the UTC window and group socket samples by host, network namespace and socket lifetime. Compare a sustained increase in socket drops with application sequence gaps and receive or processing lag. A rising namespace counter is a lead when you lack socket telemetry. Treat a recreated socket as a new series. With a 32-bit counter, verify continuity and consider wraparound before interpreting a lower value as a reset. Capture loss is a different measurement, taken at the capture engine.

Preserve packet excerpts or sequence summaries, socket diagnostics and application metrics before restarting the collector. For confirmed queue pressure, investigate the reader's stalls or throughput and verify publisher pacing and burst size. Adjusting `SO_RCVBUF` can absorb bursts within a memory budget. It does not make a persistently slow reader keep up. For `MSG_TRUNC`, fix the per-read buffer or the protocol's supported datagram size. Confirm recovery using new socket deltas and a representative end-to-end message stream. Use the [packet capture coverage guide]({{ '/wiki/capture-visibility/' | relative_url }}) when the sensor itself may have missed packets.

## 5. Authorized Linux loopback lab

Run the <a href="{{ '/assets/labs/udp-receive-queue-lab.py' | relative_url }}" download>Python lab file</a> on an approved Linux system with Python 3.10 or newer and loopback sockets permitted. The lab starts two private UDP sockets, binds the receiver to an ephemeral port on `127.0.0.1` and sends a bounded batch of 64 small datagrams. It requires no packet-capture or administrative permissions. If Python lacks the socket constant, the script uses the documented Linux x86-64 UAPI value on x86-64 only.

```sh
python3 udp-receive-queue-lab.py
```

The test first delivers a baseline message. It then sends a batch without reading, drains what was queued and sends one more datagram to read the cumulative drop count. Finally, it requests only four bytes of a ten-byte datagram. The short read sets `MSG_TRUNC` while the prior socket drop count stays the same. On Linux 6.18.64 x86-64 and Python 3.12, the effective receive buffer was 8192 bytes, six batch datagrams were read and 58 drops were reported. In a separate run we also read the namespace's /proc counters. RcvbufErrors and InErrors each rose by 58. These are overlapping measures. The exact count can vary. The lab requires at least one full read and one drop in the batch, with the total accounting for all 64 sends. It prints `PASS` when all three checks hold.

If it reports no drops, check the effective buffer and whether the expected batch ran without concurrent reads. If it reports a missing control message, verify platform support, the post-drain message and ancillary buffer size. A timeout or socket permission error means the run did not verify this behavior. This run exercised live loopback sockets and parsed their control messages. Production capture and namespace correlation are documented separately.

## 6. Check your reasoning

- **A packet appears in the receiver capture. Is application delivery proven?** No. Confirm the matched socket and the application receive record. If the drop counter rises for the same socket and window, queue loss is supported.
- **The application returns four bytes with `MSG_TRUNC`; the drop count is steady. Is the receive queue full?** That evidence describes a short read of a delivered datagram. Check the receive call and expected payload format.
- **Why can the namespace counter rise without a matching drop on the collector socket?** It aggregates other sockets and serves as a scope-wide signal. Inspect the individual socket lifetimes and related listeners.

Finish by identifying where each lab outcome occurred, separating capture loss from socket loss, and naming the evidence that would attribute a production gap to one collector.

## Official references and next steps

Reviewed 2026-12-13. Collection guidance applies to Linux, the IPv4 localhost exercise and the installed iproute2 behavior documented below. Earlier kernels and other operating systems can expose different options and counters.

- IETF [RFC 8085 §5](https://www.rfc-editor.org/rfc/rfc8085.html#section-5), March 2017, for UDP receiver considerations and flow control.
- Linux manual pages [socket(7)](https://man7.org/linux/man-pages/man7/socket.7.html), [udp(7)](https://man7.org/linux/man-pages/man7/udp.7.html), [recvmsg(2)](https://man7.org/linux/man-pages/man2/recvmsg.2.html), and [network_namespaces(7)](https://man7.org/linux/man-pages/man7/network_namespaces.7.html).
- iproute2 [ss(8)](https://man7.org/linux/man-pages/man8/ss.8.html) and [nstat(8)](https://man7.org/linux/man-pages/man8/nstat.8.html), and Linux [UDP implementation](https://github.com/torvalds/linux/blob/master/net/ipv4/udp.c) and [socket UAPI constants](https://github.com/torvalds/linux/blob/master/include/uapi/asm-generic/socket.h).
- [Python 3.12 socket documentation](https://docs.python.org/3.12/library/socket.html#socket.socket.recvmsg) for ancillary data and receive flags.
- [UDP datagram evidence]({{ '/wiki/udp-datagram-evidence/' | relative_url }}) for the earlier chapter on sends, datagram boundaries and application reads.
