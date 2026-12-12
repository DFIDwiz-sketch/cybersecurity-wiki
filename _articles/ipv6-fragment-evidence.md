---
title: "IPv6 Fragment Evidence · Coverage, Capture and Reassembly"
description: "Read Fragment headers, account for missing and truncated observations, and test ten defensive evidence controls offline."
category: network
tags: [IPv6, Fragmentation, Wireshark, PCAP, Network Security, Blue Team]
level: Beginner
updated: "2026-12-13"
translation_url: /ko/wiki/ipv6-fragment-evidence/
---

A sender-side capture shows three IPv6 fragments. A sensor nearer the receiver shows the first and last. The application reports a timeout. Before blaming a firewall or the receiving host, establish which bytes each capture contains and whether the receiver actually saw the missing range.

## 1. Locate a fragment and read its fields

A link's **MTU** is the largest IP packet that the link can carry in one piece. The **path MTU** is constrained by the smallest link MTU along a path. IPv6 routers do not fragment a packet while forwarding it. If a router cannot forward an oversized packet onto the next link, it drops the packet and sends ICMPv6 **Packet Too Big** (PTB). A sender can respond to path size constraints by sending smaller packets, including by reducing the transport or application unit when possible. If the IPv6 source fragments an IP packet, the destination handles reassembly.

IPv6 uses a **Next Header** chain to identify what follows each header. The Fragment header is indicated by value **44 in the immediately preceding header**, which may be an extension header. Checking only the base IPv6 header's Next Header will miss chains where another header precedes Fragment.

| Field or observation | Meaning | Investigation limit |
| --- | --- | --- |
| Source + destination + 32-bit Identification | Fields that associate fragments with the original IPv6 packet | Restrict matching to one observation point, direction and time window. The same ID alone does not identify a packet. |
| Fragment Offset | Start position in units of eight bytes, measured from the start of the fragmentable part | Multiply the raw field by eight only when the source reports raw units. Some tools show a byte offset. |
| M flag (More Fragments) | 1 means more fragments follow. For an ordinary fragmented packet, 0 marks the last piece. | A last fragment can arrive first. It gives the expected end position rather than a guarantee that earlier bytes arrived. |
| Fragment data length | Bytes after this fragment's Fragment header | Subtract the length of extension headers preceding Fragment and the eight-byte Fragment header from IPv6 Payload Length. A truncated capture can retain the declared length without all the bytes. |
| Offset 0 and M=0 | An atomic fragment. A Fragment header is present, but there are no other pieces to combine. | Treat it independently of queued fragments even if their addresses and Identification match. |
| Analyzer reports reassembly | The capture and analyzer produced a reconstructed view | Verify receiving stack and application evidence before concluding that the receiver assembled or accepted it. |

The first fragment must carry the header chain through the upper-layer header. A later fragment can begin in the middle of the upper-layer data, with no UDP or TCP ports available in that frame. A capture filter limited to a port can therefore hide the pieces needed for analysis. Capture the approved IPv6 flow by address and observation point, then narrow the display.

## 2. Follow a normal fragmentation observation

The following numbers are fictional. Assume no extension header before Fragment. A source has a UDP datagram of 2,600 bytes including the UDP header and sends it in three IPv6 fragments. The first contains the UDP header. The two non-final fragment lengths are multiples of eight. With the IPv6 and Fragment headers, their sizes on the IPv6 path are 1,248, 1,248 and 248 bytes respectively, all within an example path MTU of 1,280 bytes.

<figure>
  <img src="{{ '/assets/diagrams/ipv6-fragment-flow-en.svg' | relative_url }}" alt="Three byte ranges cover the IPv6 fragmentable part: zero through 1199, 1200 through 2399 and 2400 through 2599. Offsets are 0, 150 and 300 in eight-byte units. A second capture with only the first and last records cannot account for the middle range.">
  <figcaption>Ranges exclude the upper bound. The last piece establishes the end at byte 2,600. It cannot fill a missing middle range.</figcaption>
</figure>

| Fragment | Raw offset | M | Bytes after Fragment header | Range in original fragmentable part |
| --- | ---: | ---: | ---: | --- |
| First | 0 | 1 | 1,200 | `[0, 1200)` |
| Middle | 150 | 1 | 1,200 | `[1200, 2400)` |
| Last | 300 | 0 | 200 | `[2400, 2600)` |

For each row, start at raw offset × 8 and add the declared fragment data length to obtain the exclusive end. The packet may arrive in the order last, first, middle. Range coverage is still complete. RFC 8200 specifies abandonment when reassembly cannot complete within 60 seconds of the first-arriving fragment at the receiver. Although an observer can compare timestamps, its first visible packet may differ from the receiver's first arrival. Its trace is evidence of coverage at that observation point.

## 3. Distinguish capture artifacts, path failure and possible abuse

- **Missing range versus missing bytes.** If the middle frame is absent, look for a narrow capture filter, mirror oversubscription, packet drops at the recorder, path asymmetry, or a device forwarding or blocking fragments differently. If the frame is present but its captured length is below its reported length, compare how many fragment data bytes actually remain after the headers. The [capture snapshot length chapter]({{ '/wiki/pcap-snaplen-evidence/' | relative_url }}) walks through capture truncation.
- **Repeated ranges.** Duplicated observations can come from the network or mirrored capture. Compare bytes and provenance before declaring exact duplicates. RFC 8200 requires discarding overlapping fragments during reassembly and allows implementations to recognize and ignore exact duplicates while keeping the rest. An analyzer's overlap indicator is a reason to inspect the capture, including grouping and scope. It does not by itself establish any endpoint decision or attacker.
- **Resource pressure.** Receivers and sensors use state to wait for additional fragments. A sustained rise in incomplete sets can consume reassembly resources, including during abusive traffic. Traffic shifts, tunnels, a policy change or overloaded sensors can produce similar observations. Compare normal baselines, reassembly failures and memory or drop counters for the receiver and sensor separately.
- **Historical atomic behavior.** Older guidance under RFC 2460 called for adding a Fragment header after certain small-MTU feedback. The current IPv6 standard removed that requirement, and RFC 8201 limits how an IPv6 PMTU implementation responds to a PTB reporting less than 1,280. Finding an atomic fragment is not evidence of a split datagram. Scope an observation to the endpoints, translation devices, versions and capture point.

## 4. Blue-team collection, detection and response

1. **Preserve capture scope.** Obtain approved traces at the sender-facing and receiver-facing observation points where possible. Record interfaces, time source, clock offset, capture filters, snaplen, packet drop counters and whether traffic is seen before or after tunneling and segmentation offload. Preserve raw files and work on copies. If a collector caps record size, record the loss of bytes explicitly.
2. **Inspect the header chain.** In Wireshark 2.2.0–5.0.0 as listed in the current [Fragment header filter reference](https://www.wireshark.org/docs/dfref/i/ipv6.fraghdr.html), use the display filter `ipv6.fraghdr` to find dissections containing the header. Inspect `ipv6.fraghdr.ident`, `ipv6.fraghdr.offset`, and `ipv6.fraghdr.more`. Check the rendered offset unit and compare `frame.cap_len` to `frame.len` when investigating truncation. Encapsulation can expose both inner and outer IP layers. Keep the corresponding ICMPv6 messages from the unfiltered trace, because a fragment display filter can hide feedback. Match any PTB quote to the original packet and timeline before interpreting the result.
3. **Compare coverage and group before counting.** For each direction, compare the source/destination/ID and ranges within the relevant interface and time scope. Record repeated ranges and incomplete captures separately from cases supported by both traces. Baseline incomplete sets and PTB messages by service, path and capture point. Compare the receiver's observable reassembly and drop telemetry with application message IDs or request outcomes. Tool-dependent reassembly markers such as `ipv6.reassembled.in` describe analyzer behavior. They require sufficient captured bytes and applicable dissector settings.
4. **Restore expected delivery.** If evidence supports a PMTU problem, coordinate the adjustment of the affected size or ICMPv6 policy with network owners, including tunnel overhead. IETF guidance recommends avoiding dependence on fragmentation where feasible. Verify that smaller appropriate application messages reach the service and that legitimate PMTU feedback is delivered. If abnormal incomplete sets or resource exhaustion persist, correlate device and endpoint records before applying a targeted response and test service recovery. Avoid drawing a packet-loss conclusion solely from one sensor's count.

## 5. Authorized offline exercise

Download the <a href="{{ '/assets/labs/review-ipv6-fragments.py' | relative_url }}" download>Python lab file</a> and run it in your own workspace with Python 3.10 or later. It reviews fictional, already-grouped interval records. It reads no traffic, creates no packets and uses no network.

```bash
python3 review-ipv6-fragments.py
```

| Compare these output rows | Expected observation |
| --- | --- |
| `out of order`, `missing middle`, `missing first` | Complete coverage, a middle gap and an initial gap respectively. |
| `missing last`, `range past tail` | The expected end is unobserved or inconsistent with another record. |
| `snaplen cut`, `duplicate observation` | Advertised coverage with truncated bytes, or a repeated range requiring byte and provenance checks. |
| `atomic only`, `atomic isolated`, `non-final length` | An atomic packet is handled independently. A non-final length is expected to align to eight bytes. |

Expect `10/10 controls passed.` A failed check prints the expected outcome and exits nonzero. To check how the exercise detects a mistaken interpretation, replace `80` with `1200` in the `short_capture` fixture in a copy. The `snaplen cut` control now fails because its classification changes to full capture coverage. Check that your offset input uses eight-byte units and your lengths refer only to bytes after Fragment. The exercise was executed on Python 3.12.16. RFC rules and Wireshark fields were verified through documentation. No live endpoint or Wireshark packet reassembly was executed for this exercise.

## 6. Check your understanding

1. **Offset 150 and length 1,200 describe what range?** Offset 150 × 8 gives 1,200. The range is `[1200, 2400)`.
2. **The first and last pieces arrive but the middle is absent at one sensor. Is this a firewall drop?** That trace has a gap. Compare capture loss and filters, a second vantage point and receiver telemetry before locating the drop.
3. **Does an analyzer's reassembly mark prove application delivery?** It shows what the analyzer reconstructed from its capture. The receiving stack and application need independent checks.
4. **Can an atomic fragment with a matching ID fill a gap?** No. Offset 0 and M=0 describe an independent complete packet with a Fragment header.

Finish when you can reconstruct the declared ranges, explain any missing or truncated bytes and name what additional evidence would establish receiver behavior. See [path MTU and ICMP]({{ '/wiki/pmtu-icmp-evidence/' | relative_url }}), [capture length evidence]({{ '/wiki/pcap-snaplen-evidence/' | relative_url }}), and [UDP datagrams]({{ '/wiki/udp-datagram-evidence/' | relative_url }}) for the surrounding layers.

## Official references

Reviewed 2026-12-13. Publication dates identify the standards and historical guidance. Wireshark field versions are listed in its current reference.

- [RFC 8200, IPv6 §4.5](https://www.rfc-editor.org/rfc/rfc8200.html#section-4.5) (July 2017), with [RFC 9673](https://www.rfc-editor.org/info/rfc9673/) (October 2024) updating Hop-by-Hop options processing.
- [RFC 8201, IPv6 Path MTU Discovery](https://www.rfc-editor.org/rfc/rfc8201.html) (July 2017) and [RFC 8900, BCP 230](https://www.rfc-editor.org/rfc/rfc8900.html) (September 2020), for size feedback and operational limitations.
- [RFC 6946, IPv6 atomic fragments](https://www.rfc-editor.org/rfc/rfc6946.html) (May 2013) and [RFC 8021](https://www.rfc-editor.org/rfc/rfc8021.html) (January 2017), for past behavior and the rationale for removing the old generation rule.
- [Wireshark · IPv6 Fragment header](https://www.wireshark.org/docs/dfref/i/ipv6.fraghdr.html), [IPv6](https://www.wireshark.org/docs/dfref/i/ipv6.html), and [Frame](https://www.wireshark.org/docs/dfref/f/frame.html) display-filter references.
