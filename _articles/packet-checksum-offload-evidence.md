---
title: "Packet Checksum Evidence · Verify Offload, Truncation and Mismatch"
description: "Interpret UDP checksums at different capture points and verify seven synthetic frames in an offline PCAP."
category: network
tags: [Packet Analysis, Wireshark, UDP, TCP, Blue Team, DFIR]
level: Beginner
updated: "2026-12-08"
translation_url: /ko/wiki/packet-checksum-offload-evidence/
---

**Learning path** · [UDP datagram evidence]({{ '/wiki/udp-datagram-evidence/' | relative_url }}) → checksum evidence → [PCAP snapshot length]({{ '/wiki/pcap-snaplen-evidence/' | relative_url }}).

A UDP conversation works, yet packets captured on the sender show checksum warnings. You can also see those warnings on a downstream capture after an actual byte mismatch. The warning describes an analysis of the bytes at a particular capture point. Start by asking where those bytes came from and whether enough of them survived to validate the complete transport datagram.

## Follow the checksum from the host to the capture

A **checksum** detects some accidental changes to data. It is not a cryptographic integrity check and does not authenticate the sender. UDP and TCP compute a 16-bit one's-complement checksum over the transport header, payload and an IP **pseudo-header**. The pseudo-header supplies selected fields such as the source and destination addresses, protocol and upper-layer length. It is constructed for the calculation and is not sent as a separate header. Odd input lengths are padded with one zero byte for the calculation only.

**Transmit checksum offload** lets the operating system delegate final calculation to a network device. With Linux's TX offload interface, a packet buffer can carry an intermediate checksum contribution. A host capture taken at that stage can contain a placeholder or partial value instead of the finalized checksum. The network device completes the value for transmission when that offload path is used. A capture downstream can therefore validate the packet even though the host capture does not.

<figure>
  <img src="{{ '/assets/diagrams/packet-checksum-offload-en.svg' | relative_url }}" alt="The sender prepares a transport buffer. A local capture can see the checksum before completion. The network device completes it on the offload path. A downstream capture observes transmission separately.">
  <figcaption>Record the interface and stage at which the bytes were collected. A second capture point can show what left the sender.</figcaption>
</figure>

| Observation | What it supports | Next check |
|---|---|---|
| Complete checksum validates | Retained bytes match the checksum calculation | Match the flow and packet independently. A valid checksum does not establish delivery, identity or safety. |
| Sender-side value matches the pseudo-header contribution only | Compatible with an intermediate offload state | Check capture direction and device features, then corroborate with downstream bytes. A matching value alone does not prove the capture path. |
| Nonzero complete checksum mismatch in a full downstream capture | Captured bytes and stored checksum disagree at that point | Confirm capture integrity, lengths, fragments, encapsulation and any address or port translation. Compare another point and receiver evidence. |
| UDP checksum field `0x0000` | On transmitted IPv4 UDP, the checksum was omitted. In ordinary IPv6 UDP it is outside the default rule. | Verify IP version, capture point and protocol profile. IPv6 zero-checksum exceptions are restricted tunnel modes, not the ordinary default. |
| Required packet bytes were truncated or fragments are missing | Complete validation cannot be performed | Check captured length versus reported original length and obtain complete bytes or reassembly at an approved point. |

An IPv4 UDP checksum whose computed value is zero is transmitted as `0xffff`, distinct from the `0x0000` omit marker. For ordinary IPv6 UDP, a computed zero is also sent as `0xffff`. Inspect the specific layer. An IPv4 header checksum, a UDP checksum and an Ethernet frame check sequence (FCS) protect different byte ranges. An inner UDP packet inside a tunnel has its own checksum context.

## Follow a normal transfer, then test an alternative

Imagine a benign datagram sent by a test application. A complete sender-side capture contains an intermediate checksum, while a downstream capture of the corresponding datagram contains a validating checksum. Correlate using direction, scoped five-tuple, timing, length and stable payload bytes or an application message ID. Allow for translation or segmentation if the capture points straddle a transforming device. The paired result supports the offload explanation. To establish receipt, consult a separate receiver trace or application record.

If instead two independent downstream observations contain the same nonzero mismatch, inspect whether the copies really represent the same transmitted bytes and whether the receiver rejected the datagram. Host corruption, malformed traffic, capture or decode error, and transformations on the path can produce different evidence. A bad checksum alone does not identify an attacker. A deliberate sender can also calculate a valid checksum.

## Collect, detect and respond

1. **Record the capture setup.** Preserve the original file, interface and direction, host or mirror location, link type, capture lengths, timestamps, capture loss counters, decoder version and checksum validation settings. On an authorized Linux host, `ethtool -k eth0` is a read-only feature query when ethtool is installed and the interface exists. Substitute the collected interface. A reported enabled feature describes configuration, not what happened to an individual packet.
2. **Keep analysis categories separate.** In triage, distinguish unchecked status, missing bytes, omission, partial values, and mismatches on complete bytes. Wireshark documents that 4.2 and later can recognize TCP/UDP partial checksums when validation is enabled. Recent versions disable checksum validation by default for some protocols. Record the actual preference and avoid treating a disabled check as evidence of validity.
3. **Compare positions and timelines.** Compare a host capture with an authorized downstream capture and receiver telemetry. A burst of unexpected mismatches on one capture path warrants checking driver and mirror changes, tunnel decoding, snaplen and sensor drops before attributing intent. A receiver application record can confirm consumption when it uniquely identifies the payload, while a matching wire packet only establishes observation at that point.
4. **Document the limits.** Record which observation supports offload, mismatch or an indeterminate result. Keep a checksum warning separate from a detection of malicious behavior. If comparing NIC configurations, use approved test equipment and preserve production settings.

## Offline exercise · seven packet records

Download [review-udp-checksums.py]({{ '/assets/labs/packet-checksum-offload-evidence/review-udp-checksums.py' | relative_url }}){: download="review-udp-checksums.py"} and the [synthetic UDP PCAP]({{ '/assets/labs/packet-checksum-offload-evidence/udp-checksums.pcap' | relative_url }}){: download="udp-checksums.pcap"}. Use Python 3.8 or later. The script builds Ethernet/IPv4 and Ethernet/IPv6 fixtures with a three-byte payload. The unfragmented IPv4 has no options, and IPv6 has no extension headers. Nothing is sent to a network.

```sh
python3 review-udp-checksums.py
python3 review-udp-checksums.py --write-pcap generated-checksums.pcap
```

The second command writes a new file only. Run the first command to see the expected results without generating a file. In an installed copy of Wireshark, open the downloaded PCAP, filter with `udp`, and enable UDP checksum validation in that installation's UDP protocol preferences. Compare the UDP checksum field and captured/reported lengths by frame number. The fixture labeled `ipv4-pseudo-only` simulates a pseudo-header contribution. It is not a capture of hardware offload.

| Frame | Expected result in the Python calculation |
|---|---|
| 1 / 2 | Frame 1 validates with `0x1472`. Frame 2 retains that value after one payload byte changes and fails validation. |
| 3 / 4 / 5 | IPv4 zero means omitted. The complete IPv6 frame validates. IPv6 zero is outside ordinary UDP rules. |
| 6 / 7 | Frame 6 has 43 of 45 bytes and cannot be fully validated. Frame 7 has a partial-value match rather than a finalized checksum. |

The script should print seven lines and return zero. If the optional write fails, choose an unused filename. If a dissector shows unverified status, check its preferences, version and available bytes before comparing labels. **Validation scope** · Python 3.12 on cloud Linux verified the seven fixture outcomes, an RFC 1071 checksum control, and reproducible PCAP bytes. Wireshark and NIC behavior were reviewed in official documentation.

## Knowledge check

1. **Your host capture flags a packet but its downstream counterpart validates. What do you record?** Report both capture points, their matched bytes, and whether the interface supports offload. The paired observation supports the offload explanation.
2. **An ordinary IPv6 UDP packet has a zero field. Is it the same as an IPv4 omitted checksum?** No. Check for an incomplete host capture first and verify whether an explicitly defined zero-checksum tunnel mode applies.
3. **The header is present but the payload was cut. Can you verify the UDP checksum?** No. Obtain all required transport bytes and the IP context before calculating.

Finish when you can explain the seven outcomes and name what additional evidence would establish on-wire validity and application receipt.

## Official references

Reviewed **2026-12-08**. RFC 768 (1980) and RFC 8200 (2017) specify the protocol behavior. RFC 1071 (1988) describes the Internet checksum calculation. The Wireshark guide identifies partial detection from 4.2, and the Linux documentation describes the device offload interface.

- [RFC 768 · UDP checksum](https://www.rfc-editor.org/rfc/rfc768.html)
- [RFC 8200 · IPv6 upper-layer checksums](https://www.rfc-editor.org/rfc/rfc8200.html#section-8.1)
- [RFC 1071 · calculation and numerical examples](https://www.rfc-editor.org/rfc/rfc1071.html)
- [Wireshark User’s Guide · checksums](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvChecksums.html)
- [Linux kernel · checksum offloads](https://docs.kernel.org/networking/checksum-offloads.html)
- [ethtool manual · read-only feature query](https://man7.org/linux/man-pages/man8/ethtool.8.html)
