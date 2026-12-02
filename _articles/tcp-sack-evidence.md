---
title: "TCP ACK and SACK Evidence · Read the Missing Byte Range"
description: "Use cumulative and selective acknowledgments to compare receiver gaps, unseen data and duplicate delivery in packet captures."
category: network
tags: [TCP, SACK, Wireshark, Packet Capture, Blue Team, DFIR]
level: Beginner
updated: "2026-12-02"
translation_url: /ko/wiki/tcp-sack-evidence/
---

A TCP analyzer labels a packet as a retransmission. Did the network lose the data, did the receiver see it out of order, or did the sensor miss the original? Read the byte ranges before assigning a cause. [TCP connections and packet evidence]({{ '/wiki/tcp-evidence/' | relative_url }})

## 1. Read the ACK and the blocks

TCP numbers bytes independently in each direction. A payload starting at sequence 1100 with length 100 occupies `[1100,1200)`: the left edge is inclusive and the right edge is excluded. SYN and FIN each consume one sequence number separately from payload length. An ACK sent from B to A refers to A's sequence space. TCP's wire sequence numbers are 32-bit and wrap. This lesson uses normalized numbers without a wrap.

| Signal | Meaning | Limit |
|---|---|---|
| Cumulative ACK 1100 | The receiving TCP stack next expects byte 1100 in sequence. | Bytes above that point may already have arrived. TCP receipt does not establish that the application handled the data. |
| SACK Permitted | A TCP option sent in a SYN to advertise the ability to receive SACK blocks. | Check negotiation for the relevant direction. A capture begun after the handshake cannot establish which options were announced. |
| SACK block `[1200,1300)` | The receiver reports a contiguous block from byte 1200 through 1299. | The block is advisory and the receiver can later discard buffered data. An ACK can carry only a limited number of blocks. |
| D-SACK | An extension that can use the first SACK block to report duplicate received bytes. | Compare the first block with the cumulative ACK in the same packet. A first block below that ACK can indicate a duplicate. RFC 2883 also defines an above-ACK case with a containing second block. |

SACK helps a sender identify what arrived around a gap. Without it, an unchanged cumulative ACK describes the contiguous prefix but carries less information about later bytes. Retransmission decisions also involve sender algorithms and timers. ACKs and SACKs in one trace do not establish which algorithm caused a retransmission.

## 2. Follow an ordinary gap and recovery

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/tcp-sack-evidence.svg' | relative_url }}" width="360" height="318" alt="The receiver reports cumulative ACK 1100 and selective block 1200 through 1299, leaving bytes 1100 through 1199 missing at that instant. Once the missing bytes arrive, the cumulative ACK advances to 1300.">
  <figcaption>Fictional byte numbers in one direction of one TCP connection. This sequence is consistent with either delayed delivery or retransmission filling the gap.</figcaption>
</figure>

The receiver has bytes through 1099. It next sees 1200–1299 while 1100–1199 are still absent. It sends `ACK=1100` with `SACK=[1200,1300)`. If 1100–1199 arrive next and the later block is still buffered, `ACK=1300` covers both ranges. The earlier report demonstrates a gap from the receiver's perspective at that instant. It does not locate a drop or prove that the missing range was permanently lost. If a transit capture later shows `ACK=1300` but never shows bytes 1100–1199, look for a missing observation and check for unobserved retransmissions. The ACK cannot tell you which copy arrived.

## 3. Collect, detect and respond

1. **Keep the direction and numbering consistent.** Use an approved bidirectional capture. Record the five-tuple, packet order, timestamps, interfaces, capture loss and snapshot length. Match both directions of the same connection and compare sequence bases across tools and points. A TCP-terminating proxy has a separate sequence space on each side. A host capture can also reflect segmentation or receive offload while a wire capture shows individual segments.
2. **Read the fields as well as the labels.** In Wireshark, select the flow and run `tcp.stream == 0 && tcp.options.sack_le`, replacing 0 with the displayed stream number. This is a display filter for frames with a decoded left edge. Inspect the corresponding `tcp.options.sack_re` and `tcp.ack`. Clear the SACK filter to inspect the handshake and ordinary ACKs. Confirm relative numbering settings before comparing with a second tool. TCP analysis flags depend on captured order and dissector settings. An “ACKed unseen segment” label describes a disagreement with the capture's expected sequence coverage, not a drop confirmation.
3. **Compare another vantage point and the application.** Repeated holes can result from loss, reordering or delayed delivery. Mirroring congestion, asymmetry, capture start time and collection drops can also omit packets. Middleboxes can change the observed path or terminate the TCP connection. Unusual traffic or deliberate disruption can produce similar patterns, so correlate with interface counters, approved change records and endpoint/application logs. Preserve the relevant capture before changing collection. If the sender capture shows original data but a reliable receiver-side capture first sees it in another transmission, narrow the affected path and interval with the network owner. State any remaining visibility gaps. [Packet capture gaps]({{ '/wiki/capture-visibility/' | relative_url }})

## 4. Offline practice · Seven ACK observations

Download <a href="{{ '/assets/labs/tcp-sack-evidence/ack-observations.csv' | relative_url }}" download>ack-observations.csv</a> in an authorized Python 3 environment. Each fictional row is one independent observation of a payload interval and the reverse ACK. `bytes_seen` indicates whether the full target range was observed in the local capture through that ACK. The lab uses the first SACK block only and recognizes only the simple below-ACK D-SACK indication. It is neither a PCAP dissector nor a simulator of TCP loss recovery.

Save the following as `review_ack.py` beside the CSV and run `python3 review_ack.py ack-observations.csv`.

```python
import csv
import sys


def classify(row):
    low, high, ack = (int(row[k])
                      for k in ("target_left", "target_right", "ack"))
    if not 0 <= low < high or ack < 0:
        raise ValueError("invalid interval or ACK")
    left, right = row["first_left"], row["first_right"]
    if bool(left) != bool(right) or row["bytes_seen"] not in {"yes", "no"}:
        raise ValueError("incomplete observation")
    if left:
        start, end = int(left), int(right)
        if not 0 <= start < end:
            raise ValueError("invalid SACK interval")
        if end <= ack:
            return "possible-dsack-below-ack"
        if start <= low and high <= end and ack <= start:
            return "target-selectively-acknowledged"
        if ack == low and start >= high:
            return "receiver-gap-with-later-bytes"
    if ack >= high:
        if row["bytes_seen"] == "no":
            return "ack-covers-unseen-bytes"
        return "ack-covers-observed-bytes"
    if ack > low:
        return "partial-cumulative-coverage"
    return "no-target-receipt-shown"


with open(sys.argv[1], newline="", encoding="utf-8") as file:
    results = [(row["case"], classify(row)) for row in csv.DictReader(file)]
for case, result in results:
    print(case, result)
```

| Case | Expected label | Reading |
|---|---|---|
| hole | `receiver-gap-with-later-bytes` | ACK stops at 1100 while SACK shows a block at 1200. |
| ack-unseen | `ack-covers-unseen-bytes` | A receiver ACK covers data absent from this capture. |
| duplicate | `possible-dsack-below-ack` | The first block is wholly below the ACK in that packet. |
| sack-target | `target-selectively-acknowledged` | The block covers the target even though the ACK has not reached it. |
| partial | `partial-cumulative-coverage` | ACK 1150 covers only the first 50 target bytes. |
| stalled | `no-target-receipt-shown` | This observation supplies no ACK or SACK coverage for the target. |
| matched | `ack-covers-observed-bytes` | The observed target is fully covered by the ACK. |

If the selective result is mistaken for full cumulative coverage, check which field was used. Change the first row's SACK right edge from `1300` to `1199` in a copy. The script should reject the reversed block before printing output. The seven records and negative control were executed with Python. Wireshark behavior and fields were checked against its documentation.

## 5. Check your understanding

1. **Does ACK 1300 mean byte 1300 arrived?** It is the next expected byte. It covers earlier bytes, including 1299.
2. **Does the SACK example prove where a packet was lost?** It reports a gap and later bytes from the receiver's perspective. Compare collection points and timestamps to infer what happened between them.
3. **Can D-SACK establish who duplicated the packet?** It can report duplicate bytes. It does not distinguish all causes, such as retransmission or duplication on the path.

Finish when you can draw the gap and recovery, run all seven cases and the invalid-block control, and identify what further evidence is needed before reporting a drop.

## Official references

Reviewed December 2, 2026. The RFC dates are publication dates. Wireshark filter availability depends on the release.

- TCP sequence space and ACK semantics, August 2022. [RFC 9293](https://www.rfc-editor.org/rfc/rfc9293.html)
- Selective acknowledgment negotiation, block edges and advisory behavior, October 1996. [RFC 2018](https://www.rfc-editor.org/rfc/rfc2018.html)
- Duplicate reporting, July 2000. [RFC 2883](https://www.rfc-editor.org/rfc/rfc2883.html)
- TCP analysis heuristics and fields, display-filter reference through Wireshark 4.6.10. [TCP Analysis](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvTCPAnalysis.html), [TCP field reference](https://www.wireshark.org/docs/dfref/t/tcp.html)
