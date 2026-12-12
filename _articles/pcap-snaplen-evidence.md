---
title: "Packet Capture Snaplen · Distinguish Clipped Frames from Missing Packets"
description: "Read captured and original frame lengths, distinguish record clipping from capture loss, and check three synthetic PCAP files."
category: network
tags: [Packet Capture, PCAP, Wireshark, Network Monitoring, Blue Team, DFIR]
level: Beginner
updated: "2026-12-04"
translation_url: /ko/wiki/pcap-snaplen-evidence/
---

Wireshark shows an IP packet but the payload ends sooner than the protocol headers indicate. Did the sender transmit an incomplete message, did the sensor keep only part of the packet, or is the capture file damaged? Read the packet record lengths before interpreting the payload. For packets that are absent altogether, start with [packet capture visibility]({{ '/wiki/capture-visibility/' | relative_url }}).

## 1. Follow bytes from capture to file

**Snapshot length** (snaplen) caps how many bytes a capture system records per packet. In classic PCAP, the file header declares a snapshot length and link type. Each packet record contains a timestamp, a **captured length** for the bytes stored, and an **original length** for the packet as reported before capture clipping. These lengths apply at the capture boundary. Link-layer framing, interface offloads and the capture backend can affect that boundary. Compare these fields before equating the original length with every physical byte on the wire.

In PCAPNG, capture metadata can differ by interface. For an Enhanced Packet Block, interpret the captured and original lengths in the context of the associated Interface Description Block. Preserve interface and encapsulation metadata when converting or exporting captures.

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/pcap-snaplen-en.svg' | relative_url }}" width="360" height="336" alt="A capture producer observes a 128-byte frame. A 64-byte snapshot stores only its first 64 bytes. The packet record reports 64 captured and 128 original bytes.">
  <figcaption>Figure 1. The record is complete as stored even though it represents only the beginning of the observed frame.</figcaption>
</figure>

## 2. Compare four observations

| Observation | What it supports | Next check |
| --- | --- | --- |
| Capture length equals original length | The record includes all bytes reported at this observation point | Confirm link type, sensor placement and whether the bytes are encrypted |
| Capture length is smaller than original, but all declared bytes exist | The record stores a prefix | Compare collection snapshot length, upstream slicing and export settings |
| File ends before the declared captured length | The stored record is incomplete | Preserve and check the original file, transfer and export provenance |
| No packet record is available | The analyst has no record at this observation point | Check filters, capture window, sensor counters and paired observations |

**Fictional normal example.** A capture uses snaplen 64 to reduce retained payload. A 60-byte frame is stored in full. A 128-byte frame yields a record with captured length 64 and original length 128. The 64 bytes of that record are present. This explains a reduced view and does not locate the step that applied it unless configuration or an original capture confirms that step.

**Fictional investigation.** A file export appears to have no application marker. Many larger frames stop after the same number of bytes. The capture may have been intentionally minimized, sliced upstream or shortened during export. A monitoring design that retains headers only can fail to support rules that need payload. A clipping pattern or missing alert alone cannot establish interference by an attacker. The proper conclusion may be that the evidence cannot answer a payload question.

## 3. Collect evidence and test the capture path

1. Keep the source file read-only. Record capture point, direction, interface, time, link type, snaplen, filter, sampling and export process. Verify completeness against a trustworthy original or a recorded hash if available. A file-type tool can recognize the global header without reading every packet record.
2. On an authorized copy, compare `frame.cap_len` (captured bytes) and `frame.len` (reported frame length) with Wireshark or TShark. The following is a read-only display-filter example for TShark. Enter it after generating the lab files below or substitute a capture you may inspect.

```bash
tshark -r pcap-snaplen-lab/snaplen-64.pcap \
  -Y 'frame.cap_len < frame.len' -T fields \
  -e frame.number -e frame.cap_len -e frame.len
```

3. Match length distributions against the collection and export policy. A repeated captured-length ceiling can support a clipping hypothesis. A gap in packet numbers outside the current display is a different issue. Compare the original and derived file and check [Arkime PCAP export]({{ '/wiki/arkime-pcap-export-evidence/' | relative_url }}) if the file came from a session view.
4. If required protocol data was clipped, preserve what remains and look for an approved fuller observation or endpoint event. For verification, use benign traffic of known size in an authorized environment and compare an ordinary capture with a restricted capture. Record detection results independently. Minimize collection of sensitive payload in operational environments.

## 4. Offline lab

Download [pcap_snaplen_lab.py]({{ '/assets/labs/pcap_snaplen_lab.py' | relative_url }}) and run it with Python 3 in a writable training directory. It creates a new `pcap-snaplen-lab` directory and writes three tiny files with synthetic Ethernet/IPv4/UDP frames. The script opens no sockets and sends no traffic.

```bash
python3 pcap_snaplen_lab.py
```

| File | Expected captured/original lengths |
| --- | --- |
| `full.pcap` | 60/60 and 128/128 |
| `snaplen-64.pcap` | 60/60 and 64/128 |
| `incomplete-file.pcap` | Last record declares 64 captured bytes, but its contents end seven bytes early |

The script reads its own classic little-endian fixtures back and must report `3 PCAP controls passed`. If the output directory already exists, supply a different directory name as the script argument. The TShark filter above should select frame 2 and show 64/128 for the clipped capture. The Python tests passed on 3.12.16. The `file` utility recognized the PCAP headers, including the header of the incomplete file. Wireshark and TShark were reviewed through their documentation and were not used to run the lab.

## 5. Check your interpretation

1. **Can the 64/128 record prove the sender transmitted only 64 bytes?** Compare the declared original length and identify the capture or export policy. The stored record is clipped.
2. **Does the file-type output prove an export is intact?** A valid file header can precede incomplete packet data. Validate records and compare provenance.
3. **Can increasing snaplen reconstruct an earlier clipped payload?** It changes future collection. Look for a separate source that retained the original bytes.

**Completion criteria.** Explain the three fixture results and what each one supports. Identify the additional evidence needed to distinguish a removed payload from packet loss and incomplete file transfer.

## Official references

Reviewed 2026-12-04. The IETF OPSAWG PCAP and PCAPNG documents are Internet-Drafts. Wireshark's current field reference and TShark manual describe the display filter and capture options. Verify your installed release and capture backend.

- [IETF OPSAWG · PCAP capture file format](https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcap/) and [PCAPNG format](https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcapng/).
- [Wireshark · Frame display fields](https://www.wireshark.org/docs/dfref/f/frame.html), [display filter syntax](https://www.wireshark.org/docs/man-pages/wireshark-filter.html) and [TShark manual](https://www.wireshark.org/docs/man-pages/tshark.html).

When bytes are missing, use [Packet checksum evidence]({{ '/wiki/packet-checksum-offload-evidence/' | relative_url }}) to distinguish incomplete validation from a mismatch on a complete datagram.

[Read IPv6 Fragment headers]({{ '/wiki/ipv6-fragment-evidence/' | relative_url }}) to distinguish a missing fragment frame from a present frame with truncated data.

## Compare timestamps across capture points

[PCAPNG timestamps and packet order]({{ '/wiki/pcapng-timestamp-evidence/' | relative_url }})
