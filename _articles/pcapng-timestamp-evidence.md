---
title: "PCAPNG Timestamps · Compare Packet Order Across Sensors"
description: "Read per-interface timestamp units, separate file offsets from clock corrections, and check when two captures can establish packet order."
category: network
tags: [Packet Capture, PCAP, Wireshark, Network Monitoring, Blue Team, DFIR]
level: Beginner
updated: "2026-12-13"
translation_url: /ko/wiki/pcapng-timestamp-evidence/
---

A sensor near a client records a request at 12:00:00.100. A sensor near a server records what appears to be the same packet at 12:00:00.105. Did the packet take five milliseconds to travel? To use the difference, identify both the packet and the clocks that timestamped it. This chapter follows the stored number through format decoding, sensor correlation and uncertainty. Start with [capture visibility]({{ '/wiki/capture-visibility/' | relative_url }}) if you are still finding out which traffic each sensor could see.

## 1. What a timestamp represents

A **capture timestamp** is an observation time assigned by the capture path. A NIC or adapter can timestamp a frame in hardware. With a host-provided source, the operating system and capture path affect when the value is assigned. A capture timestamp marks that observation point. It does not directly timestamp application processing or a different hop. **Resolution** is the unit the file can represent. **Accuracy** is how close the clock and stamping point are to the timing claim you want to make. A file can represent nanoseconds even when the clock or the observation path is uncertain by milliseconds. The digits Wireshark displays are a separate presentation choice.

| Field or evidence | Question it answers | What it cannot establish by itself |
| --- | --- | --- |
| PCAP file magic | Do packet records in this file use microsecond or nanosecond fractions? | Which clock supplied them |
| PCAPNG section and Interface Description Block (IDB) | Which interface metadata defines the tick unit and file offset? | Accuracy of that interface's clock |
| PCAPNG Enhanced Packet Block (EPB) | Which interface ID and timestamp words describe this packet observation? | Whether another sensor saw the same packet |
| Clock and capture health during the incident | What correction and error bound can the investigation justify? | An exact order if the possible time ranges overlap |

In a PCAPNG section, the EPB interface number indexes the IDBs in that section, starting from zero. A later section may reuse interface ID 0 for a different input. The timestamp high and low words form one unsigned tick count, `(high << 32) | low`. Read them using the section's byte order. The words are the two halves of one number, rather than separate seconds and microseconds fields. A Simple Packet Block has no timestamp. Keep its time unknown.

The IDB's one-byte `if_tsresol` sets the tick size. When omitted, use one microsecond. With the high bit clear, the remaining seven bits are a negative power of ten, so 9 means 10⁻⁹ seconds. With the high bit set, the remaining seven bits are a negative power of two, so raw byte `0x8A` means 2⁻¹⁰ seconds. The optional `if_tsoffset` is a signed whole-second offset. Decode epoch seconds as **ticks × tick size + file offset**. In its absence the offset is zero. This offset is format metadata. A separately measured sensor clock correction belongs in a different field. If a tool has already decoded the timestamp, applying the format offset again shifts the result.

## 2. Build a defensible comparison

<figure>
  <img src="{{ '/assets/diagrams/pcapng-timestamp-evidence-en.svg' | relative_url }}" alt="Decode each interface timestamp, match both observations to the same packet and path, estimate clock uncertainty, and report order only when the corrected bounds establish it." width="440" height="390">
  <figcaption>Figure 1. A shared display format makes values easier to read. Packet identity and clock evidence make them comparable.</figcaption>
</figure>

1. **Map the observation points.** Record which direction and VLAN, interface or TAP side each input sees. Identify the original files and their section/interface contexts. Compare source and destination addresses and ports, direction, protocol-appropriate identifiers and available bytes. For TCP, compare sequence and acknowledgment ranges, flags and payload when present. Account for retransmissions, NAT, VLAN changes, truncation and mirrored duplicate copies. If two candidates fit, leave the pairing uncertain.
2. **Decode each observation.** In the synthetic example, A has 100,100,000 ticks with default microsecond resolution, producing 100.100 s. B has 99,105,000,000 ticks at nanosecond resolution and a +1 s file offset, producing 100.105 s. These are deliberately small epoch values for arithmetic practice. The file-decoded difference is +5 ms.
3. **Apply a clock correction justified for that interval.** Suppose separate timing evidence supports adding −3 ms to B's reading and 0 to A's. Suppose the remaining uncertainty is at most ±0.25 ms for A and ±0.35 ms for B, including placement and quantization effects relevant to this example. The corrected difference B minus A is +2 ms and the conservative combined bound is ±0.60 ms, giving **+1.40 to +2.60 ms**. This supports B being observed after A under those assumptions. It measures a difference between the two observation points.
4. **Keep ambiguous order open.** If the corrected difference were +0.40 ms with ±0.80 ms combined uncertainty, the range would be −0.40 to +1.20 ms. Either order or simultaneous observations fit those bounds. If there is no credible bound, record that limitation rather than treating the raw difference as travel time.

## 3. Recognize distorted or misleading timelines

| Observation | Plausible explanation | Evidence to check |
| --- | --- | --- |
| Same flow looks reversed in two files | Sensor clock skew, clock step, different stamping points or a mismatched pair | Timing logs for the interval and packet identity across the capture path |
| A converted capture shows more decimal places | Display formatting, padding or conversion to a finer storage unit | Original file, producer settings and export metadata |
| A whole group shifts after export or merge | Different IDB metadata, time adjustment or mixed clock domains | Original section/interface options and the exact export procedure |
| Some packets appear together or out of file order | Capture aggregation, queue timing, clock resolution or mixed inputs | Interface data, capture health, record order and protocol sequence evidence |

A time-source fault, unauthorized time change, or misleading file metadata can distort a timeline. Preserve the original file and compare it with independently logged captures or authorized time-service and configuration records. An apparent negative transit time alone identifies neither tampering nor its cause. A clock synchronized now may not have been synchronized during the incident. For the timing side, see [NTP and clock evidence]({{ '/wiki/ntp-clock-evidence/' | relative_url }}). When capture includes an untrusted source, also check provenance, export lineage and file integrity. A hash demonstrates that a copy matches the bytes hashed. It does not vouch for their time values.

## 4. Collect, detect and respond

- **Preserve the raw evidence.** Record file hash, capture interval, sensor and source interface, section/interface tuple, tool and version, timestamp source if known, and collection/export settings. Acquire native capture files where possible. Compare any merged or converted copy with the originals and record adjustments separately.
- **Collect clock evidence for the observed interval.** Gather available NTP/PTP state, offsets and uncertainty, time-source switches or steps and NIC clock synchronization data if the capture uses it. Consider the interval between health samples, capture latency and resolution when choosing bounds. A healthy central time server cannot establish a particular adapter's clock error without a dependency and supporting observations.
- **Use a baseline and investigate shifts.** Replay the analysis against an approved reference trace or correlate marked test traffic on your own capture path. Check sustained changes in differences across confirmed pairs by sensor and time bucket. Compare gaps with capture drop or ingestion counters and available wire evidence. If a sensor's time is unreliable, retain its raw observations and annotate that interval before using it for ordering.
- **Inspect a copy.** With Wireshark's TShark installed, the read-only example below prints frame number, interface ID where exposed and decoded epoch time. It requires a readable, authorized local capture copy. A blank field needs investigation. A printed interface ID alone does not document its section, and a decoded epoch value does not expose the raw tick words. For IDB options inspect the original file metadata with a format-aware reader. TShark usage here was reviewed against Wireshark documentation.

```sh
tshark -r evidence-copy.pcapng -T fields -e frame.number -e frame.interface_id -e frame.time_epoch
```

## 5. Offline lab · Eight timestamp and ordering checks

Use Python 3.9 or later on an authorized machine. Download the <a href="{{ '/assets/labs/pcapng-timestamp-evidence.py' | relative_url }}" download>Python lab file</a> and run it in the download folder.

```sh
python3 pcapng-timestamp-evidence.py
```

The script uses exact rational arithmetic on synthetic timestamp fields and three offline uncertainty examples. It neither parses capture files nor uses packet bytes, a network or a live clock. Fractions in the output are seconds, so `7/5000` is 1.40 ms.

| Cases | Expected outcome |
| --- | --- |
| Default microseconds; binary resolution; signed offset; two words; B with offset | 100.100 s; 1.5 s; 1 s; 4.294967296 s; 100.105 s |
| Separated bounds | +1.40 to +2.60 ms. B follows A. |
| Overlapping bounds | −0.40 to +1.20 ms. Order is unresolved. |
| Reversed bounds | −2.60 to −1.40 ms. B precedes A under the supplied bounds. If the physical path requires the reverse, revisit the evidence. |

Expect `8 synthetic checks matched`. For a control, change the binary branch in a copy from `radix = 2 if` to `radix = 10 if`. The binary-resolution check should fail at 1.5 s. If the original fails, check the Python version and compare the reported case to the table, including sign and units. The original and changed control were executed with Python 3.12.16. The supplied bounds are training inputs, not measurements of capture hardware.

## 6. Check your reasoning

1. **Both packets have interface ID 0. Is this the same sensor?** Only a qualified section and file identify the relevant IDB. Compare capture provenance.
2. **A display shows nine decimal places. Can you establish sub-millisecond latency?** First establish the source's accuracy and matching observation points, as well as file resolution. Display precision alone leaves those questions open.
3. **The corrected range crosses zero. Which packet came first?** Order remains unresolved under those bounds. Look for independently justified timing evidence or use protocol ordering where the protocol evidence supports it.

Finish when you can decode both time units and the signed file offset, pair observations across sensors, explain the three bound outcomes and reproduce the lab control. For packet length and record clipping, continue with [PCAP snaplen evidence]({{ '/wiki/pcap-snaplen-evidence/' | relative_url }}).

## Official references

Reviewed December 13, 2026. The PCAPNG format reference is an IETF Internet-Draft dated September 19, 2026. The Wireshark field reference is scoped to the release ranges listed on the page.

- IETF PCAPNG draft revision 06, §§4.1–4.4. Sections, interface IDs, timestamp resolution and offset. [PCAPNG format](https://datatracker.ietf.org/doc/html/draft-ietf-opsawg-pcapng-06)
- Wireshark User's Guide, capture and display timing, including classic PCAP format resolution. [Time stamps](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvTimestamps.html) · [Time display formats](https://www.wireshark.org/docs/wsug_html_chunked/ChWorkTimeFormatsSection.html)
- Wireshark's command and field references. [TShark manual](https://www.wireshark.org/docs/man-pages/tshark.html) · [Frame fields](https://www.wireshark.org/docs/dfref/f/frame.html)

[TCP timestamp option evidence]({{ '/wiki/tcp-timestamp-option-evidence/' | relative_url }}) explains how to separate endpoint ticks from capture time and interpret a delayed ACK.
