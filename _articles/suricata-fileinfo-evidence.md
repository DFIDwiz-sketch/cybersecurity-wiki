---
title: "Suricata Fileinfo · From File Observation to Verified Bytes"
description: "Connect Suricata EVE fileinfo to HTTP, distinguish file metadata from extraction, and verify retained bytes in an offline lab."
category: blue-team
tags: [Suricata, HTTP, File Analysis, Network Monitoring, Blue Team, DFIR]
level: Beginner
updated: "2026-12-17"
translation_url: /ko/wiki/suricata-fileinfo-evidence/
---

**Learning goal.** Given an EVE file record, identify the matching HTTP transaction, explain how much the sensor observed, and decide whether a retained copy matches that observation. For the relationship between alerts and transactions, start with [Suricata EVE transaction evidence]({{ '/wiki/suricata-eve-transaction-evidence/' | relative_url }}).

## 1. File metadata, extraction, and verification

A **flow** groups related packets into a conversation. A **transaction** is an application-level exchange within it, such as an HTTP request and response. A protocol parser reconstructs file data when it can recognize a file in that exchange. EVE is Suricata's JSON event output. A `fileinfo` event reports what the parser tracked for one file, including its state and, when available, a digest.

EVE's `files` logger produces metadata. Disk extraction uses the separate `file-store` output and an applicable file storage policy. A **SHA-256 digest** is a compact description of a particular byte sequence. Recalculating it on a retained copy checks whether that copy matches the recorded digest.

| Evidence | What you can use it for | What to check next |
| --- | --- | --- |
| `flow_id` and transaction ID | Find the HTTP exchange on the same sensor and processing run | Match HTTP's top-level `tx_id` to `fileinfo.tx_id`. Zero is valid. |
| `filename`, `size` | Describe the name and size the parser tracked | Treat the observed name as untrusted. The tracked size can differ from the source or endpoint file size. |
| `state`, `gaps` | Assess whether parser completion is supported | `TRUNCATED` or `gaps:true` limits completeness. Review errors, unknown states and missing fields separately. |
| `stored`, `storing` | Identify reported storage and storage still in progress | Verify the file exists now using the correct sensor and retention window. |
| `sha256` | Compare the logged digest with the digest of recovered bytes | An optional field. Account for truncation and gaps even when there is a hash match. |

## 2. Normal case · a report download

**Synthetic example.** An authorized sensor can see cleartext HTTP on an internal service segment. Its HTTP record shows `GET /reports/summary.txt` with status `200`, `flow_id:7201`, and `tx_id:0`. The same sensor and run emit a `fileinfo` record with `fileinfo.tx_id:0`, `file_id:11`, and `size:16`. The logger reports `state:"CLOSED"`, `gaps:false`, `stored:true`, and a SHA-256 digest for the bytes `training report\n` (including the final newline).

1. Match both events by sensor, processing run, flow, and transaction. One exchange can contain multiple file objects. Keep the file-level record and its `file_id` when present. Avoid treating the file ID as globally unique.
2. Use the sensor's configuration to find the retained copy. In file-store v2, a stored object is named by its SHA-256 digest under a directory named for the first two hexadecimal characters. Check storage status and the incident time window before obtaining a copy.
3. Hash the retained bytes and compare the digest and size with the file record. If both match, the copy matches the sensor's recorded file representation. Verify endpoint write, application receipt, or execution with separate telemetry as needed. HTTP `200` records a response status.

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/suricata-fileinfo-evidence.en.svg' | relative_url }}" width="360" height="418" style="max-width:100%;height:auto" alt="Match the HTTP exchange in the same sensor and run, read file state and storage, hash the retained copy, and confirm application or endpoint outcomes separately.">
  <figcaption>Transaction association, observed content, and endpoint outcome each require evidence.</figcaption>
</figure>

## 3. Misuse and visibility gaps

A familiar filename can appear on an unexpected transfer. An ordinary report download and a policy-violating transfer may share a path, name, and successful response. Compare direction, the authenticated account, approved destination, and application audit records. A rule or a file storage policy can explain why the sensor paid attention to a file. Neither a storage trigger nor the filename establishes malware or attribution.

A missing file record can mean the sensor saw an encrypted segment, the protocol parser did not expose a file, capture or reassembly dropped data, or filtered output did not reach the collector. A truncated result can also reflect configured stream depth or protocol body limits. Check the approved inspection point relative to TLS termination. Verify the parser, logger, and capture configuration version before interpreting coverage.

Repeated storage of the same content can update file-store timestamps. A disk timestamp is therefore insufficient to attribute a digest to a particular transaction. Preserve the raw EVE line and the runtime context, especially when requirements include a precise chronology.

## 4. Collect, detect, and respond

1. **Collect the minimum evidence.** Preserve original HTTP and `fileinfo` records, UTC times, direction when known, the sensor and its run or capture ID, and the effective configuration. Record where packet loss, TCP reassembly, and output delivery are measured. Application audit and endpoint telemetry are separate collection sources, so confirm their coverage and clock differences. Use exact integers for identifiers when indexing JSON.
2. **Investigate by transfer.** Restrict the search to one sensor and run. Group by flow and transaction, then review each file record. Flag ambiguous associations, missing retained files, and digest disagreements for triage. Verify logger settings and storage retention before treating a missing copy as suspicious. Compare policy-defined upload or download direction and corroborate using account and application evidence before escalating.
3. **Preserve and contain when supported.** Obtain only authorized, readable copies under the evidence handling policy. Calculate the digest without opening or executing suspicious content. If a digest differs, preserve both the record and the copy with source and acquisition timestamps, then check object selection, retention, and the export pipeline. When host evidence confirms a harmful outcome, use the incident response procedure to scope affected endpoints and contain confirmed exposure.

See [Suricata sensor health]({{ '/wiki/suricata-sensor-health-evidence/' | relative_url }}) for capture and logging gaps and [Zeek HTTP file evidence]({{ '/wiki/zeek-http-file-evidence/' | relative_url }}) for an independent sensor's object IDs.

## 5. Offline lab · verify the evidence in 13 synthetic cases

[Download the Python lab]({{ '/assets/labs/suricata-fileinfo-evidence.py' | relative_url }}). In a writable directory on an authorized workstation, use Python 3.10 or newer and optionally jq 1.7 for the display command. The lab uses synthetic events and harmless in-memory text. It sends no traffic, reads no captured files, and needs no Suricata installation. The generated rows include `sensor` and `run` as illustrative collector provenance fields.

~~~bash
python3 suricata-fileinfo-evidence.py
python3 suricata-fileinfo-evidence.py --emit-eve > training.eve.jsonl
jq -c 'select(.event_type == "fileinfo") |
  {flow_id, tx_id: .fileinfo.tx_id, state: .fileinfo.state,
   gaps: .fileinfo.gaps, stored: .fileinfo.stored,
   size: .fileinfo.size, sha256: .fileinfo.sha256}' training.eve.jsonl
~~~

The first command should finish with `13/13 matched`. In the second command, the JSON lines contain a single synthetic HTTP and a single file event. The jq result should show flow `7201`, transaction `0`, state `CLOSED`, `gaps:false`, `stored:true`, size `16`, and a SHA-256 beginning with `db02dd1c`. The filter projects fields only. It neither joins records nor validates an artifact.

| Lab result | What to inspect |
| --- | --- |
| `http-unresolved` or `http-ambiguous` | Check sensor and run, transaction ID presence, and duplicates in raw records. |
| `incomplete-observation` or `completeness-unverified` | Check gaps or parser state and review stream and protocol depth limits. |
| `stored-copy-unavailable` | Check retention, archive location and access for that sensor. |
| `copy-disagrees` | Recheck object selection and hashing. A same-size copy can contain different bytes. |

**Verification scope.** The 13 cases ran with Python 3.12 and the projection with jq 1.7. The Suricata 8.0.8 behavior was checked against OISF documentation. A live sensor, packet replay, and actual disk extraction require their own validation.

## 6. Check your understanding

1. Both records have flow `7201` and transaction `0`, but they came from different sensors. Can you join them? **Answer.** Keep them unresolved. The shared numbers do not establish the same processing context.
2. A retained copy matches a logged hash, and the file state is `TRUNCATED`. What can you say? **Answer.** The hash can describe the retained bytes. The observation remains incomplete, and the full endpoint file needs independent verification.
3. `stored:true` appears but the copy is missing. Is the log necessarily false? **Answer.** Check the correct sensor and retention period first. The report describes storage at the time of logging.

**Completion.** Reproduce the normal result and explain, using the lab, why a hash match cannot resolve the wrong-sensor case, why a truncated copy stays incomplete, and why a size match alone cannot verify the bytes.

## 7. Official references

Reviewed **17 December 2026**. The versioned Suricata guidance below covers **8.0.8** and uses **file-store v2**. Older descriptions of file-store v1 apply to the historical format removed in Suricata 6.

- EVE structures and logger options. [OISF EVE JSON format](https://docs.suricata.io/en/suricata-8.0.8/output/eve/eve-json-format.html) · [OISF EVE output](https://docs.suricata.io/en/suricata-8.0.8/output/eve/eve-json-output.html)
- Storage layout, deduplication, and visibility limits. [OISF file extraction](https://docs.suricata.io/en/suricata-8.0.8/file-extraction/file-extraction.html) · [OISF configuration](https://docs.suricata.io/en/suricata-8.0.8/configuration/suricata-yaml.html)
- Display filter and JSON field access. [jq 1.7 manual](https://jqlang.org/manual/v1.7/)

[Previous · Suricata EVE transaction evidence]({{ '/wiki/suricata-eve-transaction-evidence/' | relative_url }}) · [Next · Zeek HTTP file evidence]({{ '/wiki/zeek-http-file-evidence/' | relative_url }})
