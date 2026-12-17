---
title: "Zeek HTTP File Evidence · From Transaction to Stored Bytes"
description: "Join HTTP transactions and files using UID, FUID, and direction. Distinguish observed content, capture gaps and extraction limits."
category: network
tags: [Zeek, HTTP, File Analysis, Network Monitoring, Blue Team, DFIR]
level: Beginner
updated: "2026-12-08"
translation_url: /ko/wiki/zeek-http-file-evidence/
---

**Learning path** · [Zeek connection evidence]({{ '/wiki/zeek-conn-evidence/' | relative_url }}) → HTTP file evidence → [HTTP evidence]({{ '/wiki/http-evidence/' | relative_url }}).

A web alert points to a suspicious upload. Your network sensor reports one HTTP connection with a successful response and several objects in `files.log`. Which object came from the client? Did the sensor observe all its bytes? Does a copy still exist? Answer these questions separately before associating a file with the alert or reporting that it ran on the target.

## Read each record at its own scope

Zeek's **File Analysis framework** receives file data from supported analyzers, detects properties such as a probable MIME type, and can apply optional hashing or extraction. An **FUID** identifies a file observation. A connection **UID** links records for one observed connection. One HTTP connection can carry several request/response pairs, and one pair can reference several FUIDs. Treat the UID and FUID as scoped keys. Keep the sensor or dataset identity with them when pooling records from separate deployments, captures or replays.

<figure>
  <img src="{{ '/assets/diagrams/zeek-http-file-evidence-en.svg' | relative_url }}" alt="Use the connection UID to find candidate HTTP transactions. Choose the transaction depth and request or response direction, then join its FUID to files.log. Check any extracted artifact separately.">
  <figcaption>Start from the right transaction and direction. A match in files.log establishes a file observation, and storage is a separate check.</figcaption>
</figure>

| Source | Evidence it provides | Interpretation limit |
|---|---|---|
| `conn.log`, scoped `uid` | Observed connection and originator/responder addresses | The connection alone does not identify a transaction or file. |
| `http.log`, `uid` and `trans_depth` | A specific request/response pair and its method, URI and status | Select `orig_fuids` for files attributed to the connection originator or `resp_fuids` for responder files. These are ordered vectors from the HTTP entity analyzer, subject to configured count limits. |
| `files.log`, `fuid`, `source`, `is_orig` | File observation, source analyzer and direction when supplied | Check the associated `uid` where present in the 8.2.1 schema. Start with the FUID and verify scope. A file can be logged without a saved copy. |
| `seen_bytes`, `total_bytes`, `missing_bytes`, `overflow_bytes`, `timedout` | Bytes passed for analysis, expected size if known, observed gaps, bytes not delivered to stream file analyzers, and a timeout indication | Missing or omitted fields are unknown until the schema and ingest mapping explain them. Equal sizes do not prove complete capture of the original object or successful storage. |
| `extracted`, `extracted_cutoff`, saved bytes and hash | With the relevant extraction policy, Zeek can report a local filename and whether extraction was cut off | Verify the artifact still exists, its actual size and hash, and which bytes the hash covers. The path is local to that sensor or pipeline. |

## Compare a normal exchange with a misleading match

In the fictional fixture, connection `C-demo` has two HTTP transactions. Depth 1 is `GET /manual.txt`, with response FUID `F-guide`. Its file row shows a responder observation, 18 of 18 bytes provided for analysis, no recorded gaps, and a reported extraction. This makes it a candidate for verifying a saved copy on the sensor. At depth 2, `POST /form` references `F-form` in `orig_fuids` and `F-ack` in `resp_fuids`. The successful response belongs to the exchange, but the request and response observations are different objects. The fixture has no file row for `F-ack`. Report that collection gap without claiming that no response body existed.

Compare a later `206 Partial Content` response. Zeek can analyze every byte it saw for the response entity and still observe only a portion of the full representation. Use HTTP range and representation metadata when available, or retrieve a separately approved reference from the responsible system. An extraction cutoff is another case: the analyzer can see sufficient bytes while the extraction policy writes a shorter copy. A synthetic record that reports a successful extraction never substitutes for a disk check.

## Investigate content safely

1. **Preserve the observation.** Keep the raw Zeek rows, sensor and worker or capture identity as appropriate, UTC timestamps, the Zeek version, loaded file/HTTP policies and exported field schema. Keep direction, UID, transaction depth, FUID and the transfer status together in your case notes. If capture was asymmetric, truncated, or TLS encrypted the HTTP body at the sensor, report the visibility limit before treating missing file rows as evidence of absence.
2. **Triage mismatches with surrounding evidence.** A filename can come from the sender; a type can come from bytes recognized by a signature. File extensions, HTTP Content-Type and Zeek MIME inference may disagree for benign reasons or because someone mislabeled the data. Verify the exact observed bytes and compare the route, method, endpoints and activity window. A mismatch, file extension or hash of a partial file does not establish malware or attribution.
3. **Distinguish missing bytes from policy.** Review file counters, analyzer limits, content ranges, capture loss and exports. A timeout or an export gap can reduce confidence without identifying the cause. Verify optional fields against the deployed schema and check whether SIEM parsing preserved arrays and unset values. Avoid a one-to-one join on UID when multiple requests share it.
4. **Corroborate handling, then respond.** Preserve any authorized extracted artifact in controlled evidence storage and compute its hash without opening or executing it. Compare hashes only across equivalent byte sets. File analysis and hashing policies are optional, and a missing hash can be a coverage issue. For a suspected unsafe upload, compare approved web/proxy, application and endpoint file events to establish server-side acceptance and storage. Use process execution or other host evidence for execution claims. Do not move potentially sensitive extracted content into a public location.

## Offline lab · nine scoped joins

Save [review-zeek-files.py]({{ '/assets/labs/zeek-http-file-evidence/review-zeek-files.py' | relative_url }}){: download="review-zeek-files.py"} and [fixture.json]({{ '/assets/labs/zeek-http-file-evidence/fixture.json' | relative_url }}){: download="fixture.json"} in the same directory. Run with Python 3.8+. The JSON uses Zeek-shaped records and a teaching-only `stream` label for source scope. It contains no file payloads. The script queries no network and does not open the extraction filenames.

```sh
python3 review-zeek-files.py fixture.json
```

| Cases | Expected conclusion |
|---|---|
| `response-extraction`, `request-metadata` | A reported extraction still needs storage verification. A file event with no extraction field is metadata only in this evidence set. |
| `wrong-direction`, `missing-file-row` | The selected direction may lack the FUID, or the referenced FUID can lack a supplied file row. |
| `cutoff`, `range`, `byte-gap`, `unknown-total` | Separate policy cutoff, HTTP range response, recorded gap and unverified completeness. |
| `conflict-in-other-stream` | The same-looking IDs in the other synthetic source do not justify borrowing the first source's result. Check the file direction within the selected source. |

Expect nine result lines and exit status zero. To verify a failing control, edit a copy of the JSON so that `response-extraction` expects `file-metadata-only`; use the edited file as the script's argument and check for a mismatch and nonzero exit. If the command cannot open the fixture, confirm the file names and working directory. **Validation scope** · The JSON joins and failure control ran on cloud Linux with Python 3.12. Zeek protocol behavior, file policies and fields were reviewed in documentation.

## Knowledge check and completion

1. **Two HTTP rows share the same UID. Which identifies the uploaded file?** Pick the matching transaction depth in the right sensor scope, choose its request-side FUID, and compare the file row.
2. **A response has 10 of 10 bytes and status 206. What does this establish?** It describes a partial HTTP response entity. Determine its range and representation before judging the full object.
3. **The file row names an extraction. Can you report a saved copy?** First check that the artifact exists now, what bytes are present and whether the reported extraction was cut off.

Complete the lab when you can explain all nine outcomes and write a one-paragraph finding that separates observed transfer, artifact preservation and endpoint activity.

## Official references

Reviewed **2026-12-08**. The field references are for Zeek 8.2.1. The walkthrough for Zeek 8.0.5 illustrates the file-observation and extraction distinction. Check the schema and policies of the installed release. RFC 9110 defines HTTP range response semantics (June 2022).

- [Book of Zeek 8.2.1 · HTTP::Info](https://docs.zeek.org/en/v8.2.1/scripts/base/protocols/http/main.zeek.html#type-HTTP::Info)
- [Book of Zeek 8.2.1 · Files::Info](https://docs.zeek.org/en/v8.2.1/scripts/base/frameworks/files/main.zeek.html#type-Files::Info)
- [Book of Zeek 8.0.5 · files.log walkthrough](https://docs.zeek.org/en/v8.0.5/logs/files.html)
- [RFC 9110 · 206 Partial Content](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.3.7)

[Suricata Fileinfo · From File Observation to Verified Bytes]({{ '/wiki/suricata-fileinfo-evidence/' | relative_url }}) covers how to distinguish EVE file observation, reported storage, and a verified copy.
