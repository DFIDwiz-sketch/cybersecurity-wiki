---
title: "OTLP Log Delivery · Investigate Partial Success and Missing Records"
description: "Read OTLP/HTTP response bodies, identify the delivery hop that acknowledged a log batch, and trace missing records through a collector to the search index."
category: blue-team
tags: [OpenTelemetry, OTLP, Audit Logs, Blue Team, Detection Engineering, DFIR]
level: Beginner
updated: "2026-12-14"
translation_url: /ko/wiki/otlp-log-delivery-evidence/
---

A dashboard can show successful HTTP requests while a detection misses records from those requests. In OpenTelemetry Protocol (OTLP), HTTP 200 can mean that the next receiver accepted only part of a batch. Even full acceptance is evidence about one connection between a sender and a receiver. This chapter follows **logs over OTLP/HTTP**. OTLP/gRPC has its own status and retry rules.

## Identify what each stage can attest to

A **log record** is one item in a log export. A **batch** is the set of records carried in one request. In the OpenTelemetry Collector, a **receiver** accepts telemetry, **processors** can select or transform it, and **exporters** send it to configured destinations. One receiver acknowledgement can be followed by several independent downstream exports. A queue, filter, or backend delay can separate acceptance at the first hop from visibility in a search index.

<figure>
  <img src="{{ '/assets/diagrams/otlp-log-delivery-en.svg' | relative_url }}" width="640" height="420" alt="A source sends 100 records. The collector acknowledges acceptance of 97 and rejection of three. After processing or queueing, separate exporters can send records to a searchable SIEM and an archive. Each destination needs independent evidence.">
  <figcaption>OTLP acknowledges one hop at a time. A batch count can be reconciled only across observations with compatible scope.</figcaption>
</figure>

## Read the response before classifying the batch

The body of an OTLP/HTTP logs success response is an `ExportLogsServiceResponse`. In the schema the field is `partial_success`, with `rejected_log_records` and `error_message`. OTLP/HTTP JSON uses lower camel case, so these appear as `partialSuccess`, `rejectedLogRecords` and `errorMessage`. The count is a signed 64-bit integer in the schema and is normally emitted as a decimal string in ProtoJSON. The count is a number of records, without per-record identities.

| Observed response to a logs export | What the sender can establish | What to do |
| --- | --- | --- |
| 200 and a decoded success response with no partial-success detail | This receiver accepted the entire request. The logs protobuf also treats an empty partial-success message as equivalent to absence. | Preserve a record of receiver acceptance and verify the next hop. |
| 200 with `rejectedLogRecords > 0` | This receiver reports that it rejected the stated number of records. | The OTLP client must not retry that request. Inspect receiver diagnostics and source evidence before planning scoped recovery. |
| 200 with count `0` and non-empty `errorMessage` | The receiver accepted the batch and issued a warning or suggestion. | Investigate the warning without treating it as loss or replaying the request. |
| 429, 502, 503, 504 | OTLP/HTTP lists these errors as retryable. | Follow the exporter's retry budget. For backpressure, honor `Retry-After` when supplied. Otherwise use backoff as the specification describes. |
| Other 4xx/5xx, such as 400 or 500 | The OTLP/HTTP table does not permit retrying these responses. | Investigate the endpoint, request and receiver error. Confirm the protocol and hop before applying the rule. |
| No usable acknowledgement, including a lost response | The request may or may not have reached the receiver. | Check sender and receiver evidence. A retry after ambiguous delivery can produce duplicates. |
| 200 but body is HTML or cannot be decoded as the expected response | The HTTP status alone is insufficient to determine OTLP acceptance. | Check the protocol, response content type, proxy route and exporter diagnostics. |

A 200 in a proxy access log contains no partial-success count. An empty decoded Protobuf success message can have a zero-byte binary encoding. The table assumes you know which encoding the exporter expected and that you observed or decoded the actual receiver response. Avoid converting a JSON parsing failure or missing body capture into a claim about missing logs.

## Work a synthetic delivery example

A test application generates 100 numbered audit records under one synthetic run ID. Its collector returns the fictional OTLP/HTTP JSON response below. The application was configured to send these 100 records in one request and no other producer shares the ID.

```json
{"partialSuccess":{"rejectedLogRecords":"3","errorMessage":"Lab validation rejected 3 records"}}
```

1. At 09:00 UTC, the collector reports accepting 97 records and rejecting three. This message alone cannot identify which three.
2. At 09:01 UTC, a search over the expected index and both the event-time and ingestion-time ranges finds 94 distinct test record IDs. Do not assign the remaining gap to the collector from subtraction alone. The earliest search can miss arrivals still queued, records indexed late, or data routed elsewhere.
3. At 09:04 UTC, three new IDs appear and no duplicate IDs are found in either search snapshot. The 97 distinct IDs now visible are consistent with the accepted count in this isolated run. The original full manifest identifies the three IDs still absent. To attribute their rejection to a particular rule, compare the receiver diagnostics or another authorized, record-level observation.

If an excessive batch, changed parser, or misrouted export affects a security source, normal aggregate ingestion volume may hide the impact. Check the configuration and change history before assigning intent. Treat receiver diagnostics as untrusted data when displaying them. They can contain attacker-controlled text or sensitive details. Redact them and rely on structured fields and independent evidence for decisions.

## Collect, detect and respond

1. **Map the exact route and versions.** Record protocol and endpoint, service and signal, collector distribution and version, receiver/processor/exporter IDs, and tenant or index. Capture UTC send and receive times, expected record count and exporter outcome. Use authorized debug data or controlled synthetic IDs and minimize payload collection. TLS ciphertext and proxy status logs cannot expose the response body on their own.
2. **Measure each boundary.** When the Collector's internal telemetry is enabled and scraped, consult the log counters for accepted and refused records at the receiver and sent, send-failed and enqueue-failed records at the exporter. Examples in the current reference include `otelcol_receiver_accepted_log_records`, `otelcol_receiver_refused_log_records`, `otelcol_exporter_sent_log_records`, `otelcol_exporter_send_failed_log_records` and `otelcol_exporter_enqueue_failed_log_records`. Verify the names and labels exposed by the deployed version and reader. Some formats render counters with a `_total` suffix. Use reset-aware changes within the same time window and distinguish separate exporters and instances. Retries, filtering, fan-out, queue backlog, resets and scrape gaps can invalidate a simple subtraction. Send failures alone do not establish permanent loss.
3. **Verify a known record from source to search.** After checking the path, use an approved marker with a test-run ID and per-record ID. Track source emission, receiver acknowledgement, exporter evidence and backend availability. Inspect the applicable queue and retry policy, processor filters, destination routes and event-time plus ingestion-time search ranges. Compare against a known-good allocation of volume across the same path and investigate where observability stops.
4. **Recover within the affected scope.** Fix permanent format or routing problems before any planned recovery. If an authoritative source allows reconstruction, preserve the original, identify affected records, coordinate any replay separately and check for duplicates. Do not automatically replay a partially accepted batch. Report the affected source, destination and interval, how many records were definitely rejected where known, and what remains unaccounted for.

Pair this approach with [Splunk index-time evidence]({{ '/wiki/splunk-index-time-evidence/' | relative_url }}) to distinguish loss from search-time visibility, and [scheduled detection gaps]({{ '/wiki/splunk-scheduled-detection-gap-evidence/' | relative_url }}) to validate whether a late record could have been seen by a given rule run.

## Run an offline response review

Use Python 3.9+ in a self-owned or explicitly approved environment. [Download the Python lab]({{ '/assets/labs/otlp-log-delivery-evidence.py' | relative_url }}) and run it from the download folder.

```bash
python3 otlp-log-delivery-evidence.py
```

Expect 12 `PASS` lines and `12 synthetic cases passed.` The cases include full acceptance, an empty partial message, partial rejection, warning-only acceptance, retryable and non-retryable HTTP errors, missing response, a non-OTLP body, and mismatched counts. The script classifies built-in synthetic statuses and JSON response bodies and shows the accepted count when justified. It opens no sockets and stores no logs. It is a limited fixture reader, not a full ProtoJSON or OTLP implementation. Collector and backend behavior were reviewed in documentation only.

If a check disagrees with the expected result, start with the HTTP status and whether the response was decoded. Then check the count against the number in the request and look for warning text. If you change a fixture by hand, update its expected result only after explaining why it should change. A PASS on a rejection case means the expected classification was reproduced.

## Check your understanding

1. **An OTLP/HTTP logs request returns 200 and rejected count 3. Should the exporter replay all 100 records?** No. The partially accepted response is terminal for that request. Investigate the rejection and plan scoped recovery only when the affected records are identified.
2. **The count is zero and there is warning text. How many records did the receiver reject?** Zero. The warning does not negate acceptance.
3. **The receiver reports 97 accepted and a SIEM search has 94 at the first observation. How many were permanently lost?** The observations do not establish permanent loss. Check downstream routing, processing, queueing, and search visibility with independent evidence.
4. **The sender timed out after writing the body. Can a subsequent retry duplicate records?** Yes. The receiver could have accepted the original request before the response was lost.

Finish when you can classify all 12 cases, name the hop each observation describes, and produce a short investigation note that separates acknowledged, rejected, searchable and unknown records.

## Official references

Reviewed 2026-12-14. Scope covers the current stable OTLP logs contract, the current logs protobuf schema, and the current Collector telemetry reference.

- OTLP/HTTP response status, partial success, retries and per-hop delivery. [OpenTelemetry Protocol specification](https://opentelemetry.io/docs/specs/otlp/)
- Empty partial-message behavior and record count. [OpenTelemetry logs service protobuf](https://github.com/open-telemetry/opentelemetry-proto/blob/main/opentelemetry/proto/collector/logs/v1/logs_service.proto) · [ProtoJSON encoding](https://protobuf.dev/programming-guides/json/)
- Collector stages and operational telemetry. [Collector architecture](https://opentelemetry.io/docs/collector/architecture/) · [Collector internal telemetry](https://opentelemetry.io/docs/collector/internal-telemetry/)
