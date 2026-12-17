---
title: "Zeek DNS Evidence · Join Questions and Connections Without Losing Rows"
description: "Interpret dns.log fields, retain multiple DNS questions per connection, and assess missing replies and UDP-to-TCP candidates."
category: blue-team
tags: [Zeek, DNS, Network Monitoring, Detection Engineering, Blue Team, DFIR]
level: Intermediate
updated: "2026-12-03"
translation_url: /ko/wiki/zeek-dns-transaction-evidence/
---

A sensor records a truncated DNS reply, an answer over TCP, and an empty row next to both. A dashboard joins on DNS transaction ID and counts them as one failure. Start by separating transport context, visible DNS messages and the application's later actions.

## 1. Choose a key for the observation you need

Zeek's **`conn.log`** summarizes a transport flow. It also tracks UDP using a flow model even though UDP has no handshake. **`dns.log`** represents DNS protocol observations and can have multiple rows for a single transport UID. Zeek's **`uid`** identifies its connection, while **`trans_id`** is a 16-bit value from the DNS message, used on that transport to associate an outstanding query with a reply. IDs can be reused. A recursive resolver may send a different upstream query on a different connection.

| Field or evidence | What it supports | Limit to preserve |
| --- | --- | --- |
| Sensor provenance + `uid` | Link a DNS row to its matching Zeek flow | Keep capture or run identity where streams may be replayed or combined |
| `trans_id`, `query`, `qtype_name` | Interpret candidates inside a flow and time window | An ID can recur even in the same flow. A and AAAA are distinct questions |
| `rcode_name`, `TC`, `answers`, `TTLs` | Describe what Zeek could summarize about the DNS observation | Optional fields and analyzer settings matter. The record is not a full packet dump |
| `ts` and `rtt` | Zeek event timing and, if available, observed query-to-reply delay | Collector receipt time and endpoint application latency are different measures |

Use the original source metadata supplied by the collection pipeline. In the exercise below, `sensor` is a synthetic metadata field, outside the native `DNS::Info` schema. The join from a connection to DNS rows is one-to-many. Keep rows that fail to join visible during investigation.

## 2. Follow a normal UDP truncation and TCP answer

These rows are **fictional**, from one capture near a client. Zeek sees an A question for `svc.example` and a truncated UDP response. The client soon asks the same name and type of the same destination over TCP. A different source port, UID and DNS transaction ID are possible. The second observation has an A answer. A separate AAAA lookup on the first UDP flow yields NOERROR with no logged answer.

| Time (relative) | Transport evidence | DNS observation |
| --- | --- | --- |
| 0 ms | UDP, UID `CU1` | `svc.example` A, ID 41, `TC=true` |
| 30 ms | TCP, UID `CT1` | `svc.example` A, ID 92, NOERROR, `192.0.2.42` |
| Nearby | UDP, UID `CU1` | `svc.example` AAAA, ID 42, NOERROR, no logged answer |
| Later | UDP, UID `CU1` | Another question reuses ID 41 |

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/zeek-dns-transaction-en.svg' | relative_url }}" alt="One UDP connection UID links to multiple DNS rows. A later TCP answer uses a different UID and can be compared by question, endpoints and time.">
  <figcaption>Keep each DNS row under the originating connection. Correlate the potential TCP follow-up across flows using the question, endpoints and time.</figcaption>
</figure>

A truncated reply sets the TC bit and may prompt a client to retry over TCP. The matching TCP request here is a strong candidate, not a guaranteed causal link. Confirm with packet timing, connection endpoints and, where available, resolver or client evidence. A DNS response does not establish that the application used the address, connected or transferred data.

## 3. Collect, detect and respond

1. **Write down the observation point.** Preserve the sensor location, capture/run identity, ingest provenance, time zone and clock uncertainty. A client VLAN, a recursive resolver uplink and a forwarded capture answer different questions. Behind a NAT or shared resolver, the visible address might represent many applications. When authorized, compare endpoint or resolver logs to recover that context.
2. **Read each DNS row before counting.** `NXDOMAIN` reports that the queried name does not exist in the observed response. `SERVFAIL` reports failure to process the request. NOERROR with no logged answers is a candidate for NODATA, not proof. Inspect the actual response, question type, answer and authority sections when deciding whether the requested RRset was absent. A missing `rcode_name` is inconclusive. Check truncated capture, asymmetric visibility, filtering, parser fields and log retention before concluding that the server never replied.
3. **Check the surrounding transport.** Join matching flow records by source and UID and keep all DNS rows. A subsequent TCP query should be evaluated using a short, locally justified window, sensor viewpoint, normalized name, type and compatible resolver endpoints. Do not expect equal UIDs or IDs across transports. Inspect PCAP if available. If the network view changes, adjust for NAT, resolver routing or proxying and document any uncertainty.
4. **Establish a baseline before escalation.** Group suspicious-looking rows by source, resolver, question type, suffix and time. Compare with workload deployment, known DNS search expansion and resolver issues. Repeated unusual queries or answers can be hypotheses for covert communication. Normal updates, service discovery and retries can produce similar signals. Corroborate with process attribution, expected destinations and related network evidence. Restrict or remediate only under the authorized incident procedure.
5. **Check visibility before relying on absence.** A sensor on an encrypted DoH or DoT leg generally cannot see the underlying questions as ordinary DNS rows. An absent row can also reflect a local cache, policy logging choices or an unobserved network path. Use approved telemetry from the resolver or endpoint when needed.

For JSON-lines `dns.log` exported in the Zeek field schema, this read-only `jq` expression selects candidates with truncation or no logged response code. Point it at a file already restricted to the authorized sensor and interval. Include provenance in multi-source exports. The results are triage candidates.

~~~bash
jq -c 'select(.TC == true or (.rcode_name == null)) |
  {uid, trans_id, query, qtype_name, rcode_name, TC}' dns.log
~~~

## 4. Approved offline exercise · nine checks

Download <a href="{{ '/assets/labs/review_zeek_dns.py' | relative_url }}" download>review_zeek_dns.py</a>. Run with Python 3 in a private working directory. The file contains fictional records and uses no live capture or network access.

~~~bash
python3 review_zeek_dns.py
python3 review_zeek_dns.py --dns-json |
  jq -c 'select(.TC == true or (.rcode_name == null)) |
  {uid, trans_id, query, qtype_name, rcode_name, TC}'
~~~

| Check | Expected result |
| --- | --- |
| Join with provenance and UID | Four rows from sensor A's UDP flow, a separate sensor B row and an unmatched row to review |
| Reused ID and potential TCP follow-up | Same ID can appear on different questions. The candidate TCP row has a different UID and ID |
| Response classification | Truncation, NOERROR with no logged answer, missing code, NXDOMAIN and SERVFAIL stay distinct |
| `jq` selection | Two rows. One has `TC=true` and one has a missing response-code field |

Expect `9 controls passed.` If `jq` shows keys with null values, compare the original JSON before deciding whether the field was absent. If no rows match on your own export, confirm newline-delimited JSON, field names, scope and the presence of actual candidate events. Python 3.12.16 and jq 1.7 were used for the synthetic checks. Zeek analyzer and field behavior were reviewed against the official documentation.

## 5. Check your understanding

- **Can you use `trans_id` as a global event key?** No. Keep source, flow, question, type and timing. Multiple clients or successive questions can use the same value.
- **Should a join keep one row per UID?** No. Each distinct DNS observation for a flow is relevant, including different types and outcomes.
- **Does NOERROR without `answers` prove a negative answer?** It describes the summarized log. Confirm the packet or resolver evidence, including answering type and authority data.
- **What supports a UDP-to-TCP fallback?** Truncation followed by a timely compatible question to the same resolver is a candidate. Confirm with packet or endpoint evidence, especially where several clients share a view.

**Completion criterion.** Run the nine checks and the two-row filter. Write a short interpretation that names the probable fallback, one alternative and one observable fact that would distinguish them.

[Previous · Zeek connection evidence]({{ '/wiki/zeek-conn-evidence/' | relative_url }}) · [Continue · DNS TCP fallback]({{ '/wiki/dns-tcp-fallback-evidence/' | relative_url }})

## Official references

Reviewed December 3, 2026.

- Zeek, [dns.log](https://docs.zeek.org/en/current/reference/logs/dns.html), [DNS::Info fields](https://docs.zeek.org/en/current/scripts/base/protocols/dns/main.zeek.html) and [conn.log](https://docs.zeek.org/en/current/reference/logs/conn.html). Upstream 9.0 documentation at review. Confirm schema and policies on the installed sensor.
- IETF, [RFC 7766](https://www.rfc-editor.org/rfc/rfc7766.html), March 2016, and [RFC 2308](https://www.rfc-editor.org/rfc/rfc2308.html), March 1998. TCP transport for DNS and negative response semantics.

## Compare the network record with endpoint evidence

Use [Sysmon Event 22]({{ '/wiki/sysmon-dns-query-evidence/' | relative_url }}) to attribute a lookup on Windows before correlating it with Zeek observations.
