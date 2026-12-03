---
title: "HTTP Interim Responses · 100 Continue and 103 Early Hints"
description: "Distinguish interim headers, request body transfer and the final response using five loopback controls."
category: network
tags: [HTTP, HTTP Status Codes, Network Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-03"
translation_url: /ko/wiki/http-interim-response-evidence/
---

A client trace shows `HTTP/1.1 100 Continue` followed by `413 Content Too Large`. Which outcome should go in the incident report? Start with the final status, then use body-transfer and application evidence to establish what actually happened. This chapter extends [HTTP requests, responses and web log investigation]({{ '/wiki/http-evidence/' | relative_url }}).

## 1. Follow a request from headers to outcome

An **interim response** carries information while an HTTP request is being handled. Its status is in the 100–199 range. An ordinary exchange has zero or more interim responses and then one **final response**. A connection or stream failure can prevent observation of the final response. In HTTP/1.1 the interim response ends at the empty line after its header fields and carries no response content. In HTTP/2 and HTTP/3 the protocol uses header blocks rather than HTTP/1.1 status lines. Keep the stream identifier when the connection carries concurrent requests.

A client with a body can send `Expect: 100-continue` with the request headers. This gives the server an opportunity to return a final status early, before an unnecessary transfer. If the server sends 100, the waiting client can send its body. Clients can also proceed after a wait; curl exposes that wait through `--expect100-timeout`. Therefore a missing 100 and an observed upload can be consistent.

**Normal upload example.** A client sends POST headers with `Expect: 100-continue` and a declared 11-byte body. The origin responds 100. The client sends 11 bytes, the application reads the body and the origin responds 201. To prove the intended object exists, check the object identifier or operation record. The status history alone gives the server's reported result.

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/http-interim-response-en.svg' | relative_url }}" width="420" height="336" alt="POST headers start the exchange. The server may send 100, leading to a body transfer and a final response, or send a final 413 before receiving the body.">
  <figcaption>Figure 1. Two observed HTTP/1.1 loopback paths. A client can also send its body after waiting without seeing a 100.</figcaption>
</figure>

## 2. Compare status blocks and final outcomes

| Status | What it tells you | Evidence to check next |
| --- | --- | --- |
| 100 Continue | A participant has signalled that request content can follow | Confirm the sender and bytes at the relevant hop, then find the final response |
| 103 Early Hints | Header hints, often Link fields about resources a client might preload | Find the final status and headers and verify any follow-up resource request separately |
| 101 Switching Protocols | An HTTP/1.1 Upgrade was accepted and subsequent bytes use the agreed protocol | Inspect the Upgrade negotiation. The same exchange does not continue to a final HTTP status line |
| 201 Created | The final response reports that a resource was created | Correlate the target or returned resource identifier with application evidence |
| 413 Content Too Large or 417 Expectation Failed | The sender rejects the content size or cannot meet the expectation, respectively | Find which hop issued it. Check observed bytes and whether a later request occurred |
| 503 Service Unavailable | This request received a final service-availability error | Identify the emitting hop and check upstream and application records |

**Normal retrieval example.** A response stream shows two 103 blocks with different Link values. Its final response is 200. The 103s belong to the original request. A client might act on those hints before the final response, but only a separate client or network observation establishes that it did. A final 503 is equally possible after the same hints. HTTP/2 and HTTP/3 do not use 101 to switch protocols.

## 3. Investigate mismatches across an edge and origin

A proxy is a participant with separate client-facing and upstream exchanges. HTTP semantics call for forwarding informational responses unless the proxy requested their generation. The proxy can also generate 100 in defined circumstances, and actual software and configuration determine what your sensors see. A client-side 100 can therefore coexist with an origin-side rejection. A final status alone does not reveal whether a sender already transmitted body bytes or whether an upstream handler consumed them.

**Fictional investigation.** An edge metric counts a 103 as a second successful page response and reports apparent extra traffic. In the client trace, the 103 and final 503 share one HTTP stream. In a separate case, a rejection after 100 is counted as a successful upload because the dashboard takes the first status. These mistakes can conceal repeated failed or oversized submissions. Examine aggregates alongside source records and route baselines. A single preliminary code, rejection or size spike supports triage, while intent and actor attribution require other evidence.

1. Capture request start, method, route template, protocol, connection or stream scope, and timestamps in a common time basis. Keep the local request ID at each hop and a trace identifier where the system provides a trustworthy mapping.
2. Preserve interim statuses in order alongside the final status. Use client diagnostics, authorized packet capture where HTTP is readable, or telemetry at the TLS endpoint. A final-status-only proxy access log cannot reconstruct interim headers. Logs from different hops can measure different bytes. Capture field definitions and avoid storing request content, cookies or authorization headers unless necessary and approved.
3. Aggregate one exchange by final outcome. Treat separate redirects, retries and hinted resource requests as separate exchanges. If the final response is absent, use an explicit incomplete or unknown outcome. Compare the origin handler result and request-body bytes where collected. A client upload metric measures client transmission, and a TCP acknowledgment covers the transport layer. Neither establishes that the business operation completed.
4. If the edge and origin disagree, compare upstream attempts and the retry policy before assigning cause. Keep anomalies such as excessive early rejections or an unexpected rate of interim blocks by route for follow-up. Reproduce only in controlled environments. Start with [HTTP proxy response evidence]({{ '/wiki/http-proxy-response-evidence/' | relative_url }}) for the hop-by-hop comparison and [HTTP redirects]({{ '/wiki/http-redirect-evidence/' | relative_url }}) for a new request made after a final 3xx.

## 4. Loopback lab

Use a machine you own or are authorized to use with Python 3 and curl. This example was run with Python 3.12.16 and curl 8.14.1 on Linux. It listens on an ephemeral `127.0.0.1` port and sends fictional data over cleartext HTTP/1.1. Download [http_interim_lab.py]({{ '/assets/labs/http_interim_lab.py' | relative_url }}) and run:

```bash
python3 http_interim_lab.py
```

The script disables curl startup configuration and proxy use, sets a request timeout, collects all header blocks, and reports curl's final status and upload byte count. The server compares the received body with the expected bytes before it returns 201. It rejects the second request based on the synthetic server rule without doing that body read. No redirect following or external requests are involved.

| Path | Status blocks | Uploaded |
| --- | --- | --- |
| `/continue` | 100 → 201 | 11 bytes |
| `/reject` | 413 | 0 bytes |
| `/wait` | 201 | 11 bytes after the configured 0.2-second wait |
| `/hints-ok` | 103 → 103 → 200 | 0 bytes |
| `/hints-fail` | 103 → 103 → 503 | 0 bytes |

Expect `5 loopback cases passed`. If Python cannot start curl, confirm it is on PATH. If binding fails, use an approved environment that permits local sockets. If a case asserts, compare the reported blocks and byte count with the table and confirm the curl version. The lab measures curl behavior and the local server's body check. Browser preload, production proxies, HTTP/2 and HTTP/3 were reviewed through specifications rather than executed.

## 5. Check your interpretation

1. **100 then 413. Was the upload accepted?** The final response reports rejection. Some bytes could already have been sent. Measure transfer separately and inspect the handler outcome.
2. **Which clue distinguishes two 103s from two additional requests?** The 103s are response blocks on the same request or stream. Find request starts for any resource fetches.
3. **Can a client send a body when it never receives 100?** Yes. The wait control sends 11 bytes before receiving its 201. Client behavior and the relevant timing determine what is observed.

**Completion criteria.** Explain each block in all five controls, identify the final response, and show which evidence supports upload bytes and application receipt. Describe where you would look when the final status is absent or differs between the client and the origin.

## Official references

Reviewed 2026-12-03. The 2022 HTTP specifications define the baseline semantics. The 2017 Experimental RFC defines 103. The curl manual describes options supported by curl and the lab records the specific version tested.

- [RFC 9110 §§10.1.1 and 15.2 · Expect and informational responses](https://www.rfc-editor.org/rfc/rfc9110.html#section-10.1.1).
- [RFC 8297 §2 · 103 Early Hints](https://www.rfc-editor.org/rfc/rfc8297.html#section-2).
- [RFC 9113 §§8.1 and 8.6 · HTTP/2 messaging and Upgrade](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.1).
- [RFC 9114 §4.1 · HTTP/3 messaging](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1).
- [curl manual · expect100-timeout and dump-header](https://curl.se/docs/manpage.html#--expect100-timeout).
