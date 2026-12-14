---
title: "HTTP Proxy-Status · Read the Chain Behind a Gateway Error"
description: "Read an ordered Proxy-Status field, distinguish a proxy's own error from an upstream status and verify the claims with hop logs."
category: network
tags: [HTTP, Reverse Proxy, Network Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-13"
translation_url: /ko/wiki/http-proxy-status-evidence/
---

Two clients received the same HTTP 504. In one request the edge received a 504 from an internal gateway. In the other, the edge reported a timeout connecting to its next hop. The final status looks identical. The two investigations start in different places. This chapter explains how to read the optional `Proxy-Status` response field and confirm its claims. Review [HTTP proxy response evidence]({{ '/wiki/http-proxy-response-evidence/' | relative_url }}) for the wider comparison of client responses, upstream attempts and application outcomes.

## 1. What the response can tell you

An **intermediary** handles HTTP messages between a client and the origin service. Examples include a CDN edge, a reverse proxy and a service gateway. An intermediary's **next hop** is the server on the origin-facing side that it selects for this request. It might be another proxy. The HTTP status line seen by the client describes what it received. RFC 9209 defines `Proxy-Status` as an optional HTTP Structured Field that intermediaries can add to explain their own handling. A conforming origin server does not generate this field.

| Evidence | What it says | What to check next |
| --- | --- | --- |
| Client-facing HTTP status | Outcome the client saw from its immediate peer | Whether that peer originated, forwarded or mapped the response |
| `Proxy-Status` member and `error` | Named intermediary's report about its own proxy handling | Provenance, the registered error's meaning and per-attempt logs |
| `received-status` | Status that member reports receiving from its selected next hop | Which hop and attempt it describes, and whether the client-facing status differs |
| `Cache-Status` | How a cache handled the request | Cache and variant evidence, separate from a proxy fault |
| Application audit record or durable state | Whether the business operation was observed or committed | Request identity, retries and audit or storage coverage |

Each member has a token or quoted string identifying the proxy. Parameters after semicolons describe that member only. `next-hop` can identify the selected next hop, which need not have been reached. `next-protocol` can identify the ALPN protocol on the origin-facing connection. `details` can carry implementation-specific text. These parameters are optional. A client may see no field even when the path includes multiple intermediaries.

A list can be carried on one or more field lines. Combine those values in message order for Structured Fields parsing and keep the original lines for evidence. A quoted value such as `details="connect, lab fixture"` contains a comma that is part of the text. Simply splitting on every comma creates false members. Use a Structured Fields parser for general input, and retain unrecognized parameters or error names as data rather than inventing their meaning.

## 2. Read the response in the right direction

<figure>
  <img src="{{ '/assets/diagrams/http-proxy-status-evidence-en.svg' | relative_url }}" alt="The origin-facing gateway records its handling first. The client-facing edge appends its handling. The analyst checks each reported observation against its own logs." width="440" height="390">
  <figcaption>Figure 1. Members are ordered from the origin side toward the client. The first visible member is the earliest reporting intermediary in the visible list.</figcaption>
</figure>

For this synthetic path the request travels from client to edge to gateway to origin. The response returns in the opposite direction. A normal response can look like this:

```http
HTTP/1.1 200 OK
Proxy-Status: gateway; received-status=200, edge; received-status=200
```

The gateway reports a 200 from its next hop. The edge reports a 200 from its own next hop, the gateway. The browser sees 200. Confirm the path and logs before treating those claims as proof of an origin action.

Now compare two synthetic fault cases:

| Case | Received by client | What the list reports |
| --- | --- | --- |
| Gateway reports the failure | 504 and `gateway; error=connection_timeout, edge; received-status=504` | Gateway reports timing out during connection establishment. Edge reports actually receiving an HTTP 504 from its next hop. |
| Edge reports the failure | 504 and `edge; error=connection_timeout` | Edge reports timing out establishing its own next-hop connection. The visible response contains no report from the gateway. |

RFC 9209 recommends 504 for `connection_timeout`. That recommendation does not make every 504 a connect timeout. A `connection_read_timeout` describes a timeout while reading on an established next-hop connection. A field can also contain a proxy's own error for a partial response after headers have been sent. Treat client status, reported error stage and body completion as separate observations.

## 3. Handle missing members, trailers and trust

A proxy can omit this field, and intermediaries configured for privacy can remove existing members. The visible list therefore need not enumerate every hop. A proxy that already emitted its member in the header section can send updated parameters for the same member in a trailer if it discovers a late failure. RFC 9209 requires that prior matching header member. Some recipients and forwarding paths do not retain trailers. A missing trailer cannot establish response-body completeness. Use body transfer evidence and transport or proxy logs for that question.

A named member is a claim carried in the response. An untrusted upstream can insert misleading values, and a detail string can disclose internal names or diagnostics. Identify the administrative boundary that produced or accepted each field. At the managed edge, apply an approved policy for retaining, removing or replacing untrusted values and for suppressing sensitive details, with access-controlled logs for investigators. Preserve evidence before altering the policy. Never treat member text as instruction or as authenticated proof of which system performed an action.

Envoy's HTTP connection manager documents a `ProxyStatusConfig` that can suppress `details`, connection termination details or response flags. This is an example of products applying their own configuration and version-specific behavior. The settings were reviewed in the published API documentation. No Envoy instance was exercised in this lab.

## 4. Collect, detect and respond

1. **Capture the client observation.** Preserve the response status, raw field lines, trailer availability, UTC timestamp, route, redacted request ID and tool version. Avoid collecting cookies, authorization headers or sensitive detail text into uncontrolled incident channels.
2. **Find the origin of each claim.** On each managed intermediary, correlate trusted request or trace context with the named proxy, route and attempt. Capture selected upstream, stage-specific timing, emitted status, received status, and response bytes or completion flags if available. Retry attempts can produce several log rows for one response. The optional response list is not an attempt ledger.
3. **Check the downstream impact.** Contact timeouts, a response read timeout and a valid upstream 504 point to different evidence. Compare DNS, connection and application evidence appropriate to that stage. Before retrying a state-changing operation, look up its application outcome or idempotency record where available.
4. **Build a baseline.** Count trusted error reasons by route, reporting hop and time window against observed request volume. Compare unknown member names, missing reports, or new detail fields against configuration and log coverage. A spike in unknown labels can reflect a deployment or a parsing problem. Verify provenance and independently record any confirmed manipulation or data disclosure.

## 5. Authorized loopback lab · Four responses

With Python 3.9 or later and permission to open a loopback listener on the test machine, download the <a href="{{ '/assets/labs/http-proxy-status-evidence.py' | relative_url }}" download>Python lab file</a> and run it from the download folder.

```sh
python3 http-proxy-status-evidence.py
```

The server binds to `127.0.0.1` on an automatically assigned port and serves four fixed responses. The client preserves separate `Proxy-Status` field lines. This is a real local HTTP exchange with simulated proxy behavior. It does not contact an upstream, parse arbitrary Structured Fields or test trailers.

| Route | Expected observation |
| --- | --- |
| `/ok` | 200 with ordered gateway then edge field lines |
| `/forwarded` | 504 with gateway connect error then edge's received 504 |
| `/local` | 504 with only edge and a quoted detail containing a comma |
| `/quiet` | 504 with no `Proxy-Status` |

Expect `4 loopback responses matched`. For a control, change the `/forwarded` entry in `RESPONSES` to report `edge; received-status=502` while leaving `EXPECTED` alone. The test should stop on `/forwarded`. If the original fails before printing any response, check that the runtime permits loopback bind and connect. For an assertion mismatch, compare the raw lines in order as well as the status. The original and changed control were executed with Python 3.12.16.

## 6. Check your reasoning

1. **The browser saw 504 and the edge reports `received-status=504`. Did the origin send it?** The edge reports what its next hop returned. That server could itself be an intermediary. Check the upstream and gateway logs.
2. **The edge used the same name as an upstream member. Which claim wins?** Names alone establish no provenance. Confirm what the edge received and wrote before attributing either value.
3. **A long response ended early and there is no trailer. Can you close the case?** Check framing, response bytes and the sender/receiver completion records. Trailers can be absent or discarded.

Finish when you can read a multi-line field in order, explain why the two 504s require different follow-up, reproduce the four cases and control, and identify which log could establish the application outcome. Continue with [HTTP Trace Context]({{ '/wiki/http-trace-context-evidence/' | relative_url }}) for request and attempt correlation.

## Official references

Reviewed December 13, 2026. RFC 9209 was published in June 2022. RFC 9651 (September 2024) supersedes the Structured Fields specification originally referenced by RFC 9209. The Envoy API example is scoped to the online development documentation at review.

- IETF HTTP proxy diagnostics, registered error semantics and security considerations. [RFC 9209](https://www.rfc-editor.org/rfc/rfc9209.html) · [IANA HTTP Proxy Status registry](https://www.iana.org/assignments/http-proxy-status/http-proxy-status.xhtml)
- IETF Structured Fields lists and parsing. [RFC 9651](https://www.rfc-editor.org/rfc/rfc9651.html)
- Envoy HTTP connection manager diagnostic fields. [ProxyStatusConfig](https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/filters/network/http_connection_manager/v3/http_connection_manager.proto.html)

[Compare Cache-Status · trace cache reuse, forwarding and stored hop history]({{ '/wiki/http-cache-status-chain-evidence/' | relative_url }})
