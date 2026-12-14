---
title: "HTTP Cache-Status · Separate Stored Hop History from the Current Request"
description: "Read layered cache reports, recognize revalidation and request collapsing, and confirm which hops handled a particular request."
category: network
tags: [HTTP, HTTP Caching, Cache-Status, CDN, Blue Team]
level: Intermediate
updated: "2026-12-14"
translation_url: /ko/wiki/http-cache-status-chain-evidence/
---

A client receives two `hit` reports for a page. Did the CDN edge and its upstream cache both handle that client request? The edge may have reused a response that already carried the upstream report. To investigate, read the reported history and then identify the hops that processed the current request.

[Previous · HTTP cache freshness, variants and revalidation]({{ '/wiki/http-cache-evidence/' | relative_url }})

## 1. Which cache wrote each report?

The **origin** produces the application's response. An **edge cache** typically sits near the client. A **shield** is an optional upstream shared cache between the edge and origin. HTTP defines neither a mandatory shield nor a fixed number of layers. The **cache key** groups requests eligible for reuse, subject to matching and cache policy. **Request collapsing** lets several compatible requests share a response from one upstream fetch while it is in progress.

RFC 9211 defines `Cache-Status` as an optional HTTP response field. It carries a Structured Field list. Each member starts with a string or token identifying the reporting cache, followed by optional parameters. The list is ordered from the origin side toward the user. A cache adding a member should preserve earlier members. The list therefore can contain a report saved with a stored response. It can also omit intermediaries, because reporting is optional. Most locally generated responses independent of a stored response are expected to lack a new member. A vendor can emit a different field entirely.

When there are multiple `Cache-Status` header lines, preserve the original boundaries and order. Parse their values together in that order using a Structured Fields List parser. A literal comma inside a quoted string such as `detail="fill, lecture"` stays within its member. Treat syntax failures as a field-level parsing problem and preserve the raw input for investigation. A parseable member can still violate the Cache-Status semantics.

## 2. Read the parameters as claims

| Parameter | What the cache reports | What to check |
| --- | --- | --- |
| `hit` | A true value reports reuse without forwarding this request from that cache. Bare `hit` is true. | A stale response reused without forwarding can still be a hit. `hit=?0` alone supplies no forwarding reason. |
| `fwd` | Forwarding toward the origin side and a reason. | `vary-miss` means there was a URI match but no matching variant. `uri-miss` means no URI match. `miss` leaves that distinction open. `bypass`, `request`, `method`, `stale` and `partial` describe other conditions. |
| `fwd-status` | Status received from the reporting cache's next hop. Meaningful with `fwd`. | If omitted with `fwd`, RFC 9211 defaults it to the response status. An inferred default is weaker evidence than a recorded upstream status. |
| `ttl` | Remaining freshness in seconds at that cache when it sent response headers. A negative value indicates staleness. | Compare with that hop's policy and event time. `Age` estimates age, and an inner `ttl` may be historical. |
| `stored` | With `fwd`, a true value reports storage of the returned response. | A storage event gives no evidence about subsequent reuse or current residence. Omission leaves storage unreported. |
| `collapsed` | With `fwd`, true reports reuse of a coalesced forward response. `?0` reports a failed collapse requiring another request. | Inspect the trusted fetch-group record to count upstream attempts. Omission represents no collapse in a conforming report, but missing coverage still limits that inference. |
| `key`, `detail` | An implementation-specific key representation or diagnostic detail. | Verify producer and version. Restrict disclosure of keys, internal labels and diagnostics. |

A member should carry at most one of `hit` and `fwd`. Preserve a report containing both as inconsistent evidence. A cache name with neither parameter can be syntactically valid and leave its action unspecified. Keep unknown extension parameters as data, and check the IANA registry before assigning semantics.

## 3. Trace two requests to a public page

In this fictional deployment, trace `warm-fill` reaches the edge for `/service-notice` at 10:00:00 UTC. The edge forwards to the shield because it has no URI match, gets HTTP 200, and stores it. The shield already has a reusable response. The client's response carries two lines, in origin-to-client order.

```http
HTTP/1.1 200 OK
Cache-Status: shield; hit; ttl=75
Cache-Status: edge; fwd=uri-miss; stored; detail="fill, lecture"
```

At 10:00:26 UTC, the same public variant is requested in trace `later-edge-hit`. In this example the edge retains the historical shield member, reports its own hit, and calculates a remaining lifetime of 49 seconds. The shield's old 75-second report describes the earlier fill. The edge log confirms reuse, and the example has no current upstream event. Reading the two members as two new cache operations would miscount that trace.

```http
HTTP/1.1 200 OK
Cache-Status: shield; hit; ttl=75, edge; hit; ttl=49
```

<figure>
  <img src="{{ '/assets/diagrams/http-cache-status-chain.en.svg' | relative_url }}" width="560" height="363" alt="During the first request the edge forwards to the shield and stores the shield's response and report. During a later request the edge serves from storage and appends its own hit report. The shield entry in the later response describes the earlier request.">
  <figcaption>The response list can preserve an earlier hop report. Confirm current participation using request and hop logs.</figcaption>
</figure>

A third response can be HTTP 200 with `edge; fwd=stale; fwd-status=304; ttl=90`. This is consistent with the edge revalidating a stored response with its next hop and returning the cached body to an unconditional client. A client conditional request can get a locally generated 304 and still show a hit if the cache did not forward. Check the request validators and status at each hop before describing what was transferred.

## 4. Investigate evidence across trust boundaries

An upstream service or unmanaged proxy can supply a plausible cache name. A stored response can replay such a value across many requests. A new label may also come from a legitimate deployment. The field lacks authenticated provenance by itself. RFC 9211 also notes that diagnostic output can reveal storage state and aspects of the cache key. Review public exposure and restrict sensitive fields to approved diagnostic audiences. A cache hit alone provides no evidence that private content crossed an account boundary.

1. **Capture at the relevant boundary.** Preserve UTC time, observer and direction, hostname, method, route, client status, ordered Cache-Status lines, Age, Date, Cache-Control, Vary and validators. Keep the received header separately from normalized search fields. At TLS boundaries, obtain authorized endpoint or application telemetry. A passive sensor without decrypted data cannot read these headers. Redact credentials and sensitive key attributes in working copies.
2. **Join one request, then examine earlier fills.** Use a trusted request or trace ID with reporting hop, cache instance, time window and upstream attempt ID. Compare downstream status, upstream status, local cache action, route policy, and variant or object identifier where safe. For collapse, join a fetch-group ID if the product records one. Preserve sampling gaps and any change to log forwarding or retention. For cache history, look up the storage event separately.
3. **Triage with controls.** A new rate of `vary-miss` after a deployment can reflect legitimate variant expansion, wrong cache rules, or a telemetry change. Compare against a known public route and approved synthetic accounts. A policy problem requires evidence that the representation returned to a requester in a different trust context, or that the cache's reuse settings permitted it. Capture policy snapshots, purge history and a sanitized representation fingerprint if available.
4. **Respond to the confirmed failure.** With cache and application owners, correct the reuse policy or variant selection and remove affected copies through the approved workflow. Record scope and verify both the sensitive route and a normal public route. If diagnostic values alone are misleading, fix field handling at the trust boundary and compare producer logs before and after. Vendor fields such as Cloudflare `CF-Cache-Status` and Fastly `X-Cache` require their own definitions. Fastly documents that some waiters on a collapsed request can appear as hits in its reporting.

## 5. Offline exercise · Ten fictional traces

Use an authorized classroom environment or a machine you own. The downloadable Python 3.10+ lab reads fixed ASCII header lines using the standard library, then correlates hand-decoded Cache-Status members with fictional hop logs. It runs offline. The fixed examples exercise header line order and evidence joins, within this fixed dataset. General Structured Fields parsing and CDN behavior are outside the exercise.

<a href="{{ '/assets/labs/http-cache-status-chain.py' | relative_url }}" download>Download the Python lab</a>

```sh
python3 http-cache-status-chain.py
```

Expect `10/10 cases passed`. In `warm-fill`, both hop actions are corroborated and the comma inside the quoted detail stays on the same line. In `later-edge-hit`, the shield is unconfirmed for the new trace, while the edge is corroborated. Compare `stale-revalidated` with `stale-reused`, and `collapse-success` with `collapse-failed`. The log confirms only the fixture's modeled hop action. It does not independently confirm parameters such as storage or remaining freshness.

For a negative control, use a copy and change the shield **log** trace for `later-edge-hit` from `warm-fill` to `later-edge-hit`, keeping the response unchanged. Only that case should fail because the altered join would now mark the shield's action corroborated. Restore the file afterwards. If the lab does not start, check the Python version, file name and current directory. For a differing outcome, compare the original lines and the modeled hop, trace and action. The synthetic cases were executed in the cloud workspace. No live CDN or production HTTP cache was tested.

## 6. Check your understanding

- **There are two hits. How many caches handled this request?** Member count gives no reliable total. Join each reported hop to the current request and identify reports inherited from earlier fills.
- **The edge client status is 200 and the next hop returned 304. Did the next hop send a replacement body?** A 304 has no response content. Check that the edge revalidated a stored representation and served that body to the client.
- **Does `stored` prove a later client received this response?** It reports storage for a forwarded request at one hop. The later client response and matching variant provide evidence of reuse.
- **A parseable `edge; hit` contradicts the edge log. What next?** Check the trace and observation boundary first, then compare the emitted and received header and investigate reporting policy.

Finish when you can explain the current served response, the hop that forwarded or reused it, which report may be historical, and which additional record would confirm the explanation.

## Official references

Reviewed December 14, 2026. The vendor references describe the documentation available on that date.

- Cache-Status semantics, layered reuse and disclosure, June 2022. [RFC 9211 §§2–6](https://www.rfc-editor.org/rfc/rfc9211.html#section-2) · [IANA Cache-Status registry](https://www.iana.org/assignments/http-cache-status/)
- Freshness, forwarding, reuse and validation, June 2022. [RFC 9111 §4](https://www.rfc-editor.org/rfc/rfc9111.html#section-4)
- Current Structured Fields parsing, September 2024. [RFC 9651 §4.2](https://www.rfc-editor.org/rfc/rfc9651.html#section-4.2)
- Vendor-specific reporting. [Cloudflare cache responses](https://developers.cloudflare.com/cache/concepts/cache-responses/) · [Fastly caching concepts](https://www.fastly.com/documentation/guides/concepts/cache/)

[Next · Proxy-Status and upstream errors]({{ '/wiki/http-proxy-status-evidence/' | relative_url }})
