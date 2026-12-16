---
title: "HTTP CORS Evidence · Separate Browser and API Decisions"
description: "Read preflight and actual responses separately, trace a request across browser and server logs, and test nine offline cases."
category: network
tags: [HTTP, CORS, Browser Security, Network Monitoring, Blue Team, DFIR]
level: Beginner
updated: "2026-12-08"
translation_url: /ko/wiki/http-cors-evidence/
---

**Learning path** · [HTTP request and response evidence]({{ '/wiki/http-evidence/' | relative_url }}) → CORS → [HTTP cache evidence]({{ '/wiki/http-cache-evidence/' | relative_url }}). For mismatched status codes at different hops, see [proxy response evidence]({{ '/wiki/http-proxy-response-evidence/' | relative_url }}).

A portal says a request failed with a CORS error, but an API log shows HTTP 200. Both records can describe the same incident. The browser controls what scripts can read. The server separately decides what requests to accept and what actions to perform.

For sign-in across origins, use [HTTP cookie scope and session evidence]({{ '/wiki/http-cookie-scope-evidence/' | relative_url }}) to verify when the client includes a cookie.

## 1. Start with the two origins

An **origin** is the scheme, host and port of a URL. `https://portal.example` and `https://api.example` are different origins, as are two different ports on the same host. URL paths do not change the origin. The browser's **same-origin policy** restricts a script's access to data from a different origin. **Cross-Origin Resource Sharing (CORS)** lets a destination tell participating browsers which cross-origin responses they may expose to a script.

CORS is a browser sharing policy. API authentication, authorization and protections against cross-site request forgery (CSRF) still belong at the application boundary. A client outside a browser can construct an `Origin` header, so that header alone cannot authenticate the caller.

<figure style="margin-left:0;margin-right:0">
  <img src="{{ '/assets/diagrams/http-cors-evidence-en.svg' | relative_url }}" alt="The browser checks preflight when required. If it fails, the browser withholds the actual request. Otherwise the API handles the request, then the browser separately decides whether to share its response with the script." width="420" height="370">
  <figcaption>Figure 1. Check preflight, API result and response visibility independently.</figcaption>
</figure>

| Stage | Evidence | What it tells you |
| --- | --- | --- |
| Optional preflight | `OPTIONS`, `Origin`, requested method and header names, preflight response | The browser checked permission to send the proposed request. A CORS preflight is distinct from an arbitrary OPTIONS probe. |
| Actual request | Method, URL, request or trace ID, API status and application outcome | The server saw and handled that request. A status alone may not describe the business action. |
| Browser response sharing | Actual response's CORS headers, browser network or console result | A script may be allowed to read a 403 response. A script may also be prevented from reading a 200 response. |

## 2. Trace a normal request

A fictional portal reads a report from an API on a different origin. It sends a GET with an application-specific header, `X-Report-View`. The header is outside the CORS safelist, so if no matching preflight permission is cached, the browser first sends OPTIONS with the portal's `Origin`, the requested method and the requested header name. The server returns a successful preflight with an appropriate `Access-Control-Allow-Origin`, `Access-Control-Allow-Methods` and `Access-Control-Allow-Headers`.

The browser then sends the actual GET. The API applies its access policy and returns the data with CORS response headers. The browser checks this actual response as well. If the preflight succeeded but the actual response lacks a matching `Access-Control-Allow-Origin`, the server may already have completed the request even though the script cannot read its result. Some safelisted requests can be sent without preflight. A cached permission can also explain why no OPTIONS is visible.

For Fetch with credentials mode `include`, response sharing needs an exact allowed origin and `Access-Control-Allow-Credentials: true` (the value is case-sensitive). The wildcard `*` cannot authorize sharing for that mode. Cookie scope, SameSite and browser cookie policy still influence which cookies travel. Do not infer that cookies were sent from credentials mode or the response headers alone.

## 3. Collect, detect and respond

| Observation | First follow-up |
| --- | --- |
| Browser reports preflight failure and API has no matching request | Compare the OPTIONS exchange at both edge and API. Check the requested method and headers, redirect or denial at the edge, configured origin and coverage for actual-request logs. |
| API reports 200 but the script sees an error | Compare the actual response from edge and origin, including the raw CORS headers and credentials mode. Preserve application outcome before retrying any operation that might have effects. |
| Failure varies by portal origin | Check CDN or proxy cache variants. When the response varies by requesting origin, use `Vary: Origin` and verify the actual cache key and forwarding behavior. Check ordinary HTTP caching separately from the browser's preflight permission cache. |
| An unexpected origin can read an authenticated response | Verify in a controlled test with dummy data and approved accounts if needed. Inspect origin allowlists and per-route authorization, preserve request and policy evidence, and have the service owner assess exposure and restore approved settings. |

Record UTC time, browser or test version, source origin, route, method, requested header **names**, edge and upstream status, actual response header values, correlation IDs and the application result. Inspect redirects and server logs when visibility is incomplete. Treat HAR files and network captures as sensitive because they can contain tokens, cookies or response bodies. Restrict exports and redact secrets before sharing.

For detection, flag a sensitive route returning an allowed origin outside its approved list, or a rise in response-sharing failures after a CDN or policy change. Use response headers observed at the client-facing hop, the route and the policy version. Compare with a known-good request and confirm what the browser could read before escalating a suspected disclosure.

Misconfiguration can grant scripts at an unintended origin access to data, for example when a service approves request origins without checking its intended allowlist. Browser failures alone do not establish misuse, data exposure or even the absence of an API request. Keep server-side access decisions and observed application effects in the investigation.

## 4. Offline practice

Download [http-cors-evidence-lab.py]({{ '/assets/labs/http-cors-evidence-lab.py' | relative_url }}){: download="http-cors-evidence-lab.py"} and run it in your own training workspace with Python 3.8+. It uses synthetic normalized observations and opens no network connections.

```bash
python3 http-cors-evidence-lab.py
```

Predict cases 02 and 04 before running. Both look like failures to the script. Case 04 includes a server response. Case 07 gives the script a readable 403. Case 08 has an origin mismatch in an intentionally mixed cache fixture. The mismatch alone would not prove that a production cache caused it. Expect `PASS 9/9 synthetic CORS evidence cases`. If a modified row fails, inspect preflight, server observation, credentials mode and actual response headers in that order. If the file does not open, check the download directory and filename.

**Validation scope.** Python 3.12.16 ran all nine fixtures. CORS behavior was checked against the Fetch standard and MDN. The classifier models a limited set of observations. No live browser CORS exchange, production API, proxy or cookie policy was exercised.

## 5. Check your understanding

1. **Why can a browser report a CORS error after API HTTP 200?** The API completed an HTTP response, and the browser may have rejected sharing that response with the script.
2. **Why might a successful cross-origin GET have no adjacent OPTIONS?** It may meet the safelist conditions or use already cached preflight permission. Check the request and browser evidence.
3. **Can `Access-Control-Allow-Origin: *` and `Access-Control-Allow-Credentials: true` expose a response to Fetch with credentials mode `include`?** The wildcard fails the sharing check in that mode. Use the exact allowed origin for that policy and verify the application authorization separately.

Completion means reproducing the nine cases and identifying different evidence for browser sharing, server processing and the actual application action.

## Official references

Reviewed 2026-12-08. The WHATWG Fetch Living Standard was updated 2026-12-07 at review time. RFC 6454 documents origin terminology from 2011. Use the Fetch standard for current CORS processing.

- [WHATWG Fetch · CORS protocol, credentials and caches](https://fetch.spec.whatwg.org/#http-cors-protocol)
- [WHATWG Fetch · CORS check](https://fetch.spec.whatwg.org/#cors-check)
- [MDN · Cross-Origin Resource Sharing](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS)
- [RFC 6454 · The Web Origin Concept](https://www.rfc-editor.org/rfc/rfc6454.html)
