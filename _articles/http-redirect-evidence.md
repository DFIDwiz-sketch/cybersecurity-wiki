---
title: "HTTP Redirect Evidence · Follow the Method and Body"
description: "Reconstruct the request after a 301, 302, 303, 307 or 308 and compare seven loopback controls with curl."
category: network
tags: [HTTP, HTTP Redirects, Web Security, Network Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-03"
translation_url: /ko/wiki/http-redirect-evidence/
---

A user submits a form and sees a receipt with status 200. The receipt can be the second request in a redirect chain. To learn whether the form was processed, whether a body reached the receipt route, and which server saw it, account for both requests.

## 1. Read the response and the next request separately

A **redirect** is an HTTP response that directs a client toward another URI. For the status codes below, the **Location** response field identifies the proposed target. Resolve a relative value against the current request URI, at every step. For example, `../receipt` received for `https://portal.example.test/forms/submit` resolves to `https://portal.example.test/receipt`. A **hop** in this chapter means one request and its response. An **origin** is identified by scheme, host and effective port. A different port can mean a different origin even on the same host.

Start with [HTTP requests, responses and logs]({{ '/wiki/http-evidence/' | relative_url }}). Here is what each code tells a client that decides to follow it.

| Status | Meaning | Effect on a preceding POST |
| --- | --- | --- |
| 301 | Moved permanently | HTTP allows clients to change it to GET. Fetch does so. |
| 302 | Target is temporary | HTTP allows clients to change it to GET. Fetch does so. |
| 303 | Retrieve an indirect response at another URI | Fetch changes POST to GET and drops the body. GET and HEAD remain unchanged under Fetch. |
| 307 | Temporary redirect that preserves the method | A client that follows automatically keeps POST. The body needs to be available to resend. |
| 308 | Permanent redirect that preserves the method | A client that follows automatically keeps POST. The body needs to be available to resend. |

HTTP specifies what the status means. The client determines whether it follows the redirect at all, subject to its policy, supported methods, and ability to replay input. The 301/302 allowance reflects legacy compatibility and still exists in RFC 9110. The Fetch column describes the current browser Fetch algorithm. A command-line client or SDK can expose different options. A 304 is a cache-validation response and a 201 can carry `Location` for the created resource. Neither is a request to follow an ordinary redirect.

## 2. Follow a normal form submission

1. The client sends `POST /forms/submit`. In this fictional service the application records a successful write and creates receipt `R417`.
2. The application replies with `303` and `Location: /receipts/R417`. An edge access log records this first response.
3. The client follows with `GET /receipts/R417` and receives 200. The receipt access log records a separate request. The application's write audit is the evidence that the first operation committed.

<figure>
  <img src="{{ '/assets/diagrams/http-redirect-evidence-en.svg' | relative_url }}" alt="An initial POST carries 11 bytes. On follow, a 303 leads to GET with no body, and a 307 leads to POST with the original 11 bytes. Check the next request at the destination.">
  <figcaption>Two possible paths for the same initial POST. The second request is an observation to verify at the client or destination.</figcaption>
</figure>

A 307 during a planned route migration can be normal when an approved second endpoint handles the POST. Confirm which endpoint is responsible for the write. If the first route already wrote and the second route also processes the body, an unintended duplicate is possible. Correlate the application's operation ID and deduplication result with the two HTTP records.

## 3. Collect, detect and respond

| Evidence point | Collect when available | What it can establish |
| --- | --- | --- |
| Sending edge or app | UTC timestamp, request ID, method, authority, path template, emitted status, sanitized `Location`, route and config revision | Which layer proposed which destination |
| Controlled client or browser trace | Each response status, resolved target origin, actual next method, redirect policy or failure reason | Whether the client attempted a follow-up |
| Destination edge and app | Destination request ID, method, safe body size if available, auth outcome, operation ID and write outcome | What arrived and what the service processed |

Enable structured fields where the system emits the redirect and preserve the collection timestamp and clock uncertainty. Check whether a proxy rewrites `Location` after the app logs it, and whether the next request has its own request ID. A final status alone hides earlier responses. Independently audit the destination policy and origin rather than treating a shared IP, User-Agent, or close timestamps as a join key. When no trusted correlation ID spans both hops, compare resolved target, method and time within a documented window, record competing matches and state the confidence. Where TLS is in use, a network sensor without decrypted HTTP generally cannot recover method, status or Location.

A redirect destination derived from untrusted input can put a trusted-looking URL in front of an unintended site. Treat the issue as a destination-validation failure and record what the service actually returned. A preserved-body redirect also raises a data-transfer question if the client follows it beyond the approved origin. Fetch removes `Authorization` when it crosses origins. Cookies follow their own scope and policy, and the method/body has its own path through the algorithm. Assess each client separately. Never log complete query strings, session values or request bodies for this detection. Record approved origin labels, route templates and non-sensitive sizes only as needed.

For triage, compare observed redirect destinations with the approved destinations for that route and flag unexpected origins or scheme changes. Add context from the owning deployment, redirect rule or application release. An unseen target may be a legitimate change and repeated 3xx responses may be a configuration loop. During a confirmed incident, preserve the producing rule and available telemetry, correct the route or constrain its allowed destinations, and scope requests using destination evidence. Use the established incident process for credential or data response when exposure is plausible. If the destination has no logs, report it as an evidence gap. To investigate an HTTPS transition without a network 3xx, continue with [HSTS upgrade evidence]({{ '/wiki/http-hsts-evidence/' | relative_url }}).

## 4. Run seven controls on your own host

Download [redirect_evidence_lab.py]({{ '/assets/labs/redirect_evidence_lab.py' | relative_url }}). The script runs a disposable HTTP/1.1 server on `127.0.0.1` with an OS-assigned port and makes only requests to that server. Use Python 3 and curl on your own or explicitly approved machine. The payload is the fixed 11-byte sample `demo=sample`. The script disables curl's user config and proxy use for the experiment. It consumes the synthetic body to compare exact bytes and only prints lengths.

```sh
python3 redirect_evidence_lab.py
```

| Control | Client summary | Destination observation |
| --- | --- | --- |
| 303 without follow | 303, 0 redirects followed | No second request |
| 301, 302 or 303 with follow | 200, 1 redirect each | GET, 0 body bytes |
| 307 or 308 with follow | 200, 1 redirect each | POST, the same 11 bytes |
| 201 with Location and follow enabled | 201, 0 redirects followed | No second request |

The seven controls were executed with Python 3.12.16 and curl 8.14.1 on Linux. The loopback HTTP records are measured results from synthetic traffic. The earlier receipt example is fictional, and browser Fetch behavior was reviewed in the standard. The lab does not test TLS, browser cookies, a WAF or production routing.

Expect `7 controls passed.` If curl is missing, check `curl --version`. If startup fails, check whether the environment allows a loopback listener. If a method differs, confirm the binary and flags. The example uses `--data-binary` to select POST, and `--location` to follow. An explicit custom method such as `-X POST` or an option like `--post302` changes the experiment. Compare exact method and body observations rather than relying on the final 200. Ask the owning team before collecting traces from real services.

## 5. Check your understanding

1. **A proxy logged 307 to an unexpected origin. Did the body leave the environment?** The response proves that a target was proposed. Use controlled client or destination evidence for the follow-up, its origin, method and body receipt.
2. **Why do two runs end at 200 while one destination sees 0 bytes and the other 11?** The first request received a different redirect code. In this curl test, 303 produced a new GET and 307 reused POST and its body.
3. **Is a 200 receipt evidence of a successful write?** It establishes the receipt response. The operation ID and application audit trail establish the write outcome.

Complete the chapter when you can resolve a relative Location, predict and verify all seven controls, and state separately what the issuer, client and destination prove for a redirect. Document one likely blind spot in your collection before calling your conclusion confirmed.

## Official references

Reviewed on 2026-12-03. The standards and product documentation cover HTTP semantics and browser/client behavior, respectively.

- IETF, June 2022. [RFC 9110 §10.2.2 Location](https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.2) and [§15.4 Redirection](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.4).
- WHATWG Living Standard, 2026-11-30 revision reviewed. [HTTP-redirect fetch](https://fetch.spec.whatwg.org/#http-redirect-fetch).
- curl project, online manual as of the review date. [`--location` and related options](https://curl.se/docs/manpage.html#-L).
