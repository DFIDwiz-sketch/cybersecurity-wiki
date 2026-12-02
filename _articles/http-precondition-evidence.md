---
title: "HTTP Preconditions · Distinguish 304, 412 and 428"
description: "Follow ETags across validation and conditional writes, and verify eight responses on an isolated loopback server."
category: network
tags: [HTTP, ETag, Conditional Requests, Web Security, Blue Team]
level: Beginner
updated: "2026-12-02"
translation_url: /ko/wiki/http-precondition-evidence/
---

Two operators read version 1 of a settings document. The first saves version 2. The second still has version 1 open. A conditional write lets the server reject the second save if it would overwrite the first. The same family of HTTP request headers also allows a read to confirm that an existing copy can be reused.

## 1. Identify the representation and the condition

A **resource** is the thing addressed by the URI. A **representation** is the selected content and its metadata, such as the English or Korean variant. An **entity tag** (ETag) is an opaque validator assigned by the server. Preserve its quotes and any `W/` prefix. A strong tag can identify representation data suitable for a strict comparison. A weak tag can group representations the server treats as equivalent for validation. Neither supplies independent integrity verification or an authenticated identity. Even different variants of one URI can have different tags.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/http-precondition-evidence.svg' | relative_url }}" width="360" height="375" alt="A conditional GET uses a weak tag comparison and can return 304. A required write guard uses strong comparison. Missing guard gives 428, a stale tag gives 412, and a matching tag allows the write to be evaluated." />
  <figcaption>The status describes the condition and method. Verify the resulting resource state separately.</figcaption>
</figure>

| Condition | Comparison | Read or write interpretation |
| --- | --- | --- |
| `If-None-Match: "v1"` | Weak comparison, so `W/"v1"` can also match | A match produces 304 on GET or HEAD. For other methods, a match produces 412. |
| `If-Match: "v1"` | Strong comparison, so a weak tag cannot match | Usual write guard. If false, expect 412 unless the origin can verify that the requested state change already succeeded. |
| `If-None-Match: *` | Checks that no current representation exists | Can implement create-only requests where the product supports it. Check the product’s definition of current. |
| Date validators | Compare a representation modification time | `If-Unmodified-Since` is a fallback when `If-Match` is absent. `If-Modified-Since` is considered on GET/HEAD when `If-None-Match` is absent. Date precision can hide rapid changes. |
| Required header absent | The origin’s application policy decides | A policy can require a conditional request and return 428. A 428 response must not be stored by a cache. |

The normal routing, authorization and method checks still apply. For example, an authorization failure can take precedence over an incoming precondition. For requests with multiple conditional fields, use the precedence in RFC 9110 § 13.2.2. The loopback exercise implements one tag per request.

## 2. Follow a normal read and two competing edits

In a fictional API, both operators GET the same document and receive `200` with `ETag: "v1"`. A later conditional GET with `If-None-Match: "v1"` can receive **304 Not Modified** with no message content. A cache can refresh the stored response metadata and reuse the saved representation. Under RFC 9111, an intermediary can turn an upstream 304 into a downstream 200 with its stored content. Match requests and log the status separately on each leg.

The first operator uses `If-Match: "v1"` in a PUT. If the check and write succeed, the application emits 204 in this example and a subsequent GET returns `"v2"`. The second operator sends the stale `"v1"` in a PUT and receives **412 Precondition Failed**. They should read the current version and review or merge changes before another write. If they send no required header, the demo returns **428 Precondition Required**. An endpoint may choose a different missing-header or conflict convention. For example, S3 documents 412 on ETag mismatch, with possible 409 or 404 in concurrent-delete cases. This lab does not call S3.

## 3. Collect, detect and respond

1. Capture UTC time, route or approved resource identifier, HTTP method, per-hop request ID, response status, and the origin/cache/gateway identity. Where collection policy permits, capture request validators, response ETag and representation selectors such as `Vary` inputs. Avoid credentials, complete confidential URLs and bodies. When raw tags cannot be retained, preserve a consistently keyed digest of the opaque tag plus the weak/strong marker to support scoped equality checks.
2. For a write dispute, correlate the request’s supplied tag with the origin’s validator **at decision time**, the authenticated principal and the resulting revision or audit transaction. Keep the comparison and the mutation atomic in the service design. A single 2xx or repeated 412 does not explain which user changed a record. An origin 304 and client 200 can both be routine.
3. Compare rates by route, client build and rollout window. A growing set of 428s after a client release can indicate missing request guards. A burst of 412s can reflect legitimate concurrent work or retries using stale state. Investigate policy regressions when a guard is absent or stale and the origin still commits a write on a route that requires it. Check that the write path enforces the condition atomically. Compare authorization evidence before treating the change as malicious.
4. Verify the outcome with a scoped read and application audit trail. If there was an unintended overwrite, preserve the before/after revision evidence and follow the approved recovery path. A matching tag proves only the applicable comparison in context. It does not establish who supplied it, whether a user saw a response, or whether an unrelated service committed a change.

## 4. Run eight loopback requests

Use Python 3.9 or later in a folder you own or have approval to use. Download <a href="{{ '/assets/labs/http-precondition-evidence/precondition-cases.csv' | relative_url }}" download="precondition-cases.csv">precondition-cases.csv</a>, save the following as `review_preconditions.py` beside it, then run `python3 review_preconditions.py`. The server binds only to `127.0.0.1` on an OS-assigned port. Its bytes and revision exist in memory, and it is shut down after the checks. The handler accepts the lab’s single-tag cases. It does not model lists, wildcards, dates, HEAD, a real cache, TLS or authorization.

```python
import csv
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys
from threading import Lock, Thread


class Demo(BaseHTTPRequestHandler):
    lock = Lock()
    value = b"initial"
    revision = 1

    def log_message(self, *_):
        pass

    def finish_response(self, status, body=b"", etag=None):
        self.send_response(status)
        if etag is not None:
            self.send_header("ETag", etag)
        self.send_header("Cache-Control", "no-store")
        if status not in {204, 304}:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        if self.path != "/item":
            return self.finish_response(404)
        with self.lock:
            tag = f'"v{Demo.revision}"'
            offered = self.headers.get("If-None-Match", "")
            if offered.removeprefix("W/") == tag:
                return self.finish_response(304, etag=tag)
            return self.finish_response(200, Demo.value, etag=tag)

    def do_PUT(self):
        if self.path != "/item":
            return self.finish_response(404)
        supplied = self.headers.get("If-Match")
        with self.lock:
            if supplied is None:
                return self.finish_response(428, b"Send the current ETag in If-Match.")
            if supplied != f'"v{Demo.revision}"':
                return self.finish_response(412)
            Demo.value = self.rfile.read(int(self.headers["Content-Length"]))
            Demo.revision += 1
            return self.finish_response(204)


def run(fixture, port):
    with fixture.open(newline="", encoding="utf-8") as stream:
        for row in csv.DictReader(stream):
            headers = {row["header"]: row["value"]} if row["header"] else {}
            client = HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                client.request(row["method"], "/item", row["body"], headers)
                response = client.getresponse()
                observed = (
                    response.status, response.getheader("ETag", ""),
                    response.read().decode("utf-8"),
                )
            finally:
                client.close()
            expected = (int(row["status"]), row["etag"], row["text"])
            if observed != expected:
                raise SystemExit(f'{row["case"]}: expected {expected}, observed {observed}')
            print(f'{row["case"]}: {observed}')


if __name__ == "__main__":
    fixture = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("precondition-cases.csv")
    with ThreadingHTTPServer(("127.0.0.1", 0), Demo) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            run(fixture, server.server_port)
        finally:
            server.shutdown()
            worker.join()
```

| Stage | Expected evidence |
| --- | --- |
| Read and weak revalidation | `200` with the initial body and `"v1"`, then a bodyless `304` with the current validator. |
| Write guard failures | `428` for the missing guard and `412` for a weak tag used with `If-Match`. |
| Successful write and stale retry | `204` for the matching guard, followed by `412` when that tag is stale. |
| Final reads | A stale cache validator returns `200`, `"v2"` and `approved`. A current one returns a bodyless `304`. |

A mismatch names the case and expected/observed tuple. If the fixture cannot be opened, run in its folder or pass its path. On a copy, change the `stale-write` expected status to `204`. Running the script on that copy should exit nonzero and show the observed 412. The HTTP exchange ran over loopback. The cache and S3 behavior was checked in documentation.

## 5. Check your understanding

1. **Does a downstream 200 contradict an upstream 304?** No. Verify that the cache reused an eligible stored response.
2. **Why can a weak tag revalidate a GET and fail a PUT guard?** `If-None-Match` uses weak comparison. `If-Match` requires strong comparison.
3. **Did a 412 prove that no other operator saved a change?** No. It describes this request’s failed condition. Re-read the current version and check the origin audit history.

Complete the chapter when you can map the method, supplied validator and observed status to a claim, and name the independent evidence needed to confirm a write.

## Official references

Reviewed **2026-12-02**. RFCs 9110 and 9111 (June 2022) describe current HTTP semantics and caching, superseding the corresponding RFC 7232 and RFC 7234 documents. RFC 6585 (April 2012) defines 428. AWS documentation describes S3’s service-specific behavior at review time.

- [IETF · RFC 9110, §§ 8.8, 13 and 15](https://www.rfc-editor.org/rfc/rfc9110.html#section-13)
- [IETF · RFC 9111, § 4.3](https://www.rfc-editor.org/rfc/rfc9111.html#section-4.3)
- [IETF · RFC 6585, § 3](https://www.rfc-editor.org/rfc/rfc6585.html#section-3)
- [AWS S3 · Conditional writes](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html)

[Previous · HTTP evidence]({{ '/wiki/http-evidence/' | relative_url }}) · [Next · HTTP cache evidence]({{ '/wiki/http-cache-evidence/' | relative_url }}) · [Trace the reverse proxy response]({{ '/wiki/http-proxy-response-evidence/' | relative_url }})
