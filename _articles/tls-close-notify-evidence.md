---
title: "TLS 1.3 close_notify · Did the TLS Stream and HTTP Response Finish?"
description: "Separate TCP shutdown, authenticated TLS closure, and HTTP/1.1 body completion with six real in-memory TLS exchanges."
category: network
tags: [TLS, TLS 1.3, TCP, HTTP, Network Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-14"
translation_url: /ko/wiki/tls-close-notify-evidence/
---

**Learning path** · [TCP FIN, EOF and reset]({{ '/wiki/tcp-half-close-evidence/' | relative_url }}) → TLS closure → [HTTP range and partial download evidence]({{ '/wiki/http-range-evidence/' | relative_url }}).

A TLS client has received part of a download. The packet capture ends with a TCP FIN. Does the client have the complete response? To answer, check three boundaries separately: how TCP ended, whether the TLS library received an authenticated end signal, and whether the HTTP response met its own framing rules.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/tls-close-notify-evidence.en.svg' | relative_url }}" width="600" height="390" style="max-width:100%;height:auto" alt="Three evidence layers: TCP FIN, reset or silence; TLS close_notify, error or unexpected EOF; and HTTP completion by length, chunk terminator or authenticated EOF.">
  <figcaption>Each layer answers a different question. A complete HTTP message can precede an incomplete TLS shutdown, and a clean TLS shutdown can follow a short HTTP body.</figcaption>
</figure>

## What ends at each layer

**EOF** is an end-of-input indication at an API. Its meaning depends on which API reported it. At the transport layer, a TCP **FIN** ends one direction after queued bytes have been delivered in sequence to the receiver's TCP stack. A **reset** aborts the connection. At the TLS layer, **close_notify** is an authenticated alert sent after the handshake to indicate that the sender is finished sending TLS messages. It closes that direction. A fatal TLS alert indicates a protocol failure and aborts the TLS connection. At the HTTP layer, message framing marks how many bytes belong to one response.

TLS authenticates each accepted record. A prefix of valid records can still end early. If TCP closes before the recipient processes a TLS closure alert, the transport event alone cannot establish that the last intended TLS record arrived. Independently validated message framing can still establish the boundary for an individual HTTP response.

| Evidence | What it supports | What still needs proof |
|---|---|---|
| TCP FIN and peer ACK | The sender ended one TCP direction, and the peer's TCP stack acknowledged bytes through that sequence point. | TLS alert handling, application consumption and message completeness. |
| TLS `close_notify` observed by the receiving endpoint | Authenticated end of TLS messages in that direction. | Whether the expected HTTP body, required trailers or entire file were received. |
| TLS unexpected EOF without `close_notify` | The TLS receiver saw the underlying input end before an orderly TLS closure. | Whether a particular message was already complete and why the transport closed. |
| Complete HTTP/1.1 body framing | The HTTP response reached its declared length or its complete final chunk and trailer section. | Whether TLS shutdown was orderly or the whole file matches a trusted release. |

RFC 9846 §6, published in July 2026, specifies current TLS 1.3 closure behavior and supersedes the 2018 RFC 8446. For a TLS 1.3 write-side shutdown, the peer sends `close_notify` before closing that transport direction unless it has already sent an error alert. Receiving a closure alert does not require throwing away pending writes in the other direction. Older implementation behavior and library APIs can expose different signals.

## Read three normal and abnormal outcomes

Consider one HTTP/1.1 GET response with a body, no Transfer-Encoding, and a valid `Content-Length: 5`. The server sends `hello`. The client reads five content bytes and receives `close_notify`. Both the message and TLS write direction have verified endings. If the server sends only `hel` and then sends `close_notify`, the TLS shutdown is orderly and the HTTP response is incomplete. If all five bytes arrive but transport closes before the TLS alert, that single response's framing is complete while TLS shutdown remains incomplete. Client policy may still reject the request or surface a connection error.

With chunked encoding, check the final zero-size chunk and the framing that ends the trailer section, even if there are no trailer fields. For a response whose body length is determined solely by connection closure, HTTP/1.1 requires a valid TLS closure alert to treat that response as complete. Apply the framing rules for the actual method and status first. Responses to HEAD, for example, do not carry a body. HTTP/2 and HTTP/3 have their own stream-ending rules and are outside this chapter's examples.

## Collect, detect and respond

1. **Identify the connection leg.** A TLS-terminating proxy has separate client-to-proxy and proxy-to-origin connections. Record the TLS version, endpoint roles and a locally scoped connection ID, address and port pairs, UTC interval, request ID, and observed direction. Save relevant packet data and endpoint logs subject to collection policy. A FIN on one leg says nothing about the TLS shutdown on the other.
2. **Collect the closest available shutdown evidence.** Use library or endpoint shutdown status when available. Record the exact error, TLS library version, and policy for handling a missing notification. A passive TLS 1.3 packet capture after the handshake normally cannot distinguish a protected alert from protected application data without traffic secrets. TCP FIN/RST, timing, capture loss, or a gap at the end of the trace are transport observations. Report when the TLS outcome is unknown.
3. **Check framing before measuring impact.** Determine the request method, response status, framing type and counted content bytes at the receiver. Count the bytes of the HTTP message body before automatic content decoding rather than comparing expanded gzip output to `Content-Length`. For a range response, check the requested interval and body scope. To verify a complete artifact, use its documented checksum or signature from a trusted source in addition to HTTP framing.
4. **Investigate causes with other signals.** An early EOF can result from a proxy timeout, drain during a rollout, endpoint restart or network failure. Deliberately cutting a connection can have a similar effect where an application incorrectly accepts any EOF as completion. Compare partial-body rates, affected peers, deployment and timeout changes, and approved synthetic checks of complete versus incomplete clients. Keep the incomplete data quarantined from automatic use. Establish whether a request committed server-side before retrying an operation with side effects.

An increasing rate of incomplete message bodies across a new proxy release is actionable even if the traffic was benign. A FIN without an endpoint alert record is neither evidence of intent nor proof of a missing alert when the capture or logging is incomplete. Avoid using blanket EOF suppression as a substitute for message validation.

## Authorized in-memory exercise

[Download the Python exercise]({{ '/assets/labs/tls-close-notify-evidence.py' | relative_url }}) and run it with Python 3.10 or newer linked to a TLS 1.3-capable OpenSSL, plus OpenSSL 3.x on PATH.

```sh
python3 tls-close-notify-evidence.py
```

It runs real TLS 1.3 exchanges between two memory BIOs (byte buffers used by the TLS library). It opens no sockets. It creates a one-day certificate and key in a temporary directory, verifies `localhost` with the lab certificate, and leaves system trust unchanged. Payloads and declared lengths are synthetic. The exercise models body completion and does not parse HTTP, capture packets or emulate proxy behavior.

| Control | TLS receiver result | Complete body under the lab rule? |
|---|---|---|
| Clean notification, five of five bytes | `clean-eof` | Yes |
| Clean notification, three of five bytes | `clean-eof` | No |
| Missing notification, five of five bytes | `unexpected-eof` | Yes, by declared length |
| Missing notification, three of five bytes | `unexpected-eof` | No |
| Missing notification, close-delimited body | `unexpected-eof` | No |
| Clean notification, close-delimited body | `clean-eof` | Yes |

All six controls passed in the cloud using Python 3.12.16 linked to OpenSSL 3.5.9 and the OpenSSL 3.5.10 CLI for test certificate creation. If certificate generation fails, check that the command is from OpenSSL 3.x and that the temporary directory is writable. If an EOF result differs, record the printed library version and look at its shutdown semantics. OpenSSL's C API changed its reporting of unexpected EOF in version 3.0, so comparisons across versions need context.

## Check your understanding

1. **The receiver saw FIN and acknowledged it. Did TLS shut down cleanly?** A TCP ACK does not establish that the TLS layer saw a closure alert. Check the receiver's TLS status.
2. **There were three bytes of a five-byte HTTP response, followed by `close_notify`. Can you accept the partial file?** The TLS boundary was orderly, but the response did not meet its declared length.
3. **Five of five bytes arrived before an unexpected TLS EOF. What is established?** The example message reached its framing boundary. TLS shutdown and the application’s final outcome are separate.
4. **An HTTP/1.1 response relies on connection close and the TLS endpoint reports unexpected EOF. What do you report?** Message completion is unproven and the response is incomplete under these framing rules.

You have completed the chapter when you can record all three layer outcomes for a trace and explain which missing observation prevents a stronger conclusion.

## Official references

Reviewed 2026-12-14. Use endpoint documentation for the deployed library release.

- IETF, RFC 9846 (July 2026), current TLS 1.3 closure and error alerts. [§6](https://www.rfc-editor.org/rfc/rfc9846.html#section-6)
- IETF, RFC 9112 (June 2022), incomplete messages and TLS connection closure in HTTP/1.1. [§8](https://www.rfc-editor.org/rfc/rfc9112.html#section-8) · [§9.8](https://www.rfc-editor.org/rfc/rfc9112.html#section-9.8)
- OpenSSL 3.5, shutdown and a version-specific change in unexpected EOF reporting. [SSL_shutdown](https://docs.openssl.org/3.5/man3/SSL_shutdown/) · [SSL_get_error](https://docs.openssl.org/3.5/man3/SSL_get_error/)
- Python 3.12, SSLObject and MemoryBIO APIs used in the exercise. [Memory BIO support](https://docs.python.org/3.12/library/ssl.html#memory-bio-support)
