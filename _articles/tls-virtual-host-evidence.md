---
title: "TLS Virtual Hosts · Trace SNI, Certificate Identity and HTTP Authority"
description: "Trace certificate selection and service identity on a shared TLS endpoint, then distinguish a name mismatch from an HTTP routing rejection."
category: network
tags: [TLS, PKI, HTTP, SNI, Blue Team, DFIR]
level: Beginner
updated: "2026-12-13"
translation_url: /ko/wiki/tls-virtual-host-evidence/
---

One IP address serves several HTTPS sites. A client reports a certificate name mismatch, while another client completes TLS and receives HTTP 421. Start by recording the intended service and tracing the connection hop. The name that selects a TLS configuration, the name the client verifies and the authority used for HTTP routing can be evaluated at different points.

## 1. Name the four inputs

A **reference identity** is the service name or literal IP address the client intends to authenticate. It comes from a trusted input such as the original URL or application configuration. DNS supplies a **destination address** for a named service. A CNAME target or an address returned by DNS does not by itself replace the client's intended identity.

**SNI** (Server Name Indication) is a TLS ClientHello extension that can carry a DNS server name. A shared endpoint can use the name to select a TLS configuration and certificate. **SAN** (Subject Alternative Name) lists identifiers the certificate presents. With a certificate-authenticated TLS connection, the client checks the authorized reference identity against the appropriately typed SAN and verifies the certificate path as well. **HTTP authority** identifies the request target's authority. In normal origin-form HTTP/1.1 requests it is carried in `Host`. HTTP/2 uses `:authority` where present to determine the target URI's authority.

<figure>
  <img src="{{ '/assets/diagrams/tls-virtual-host-evidence-en.svg' | relative_url }}" alt="On one HTTPS hop, SNI selects a TLS configuration, the client checks its reference identity against the certificate SAN, and the HTTP endpoint processes the request authority after TLS." width="620" height="354">
  <figcaption>Collect evidence at each step. If an edge opens another TLS connection to the backend, repeat the comparison for that second hop.</figcaption>
</figure>

| Evidence | What it answers | How to check it |
| --- | --- | --- |
| Configured name, DNS result and peer address | Which service was intended, where it resolved and where the socket connected | Preserve all three alongside the client configuration and event time. |
| ClientHello SNI on the relevant hop | Which DNS name was offered to help select TLS settings | Compare with the listener's selected configuration. With ECH, a passive sensor may see only an outer name. |
| Certificate SAN and client result | Which identifiers were presented and whether the client accepted the identity and path | Preserve certificate fingerprint, SAN type, validation time and exact client diagnostic. |
| HTTP `Host` or HTTP/2 `:authority`, plus response | Which authority the request used and how the HTTP endpoint handled it | Correlate authorized edge or app logs by request ID and hop. Match the origin and connection context for 421. |

## 2. Follow an expected request and two failures

These records are **synthetic**. At 14:10 UTC a client opens `https://portal.example.test/`. Its resolver returns a shared address. SNI `portal.example.test` selects the portal configuration. The client confirms the portal DNS SAN against the URL and validates the chain. The HTTP request then uses `Host: portal.example.test`, and the portal handles it.

At 14:12 another rollout sends a service name that the edge does not recognize. The edge returns a default certificate whose SAN names the fallback service. The client rejects the name mismatch during TLS, before any HTTP status is available for that request. RFC 6066 also allows a server with an unrecognized SNI name to abort with a fatal alert. The default behavior therefore needs to be checked against the actual listener.

At 14:13 the portal certificate and chain are accepted. The HTTP endpoint then rejects a request whose authority does not match an origin it serves in that connection context, returning **421 Misdirected Request**. A 421 can also appear when a connection reused for a different origin reaches a server that will not serve it in that context. It is a response at the HTTP layer. Use the [HTTP/2 connection reuse investigation]({{ '/wiki/http2-connection-reuse-evidence/' | relative_url }}) to assess coalescing.

## 3. Check SAN type, wildcard depth and compatibility

For the DNS and literal-IP profiles covered here, RFC 9525 uses typed SANs and excludes the subject Common Name (CN) as the reference match. Legacy library settings may still permit a CN fallback. Verify which checks the affected client performed, especially if a legacy client succeeds while another client rejects the same certificate.

| Intended identity | Presented identity | Expected name check |
| --- | --- | --- |
| `one.svc.example.test` | DNS SAN `*.svc.example.test` | Match for a protocol that accepts a wildcard in the complete leftmost label. |
| `two.one.svc.example.test` | DNS SAN `*.svc.example.test` | The extra label prevents a match. The wildcard represents one label. |
| `127.0.0.1` used as the literal service identity | IP SAN `127.0.0.1` | Exact IP bytes match. The SNI HostName form does not carry literal IP addresses. |
| `127.0.0.1` used as the literal service identity | DNS SAN containing that string | A DNS-name field does not provide the typed IP identity. |
| `legacy.example.test` | Subject CN only | Reject under RFC 9525 identity matching. Check for legacy fallback in the deployed client. |

For internationalized names, capture both the human-entered name and the canonical ASCII A-label used in comparison. RFC 9525 calls for conversion of Unicode U-labels to A-labels before matching. Investigate lookalike names using their actual labels and trusted service inventory. A certificate for a lookalike domain can be valid for that domain without authenticating the intended portal.

## 4. Collect, detect and respond

1. **Establish the hop.** Record the original authority, client and library versions, connection time, resolver result if available, connected address and TLS terminator. When a reverse proxy terminates TLS, client-to-edge SNI and certificate evidence describe that hop. The edge may use a different backend reference identity, SNI and HTTP authority.
2. **Collect minimal proof.** Preserve the public certificate chain presented by the endpoint if authorized, the client verification result and configuration, the TLS routing choice in edge diagnostics, and the request authority or status from approved HTTP logging. Align timestamps and join by connection or request identifier. A TLS 1.3 passive capture usually cannot expose the server certificate or HTTP headers after the ServerHello. With ECH, an outer SNI is about the outer ClientHello. Avoid collecting private keys, session secrets or unrelated request contents.
3. **Compare alternatives.** A certificate mismatch can follow a stale deployment, wrong DNS answer, wrong listener or unintended interception. A 421 can follow an authority mismatch or a connection-context decision. Compare with recent changes and peer fingerprints on a known-good approved path. Monitor repeated name-validation failures grouped by intended service, terminator and observed certificate with peer IP as additional context. Monitor 421s separately using authority, protocol and connection reuse evidence.
4. **Restore and verify.** Coordinate with the owner to correct the listener mapping, certificate SAN list, proxy origin settings or approved DNS mapping. Repeat an authorized request and verify certificate selection, strict identity validation and the HTTP result. Preserve the original diagnostic and rollout version so the correction can be tied to the incident.

To inspect a **known and authorized** listener with OpenSSL 3.5, replace the documentation address below with that listener's approved address. The sample explicitly sets SNI and a hostname check and aborts on verification errors. Record the trust configuration used by the CLI. Its hostname policy can differ from the affected application, including legacy CN behavior. The example is documentation-reviewed and sends no HTTP request.

```sh
openssl s_client -connect 192.0.2.10:443 \
  -servername portal.example.test -verify_hostname portal.example.test \
  -verify_return_error -showcerts </dev/null
```

## 5. Authorized offline exercise

Run the <a href="{{ '/assets/labs/tls-virtual-host-lab.py' | relative_url }}" download>Python lab file</a> in an approved environment with Python 3.11 or newer and OpenSSL 3.x on `PATH`. Python must expose working SAN-only verification. The script generates a temporary teaching CA and leaf certificates and trusts only that CA in the test client. It uses Python's in-memory TLS transport. It opens no network socket and does not alter the system trust store.

```sh
python3 tls-virtual-host-lab.py
```

| Test | Observed and expected result |
| --- | --- |
| Portal name and portal authority | SNI selects the portal certificate. TLS passes and the toy HTTP endpoint returns 200. |
| Portal name and different authority | Same certificate and successful TLS. The toy endpoint returns 421. |
| Unknown DNS name | Default certificate selected, name verification fails before HTTP. |
| One label covered by the wildcard | Wildcard certificate selected and both checks pass. |
| Two labels before the wildcard suffix | Same TLS routing choice but name verification fails. |
| Literal IP with a matching IP SAN | Callback shows no SNI, default certificate validates, 200. |
| CN-only certificate for the requested name | Correct TLS routing choice, name verification fails under the strict test setting. |

The final line is `PASS: 7 TLS/HTTP controls`. All seven cases ran in Python 3.12 linked to OpenSSL 3.5.9, with OpenSSL 3.5.10 used to generate the certificates. The 421 comes from the lab's small HTTP policy. Browser coalescing, ECH, IDNA conversion and production proxy behavior are outside the executable exercise. If OpenSSL generation fails, check the tool version, EC group support and local temporary-file permissions. If a check unexpectedly succeeds, verify that Common Name fallback stayed disabled. Keep verification enabled when troubleshooting.

## 6. Check your reasoning

- **A capture shows the expected SNI. Is service identity verified?** This is the routing hint. Obtain the certificate and the client's validation result for that hop.
- **A request returned 421 after TLS. Where should you look first?** Compare the HTTP authority and the connection context with the origin the endpoint will serve. Check whether reuse was in play.
- **The lab default certificate is valid for the literal IP even though SNI is absent. Why?** The client reference is an IP address and the certificate contains the matching IP SAN. Certificate selection was the default route, and verification is a separate check.

Finish by reproducing all seven controls and explaining a failure in terms of the exact hop, reference identity, certificate type and HTTP outcome or its absence.

## Official references and next reading

Reviewed 2026-12-13. IETF RFCs establish the protocol and identity rules. Python and OpenSSL documents describe implementation behavior for the versions noted above.

- IETF [RFC 6066 §3, SNI (2011)](https://www.rfc-editor.org/rfc/rfc6066.html#section-3) and [RFC 9525 §§4–6, TLS service identity (2023)](https://www.rfc-editor.org/rfc/rfc9525.html#section-4).
- IETF [RFC 9110 §7.2, Host and authority](https://www.rfc-editor.org/rfc/rfc9110.html#section-7.2) and [§15.5.20, HTTP 421](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.5.20) (2022), and [RFC 9113 §8.3.1, HTTP/2 request pseudo-headers (2022)](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.3.1).
- [Python 3.12 ssl documentation](https://docs.python.org/3.12/library/ssl.html) and [OpenSSL 3.5 s_client](https://docs.openssl.org/3.5/man1/openssl-s_client/).
- [Certificate validation]({{ '/wiki/certificate-validation/' | relative_url }}) for the wider chain, time and purpose checks, and [Encrypted Client Hello]({{ '/wiki/tls-ech-evidence/' | relative_url }}) for SNI visibility.
