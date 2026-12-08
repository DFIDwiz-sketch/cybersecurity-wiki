---
title: "TLS Cipher Suite Evidence · Read the Offer, Selection and Failure"
description: "Read TLS 1.2 and 1.3 cipher suites correctly and reproduce four handshake cases without a network."
category: network
tags: [TLS, Cryptography, Network Monitoring, Blue Team, DFIR]
level: Beginner
updated: "2026-12-09"
translation_url: /ko/wiki/tls-cipher-suite-evidence/
---

**Learning path** · [TLS handshake evidence]({{ '/wiki/tls-handshake-evidence/' | relative_url }}) → cipher suites → [TLS key agreement groups]({{ '/wiki/tls-hybrid-key-agreement-evidence/' | relative_url }}). Use [ALPN evidence]({{ '/wiki/tls-alpn-evidence/' | relative_url }}) to investigate application protocol negotiation.

A TLS alert says “handshake failure.” The service team sees AES in both configurations. AES alone does not identify a cipher suite, and a single alert can have several causes. For a useful comparison, line up the protocol version, full suite, observation point and endpoint error.

## 1. What does a suite specify?

A **cipher suite** identifies a defined combination of cryptographic algorithms. The version of TLS determines what the combination includes. **AEAD** combines encryption with integrity protection for a record and authenticates associated data such as certain protocol metadata. **Key agreement** establishes shared key material. **Authentication** verifies the peer under the local trust policy. The parties derive traffic keys from shared secrets with a specified **key schedule**.

| Example | What the suite says | What to confirm separately |
| --- | --- | --- |
| TLS 1.2 `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` | ECDHE key agreement, RSA server authentication, AES-128-GCM record protection, SHA-256 for the pseudorandom function. | Exact ECDHE group, signature scheme and certificate validation. |
| TLS 1.3 `TLS_AES_128_GCM_SHA256` | AES-128-GCM record protection and SHA-256 for the key schedule and transcript hash. | Key establishment mode, any negotiated group, the authentication method, validation and completion. |

In these GCM examples the hash in the name does not imply a separate per-record HMAC. The similar AES and SHA fields do not make the two suite IDs interchangeable. OpenSSL uses the alias `ECDHE-RSA-AES128-GCM-SHA256` for the TLS 1.2 example. Resolve aliases or registry IDs before declaring a disagreement.

<figure style="margin-left:0;margin-right:0">
  <img src="{{ '/assets/diagrams/tls-cipher-suite-en.svg' | relative_url }}" alt="The client sends offered versions and suites. If compatible parameters exist, the server selects an offered suite and the handshake must still complete. Otherwise there is a failure and neither the offer nor the alert identifies a negotiated suite." width="440" height="340">
  <figcaption>Figure 1. An offer, a selection and a completed connection answer different questions.</figcaption>
</figure>

## 2. Follow a normal connection

An approved client connects to an HTTPS edge. In a regular TLS 1.3 handshake, the ClientHello carries version and cipher suite offers alongside other inputs such as key shares and signature schemes. The edge selects TLS 1.3 and `TLS_AES_128_GCM_SHA256` from the offered suites and returns a ServerHello with its selection. The version comes from the ServerHello supported-versions extension when TLS 1.3 is negotiated. The legacy version field can still show the TLS 1.2 code.

In this full certificate-based connection, the endpoints complete key establishment and the client checks the certificate and handshake signature. Subsequent handshake messages after the ServerHello are encrypted. The client also verifies Finished before using the established connection for this example. A sensor that saw only the ClientHello knows the offer, while a sensor that parsed the final ServerHello can report the selection. Neither observation by itself proves that the client accepted the certificate or that HTTP reached the application. If the sensor saw a HelloRetryRequest, look for the subsequent ServerHello and follow the full exchange.

## 3. Collect, compare and respond

| Observation | First follow-up |
| --- | --- |
| Edge and upstream report different suites | Establish where TLS terminates. Two legs may negotiate independently. Match client-facing and upstream records using the terminator’s connection IDs or correlated time and route. |
| Only an alert or disconnect is visible | Preserve the failing endpoint’s native reason and both sides’ policy. Verify version, suite, groups and signature support before assigning the failure to a suite. |
| An approved client negotiated an unexpected version or suite | Compare effective listener policy, library and provider versions, route and approved exceptions. Check recent changes and repeat with a known client under the same authorized conditions. |
| The suite matches but the handshake failed | Check peer name, trust, time, client-auth requirements and the endpoint error. A suite is only one input. |

Collect UTC time, environment and listener, endpoint/library versions, client and server observations, direction, and whether the field came from a packet, a TLS endpoint or configuration. Save the offer, selected version and suite, endpoint completion reason and any application outcome where available. Partial capture, encrypted parameters and observability at the wrong hop can leave gaps. With Encrypted Client Hello, a passive observer may see the outer offer rather than the protected inner inputs. Restrict access to packet captures and endpoint logs.

A downgrade attempt aims to make peers settle on weaker parameters. An unexpected negotiation can also reflect a legitimate compatibility path or route change. Alert on completed negotiations outside a documented version/suite baseline for each terminator. Separate that signal from failed offers and check the route, effective configuration and change record before attributing intent. Follow RFC 9325 for deployment guidance, including preferring TLS 1.3 where implemented and excluding TLS 1.0/1.1. Check policy at both sides of a TLS-terminating proxy rather than broadening a cipher list in response to a generic alert.

## 4. Run four handshakes in memory

Download [tls-cipher-suite-lab.py]({{ '/assets/labs/tls-cipher-suite-lab.py' | relative_url }}){: download="tls-cipher-suite-lab.py"} and run it in a workspace you control. It needs Python 3.8 or newer with TLS 1.3 support and an OpenSSL 3.x executable. It moves TLS records between two memory buffers without opening sockets. It creates a disposable certificate and key in a temporary directory. Trust is confined to the test client's context and name checks stay enabled.

```bash
python3 tls-cipher-suite-lab.py
```

| Case | Expected result |
| --- | --- |
| 01 | TLS 1.2 with the common OpenSSL suite alias `ECDHE-RSA-AES128-GCM-SHA256`. |
| 02 | Server-side `NO_SHARED_CIPHER` with disjoint TLS 1.2 suite lists. |
| 03 | TLS 1.3 succeeds despite the disjoint TLS 1.2 lists. Python’s `set_ciphers()` does not configure TLS 1.3 suites. The exact selected suite can vary by runtime. |
| 04 | Client-side `CERTIFICATE_VERIFY_FAILED` because the expected DNS name differs, despite the common TLS 1.2 suite. |

Expect `PASS 4/4 in-memory TLS cases`. If initialization fails, compare `openssl version` with the Python OpenSSL version printed by the lab, check TLS support and the local provider policy, and verify temporary-directory access. Record differences in library error names as environment observations. The lab did not test browsers, packet-capture tools, managed terminators or real HTTP. All four cases ran with Python 3.12.16 and OpenSSL 3.5.9. The observed TLS 1.3 suite was `TLS_AES_256_GCM_SHA384`.

## 5. Check your understanding

1. **The ClientHello lists an AES-GCM suite. Was it used?** Find the final ServerHello or a reliable endpoint selection record and check handshake completion.
2. **Does `TLS_AES_128_GCM_SHA256` identify an RSA certificate or X25519?** It identifies neither. Check the authentication and key-establishment evidence separately.
3. **Why did changing Python’s TLS 1.2 list leave the TLS 1.3 case working?** The API used here applies to pre-1.3 suites. Inspect each protocol version’s effective configuration.

Finish when the four cases pass and you can name which record would confirm the offer, the selection, completion and application outcome.

## Official references

Reviewed 2026-12-09. RFC 9846 (July 2026) supersedes the 2018 TLS 1.3 specification, RFC 8446. RFC 5289 describes the historical TLS 1.2 suite definitions used in the example. Apply deployment guidance separately.

- [IETF RFC 9846 · TLS 1.3](https://www.rfc-editor.org/rfc/rfc9846.html) and [IANA TLS parameters](https://www.iana.org/assignments/tls-parameters/)
- [IETF RFC 5289 · TLS 1.2 ECC suites](https://www.rfc-editor.org/rfc/rfc5289.html) and [IETF RFC 9325 · deployment recommendations](https://www.rfc-editor.org/rfc/rfc9325.html)
- [Python 3.12 ssl API](https://docs.python.org/3.12/library/ssl.html) and [OpenSSL 3.5 cipher names and options](https://docs.openssl.org/3.5/man1/openssl-ciphers/)
