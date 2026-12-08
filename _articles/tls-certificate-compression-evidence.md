---
title: "TLS 1.3 Certificate Compression · Read the Offer and the Message"
description: "Distinguish compression support from actual use, verify certificate authentication, and compare three OpenSSL traces on loopback."
category: network
tags: [TLS, TLS 1.3, OpenSSL, Certificates, Network Monitoring, Blue Team]
level: Beginner
updated: "2026-12-09"
translation_url: /ko/wiki/tls-certificate-compression-evidence/
---

**Learning path** · [TLS handshake evidence]({{ '/wiki/tls-handshake-evidence/' | relative_url }}) → certificate compression → [certificate validation]({{ '/wiki/certificate-validation/' | relative_url }}). For connections that reuse prior TLS state, read [TLS resumption evidence]({{ '/wiki/tls-resumption-evidence/' | relative_url }}).

A release reduces the size of the first TLS handshake. The network sensor reports a new extension and the help desk sees certificate errors. To decide whether the change matters, establish which compression was offered, which handshake message was sent, and where authentication failed.

## 1. What is compressed and why?

A **TLS Certificate message** carries the endpoint's certificate and any supporting certificates it presents, plus TLS framing and any per-certificate extensions. The receiving endpoint uses the certificates to build and evaluate a trust path. A **certificate chain** links the endpoint certificate to issuers up to a locally trusted anchor. The transmitted list usually omits that anchor.

In a full TLS 1.3 handshake, certificate data can account for a large share of handshake bytes. RFC 8879 allows the sender to encode the same Certificate message with lossless compression before TLS protects it. A shorter message can reduce bytes in the first exchange, especially for larger chains. The effect on latency depends on the chain, algorithm, path and CPU budget.

| Mechanism | Data it changes | Where to check |
| --- | --- | --- |
| TLS 1.3 certificate compression | The encoded Certificate handshake message | Endpoint handshake trace |
| Legacy TLS record compression | The record-layer representation in older TLS. TLS 1.3 uses the legacy null value | Version and record-layer settings |
| HTTP content encoding | A response body such as HTML or JSON | HTTP headers at the TLS endpoint, for example `Content-Encoding` |
| Cipher suite | The authenticated encryption and hash used in TLS 1.3 | Version and suite negotiated in the handshake |

A compressed certificate still needs the usual chain, validity, identity and policy checks. In the certificate-authenticated handshake shown here, CertificateVerify signs the handshake transcript and demonstrates possession of the corresponding private key. TLS protects handshake messages after ServerHello with symmetric handshake keys. Application data later uses separate symmetric traffic keys.

## 2. Follow the offer and the message

1. **ClientHello travels from client to server.** Its optional `compress_certificate` extension (27) lists algorithms the client can decompress for the server's certificate. RFC 8879 registers zlib (1), Brotli (2) and Zstandard (3).
2. **The server chooses the message.** If it chooses to compress, it selects a listed algorithm and sends `CompressedCertificate` (handshake type 25) in place of `Certificate` (type 11). The extension is a one-way indication and requires no acknowledgement extension. An ordinary Certificate is valid even when the client offered compression.
3. **The receiver decompresses and authenticates.** The compressed message contains an algorithm, an expected uncompressed length and compressed bytes. The receiver enforces size limits, requires the recovered length to match, and processes the recovered certificate data under the same verification policy.
4. **Client certificates have a separate offer.** In certificate-based mutual TLS, a server can put `compress_certificate` into its CertificateRequest to advertise what it can decompress. The client's ClientHello only advertised reception in the other direction. This chapter's lab exercises the server-certificate direction.

<figure>
  <img src="{{ '/assets/diagrams/tls-certificate-compression-evidence-en.svg' | relative_url }}" width="440" height="342" alt="ClientHello can offer certificate compression before ServerHello. In the encrypted handshake, the server sends either Certificate or CompressedCertificate. Both paths lead to the same certificate verification policy.">
  <figcaption>Full server-authenticated TLS 1.3 handshake. The offer is shown in the outer ClientHello in this example. The diagram omits other handshake messages.</figcaption>
</figure>

## 3. Interpret the evidence at the right endpoint

| Evidence | What it supports | What to collect next |
| --- | --- | --- |
| Sensor decodes extension 27 in the ClientHello it sees | The observed hello advertises decompression | Confirm which ClientHello was visible and obtain the TLS endpoint's message type |
| Endpoint records `CompressedCertificate` and an algorithm | This sender used certificate compression on this connection and in this direction | Compare certificate verification result and presented chain with the baseline |
| Client verifies the server and receives HTTP 200 | The server identity passed the client's configured checks and the application responded | Correlate with terminator request ID if the application or upstream is in scope |
| Passive trace shows a shorter encrypted server flight | Fewer observable bytes in the measured interval | Compare full vs. resumed handshake, certificate list, record framing, padding and packet retransmissions |

For a normal release, imagine a browser initially connects to an edge point of presence. A sensor can report the client's offer. The edge trace shows a compressed chain and the client verifies it. If the edge then connects to an origin over TLS, that hop has its own offer, certificate sender and verification outcome. Use the terminator's connection IDs or a documented request mapping to correlate the legs, with timestamps and version as supporting fields. A probe on the public side does not demonstrate what the origin sent.

Without approved decryption or endpoint visibility, a passive capture cannot read the certificate message type after ServerHello. Encrypted ClientHello can also change which ClientHello a given observer can see. Resumed TLS 1.3 connections may omit the certificate flight. Ordinary access logs often omit handshake details and can miss failed handshakes entirely. Record these gaps as unknowns.

## 4. Collect, triage and respond

Receiving compressed input incurs decompression work. An implementation that fails to bound memory or decompressed length can impose undue load on the endpoint. RFC 8879 calls for bounded decompression and requires receivers to enforce the declared size and the same certificate size limit they apply to ordinary messages. An invalid compressed payload or recovered-length mismatch can result in a `bad_certificate` alert. That alert also has other causes.

1. **Collect from the process terminating the affected TLS leg.** Retain a UTC time window, node and build, client family, TLS version, full/resumed classification, direction, offered algorithms when visible, actual message and algorithm when emitted, verification category, and alert direction. Keep chain fingerprints and size measurements where permitted. Pair this with handshake counts, failures, CPU and memory, filtered to the same cohort.
2. **Compare with a matched baseline.** Use full handshakes to the same service, on the same leg, with the same deployed chain. Compare error rates per handshake and inspect whether failures cluster by build and actual compression use. Preserve unknowns when the handshake ended before a message was decoded. In a certificate rotation window, check the deployment record and inspect hostname, trust and issuer changes before attributing the alert.
3. **Respond at the affected layer.** If evidence points to a rollout regression, use an approved test node to compare sender compression enabled and disabled with verification intact. Review provider fixes and available bounds. Use staged rollback or supported configuration controls and check that failure rates and resource use recover. When validation fails independently of compression, follow the certificate validation playbook.

A wire-size change, a single alert, or the presence of the extension is insufficient to establish exploitation. Preserve observations and distinguish ordinary interoperability failures from confirmed security findings.

## 5. Approved loopback lab

[Download the Python lab]({{ '/assets/labs/tls-certificate-compression-lab.py' | relative_url }}){: download="tls-certificate-compression-lab.py" }. Run it on a system you own or are authorized to use. It requires Python 3 on a POSIX system and the OpenSSL 3.5 command-line tools with TLS 1.3, certificate compression, at least one shared compression codec and `-trace` support. It creates an ephemeral private key and a self-signed localhost certificate in a temporary directory and uses only OS-assigned ports on `127.0.0.1`. The client explicitly trusts that file for the test and verifies the hostname. The lab leaves system trust settings untouched.

```bash
openssl version
python3 tls-certificate-compression-lab.py
```

The server uses `-cert_comp` to prepare a compressed certificate. The sender-control run adds `-no_tx_cert_comp` on the server. The receiver-control run adds `-no_rx_cert_comp` on the client. The script reads the client's endpoint trace, checks the received message and verifies that both ordinary Certificate runs match the decompressed length reported in the compressed run.

| Case | Client offer | Server message | Verification and HTTP |
| --- | --- | --- | --- |
| Compression prepared | Present | CompressedCertificate | OK and 200 |
| Sender disabled | Present | Certificate | OK and 200 |
| Receiver disabled | Absent | Certificate | OK and 200 |

**Executed on 2026-12-09 with OpenSSL 3.5.10.** In one run zlib was selected. The ordinary message body measured 812 bytes, the compressed message body 768 bytes, and the declared decompressed length was 812 bytes. The 44-byte difference concerns those two handshake bodies. It does not account for record overhead or TCP packets. Freshly generated test certificates can change the compressed size. All three runs reported legacy `Compression: NONE`, including the run with certificate compression. Mutual TLS, browser negotiation and production products are covered through documentation only.

If the first case still sends Certificate, check the CLI build with `openssl list -disabled` and check `openssl s_server -help` for `-cert_comp`. If the trace is missing, check the build for `-trace`. For verification errors, confirm that the temporary certificate exists, the clock is valid and `localhost` matches the SAN. A listener timeout points to the local runtime, port binding or command support. Keep the first failing case and version in your notes rather than treating a setup error as a protocol conclusion.

## 6. Check your understanding

1. **The sensor sees extension 27. Did the server compress?** You can document the offer. Find the server certificate message type in endpoint telemetry to establish use.
2. **Why can `Compression: NONE` coexist with `CompressedCertificate`?** The OpenSSL summary reports record compression. The trace identifies a separate handshake-message encoding.
3. **The edge sends a compressed certificate and the origin handshake fails. What can you conclude?** These are separate TLS legs. Collect the upstream leg's endpoint error, actual message and verification context.
4. **The declared decompressed length matches the ordinary Certificate body. Does that prove the identity is trusted?** It supports a length check. The receiver must still authenticate the endpoint under the configured certificate and signature policy.

**Completion criteria.** Identify the offer and actual message in all three cases, account for the matching decompressed length, and explain which observation point supplies the verification result. Write one conclusion that remains unknown when you have only an encrypted capture.

## Official references

Reviewed 2026-12-09. The extension specification was published in December 2020 and refers to the 2018 TLS 1.3 text. The current base specification, published July 2026, supersedes RFC 8446. OpenSSL details are scoped to the 3.5 documentation and the tested 3.5.10 build.

- [IETF RFC 8879 §§3–5 · Certificate compression](https://www.rfc-editor.org/rfc/rfc8879.html#section-3)
- [IETF RFC 9846 §§4.1–4.5 · TLS 1.3 handshake and authentication](https://www.rfc-editor.org/rfc/rfc9846.html#section-4)
- [OpenSSL 3.5 · SSL_CTX_set1_cert_comp_preference](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_cert_comp_preference/) · [s_client](https://docs.openssl.org/3.5/man1/openssl-s_client/) · [s_server](https://docs.openssl.org/3.5/man1/openssl-s_server/)
