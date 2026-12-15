---
title: "TLS 1.3 Post-Handshake Authentication · Establish When the Client Was Verified"
description: "Follow a deferred client certificate exchange, distinguish connection and authorization outcomes, and run five real TLS controls in memory."
category: network
tags: [TLS, TLS 1.3, mTLS, PKI, OpenSSL, Blue Team]
level: Intermediate
updated: "2026-12-16"
translation_url: /ko/wiki/tls-post-handshake-auth-evidence/
---

A gateway logs that TLS connected at 10:00:00. It verifies the client's certificate 200 milliseconds later. An investigator reviewing a protected request needs both times, the connection on which they occurred, and the application's authorization decision for that request.

[Previous · Mutual TLS and client identity]({{ '/wiki/mtls-client-identity-evidence/' | relative_url }})

## 1. What post-handshake authentication does

**Post-handshake authentication (PHA)** lets a TLS 1.3 server request client certificate authentication after the initial handshake, where the higher-layer protocol permits it. For example, a custom TLS service can expose a public health operation and require a verified client for a later restricted operation on the same connection. In this example the initial handshake authenticates the server and supplies symmetric traffic keys. The later exchange verifies the client's certificate and proof of possession within that connection. Application authorization still decides which operation the identity may perform.

1. The client includes the empty `post_handshake_auth` extension in its ClientHello to offer the capability. The server can request PHA only if the client offered it. The server does not echo this extension.
2. The initial handshake completes. The server can later send a `CertificateRequest` with a connection-unique `certificate_request_context`. RFC 9846 recommends an unpredictable value. The context associates the TLS response with its request.
3. A client that authenticates sends `Certificate`, `CertificateVerify` and `Finished`. A client that declines sends an empty certificate list and `Finished`. The server handles the outcome according to policy, including terminating a connection that requires a certificate when none is supplied.
4. The server records the outcome and the application applies its authorization policy. The post-handshake messages are encrypted under application traffic keys. PHA neither restarts the TLS connection nor retroactively authenticates earlier application data.

<figure>
  <img src="{{ '/assets/diagrams/tls-post-handshake-auth-evidence.en.svg' | relative_url }}" width="560" height="366" alt="The initial TLS handshake completes with server authentication. The server then requests a client certificate. The client sends a certificate, proof of possession and Finished, or sends an empty list and Finished. The server records verification and the application decides access.">
  <figcaption>Record connection establishment, client verification and application authorization at their own decision points.</figcaption>
</figure>

| Evidence | What it establishes | Next check |
| --- | --- | --- |
| ClientHello offers `post_handshake_auth` | The client offers the TLS capability | Whether the selected application protocol permits it |
| Initial TLS handshake completes | In this example the client authenticated the server and transport is established | Whether a client certificate was requested or verified |
| PHA API returns success when called | In OpenSSL, the server accepted the request to initiate the exchange | Whether subsequent I/O sent the request and the peer's response was verified |
| Server verifies a client certificate | The verified identity and its proof of possession were accepted under that TLS policy | Identity mapping, application permission and the operation outcome |
| Application authorizes a request | A policy decision for that request, when logged | Whether the operation actually executed and what it returned |

## 2. Follow a normal request and the protocol limits

In a fictional custom audit service, the client reads a public status response at 10:00:00.150 UTC. At 10:00:00.200 the server requests a certificate for a later restricted request. At 10:00:00.230 it verifies the certificate for the fictional identity `client.example.test`. At 10:00:00.240 the application checks that identity against its read-only role. Correlate on the server's connection handle plus process lifetime, and join the restricted operation using the server's request ID. The earlier public response remains attributable to a connection without a verified client certificate at that time.

The capability has explicit protocol boundaries. RFC 9113 §9.2.3 prohibits an HTTP/2 server from sending a post-handshake `CertificateRequest`, even if the client offers PHA. An HTTP/2 client must treat such a message as a connection-level `PROTOCOL_ERROR`. RFC 9001 §4.4 similarly prohibits PHA in QUIC, with a `PROTOCOL_VIOLATION` connection error on receipt. This also matters when HTTP/3 runs over QUIC. Multiplexing complicates associating the certificate request with a specific application operation. Check negotiated ALPN and the transport before treating PHA as an available option. Both protocols can support client authentication during the initial TLS handshake when their deployment supports it. For other protocols that permit PHA, RFC 9846 allows it after a resumption PSK handshake with the offer present and restricts it with an external PSK unless another specification permits it.

## 3. Investigate incomplete or inconsistent authentication

- **Capture the serving endpoint's timeline.** Preserve initial TLS completion, version and ALPN, the PHA request and outcome, peer certificate fingerprint or mapped identity where available, policy version, and the corresponding application decision. Record UTC time, process lifetime, connection handle and request ID. Distinguish what the TLS library actually logged from what the operator inferred. Passive packet sizes and timing supply clues, while identifying encrypted PHA messages requires authorized decryption or endpoint telemetry.
- **Compare the right TLS leg.** With a TLS-terminating gateway, its client-facing TLS identity and its upstream TLS identity can differ. Verify the context that the application received and the authenticated path carrying it. A request-supplied identity string does not supply proof of certificate verification.
- **Check timing and policy together.** A bug that grants access once PHA is requested can permit a sensitive operation before client verification. On a disposable service, check valid identity, lack of capability, empty certificate list and untrusted issuer. Compare operation start time with successful certificate verification and policy outcomes. When a request proceeded too early, contain the affected route using its approved policy and review the observed operations.
- **Triage routine failures.** Check whether the client offered the extension, what protocol was negotiated, whether the I/O loop advanced, and whether the presented chain and certificate purpose match policy. A successful TLS connection can precede an absent or rejected client certificate. Reproduce with approved test identities and verify the final operation outcome after correcting the issue.

## 4. Offline lab · Five real TLS exchanges

Use Python 3.10+ linked to a TLS 1.3-capable OpenSSL, plus an OpenSSL CLI on `PATH`, on a machine you own or an approved training system. The script generates ephemeral keys and certificates in a temporary directory. It uses Python `ssl.MemoryBIO` to pass real TLS records between two local TLS objects in memory. No service ports are needed. Only the test contexts trust the temporary CA. The markers drive TLS reads and writes without implementing HTTP or protected operations.

<a href="{{ '/assets/labs/tls-post-handshake-auth.py' | relative_url }}" download>Download the Python lab</a>

```sh
python3 tls-post-handshake-auth.py
```

| Case | Outcome after the initial handshake |
| --- | --- |
| `trusted` | Server verifies the test client's certificate after I/O advances the exchange |
| `no-offer` | OpenSSL refuses to request PHA without the ClientHello capability |
| `required-empty` | A required client certificate is missing and the exchange fails |
| `optional-empty` | The exchange accepts an empty list and the client identity remains unverified |
| `untrusted` | The test certificate fails issuer trust verification |

Expect `5/5 cases passed`. To verify the capability check, change the offer flag in `trusted` from `True` to `False` in a copy and leave its expected output unchanged. Only that case should fail with `request-blocked`. Restore the input afterward. If certificate setup fails, confirm the OpenSSL CLI and permission to write temporary files. If results differ after the handshake, compare the TLS library version, capability flag, certificate configuration and I/O order. The cloud run used CPython 3.12.16 and OpenSSL 3.5.10. HTTP/2, HTTP/3 and QUIC behavior was reviewed in the standards.

## 5. Check your reasoning

- **Does the ClientHello extension mean the client was verified?** It indicates capability. Find the server's verification result for the same connection.
- **Can the call that requests PHA count as authentication success?** Wait for protocol I/O and peer verification. An accepted request begins the exchange.
- **Can a protected HTTP/2 route request PHA if the client offers the extension?** The HTTP/2 prohibition still applies. Confirm an application-appropriate authentication design.
- **Can the later client identity be used to attribute all earlier commands?** Use the identity state at each operation and corroborate using application evidence.

Finish when you can explain the initial handshake outcome, the certificate exchange result, the protocol boundary, and the specific application's access decision.

## Official references

Reviewed December 16, 2026. The RFCs define the protocol behavior. The product documents cover Python 3.12 and OpenSSL 3.5 respectively.

- Current TLS 1.3 specification, July 2026. [RFC 9846 §§4.3.6, 4.4.2, 4.7.2](https://www.rfc-editor.org/rfc/rfc9846.html#section-4.7.2) supersedes the [August 2018 RFC 8446](https://www.rfc-editor.org/info/rfc8446/).
- HTTP/2 restriction, June 2022. [RFC 9113 §9.2.3](https://www.rfc-editor.org/rfc/rfc9113.html#section-9.2.3)
- QUIC restriction, May 2021. [RFC 9001 §4.4](https://www.rfc-editor.org/rfc/rfc9001.html#section-4.4)
- API requirements and I/O. [Python ssl](https://docs.python.org/3.12/library/ssl.html#ssl.SSLSocket.verify_client_post_handshake) · [OpenSSL verification API](https://docs.openssl.org/3.5/man3/SSL_CTX_set_verify/)

[Next · TLS channel binding and application evidence]({{ '/wiki/tls-exporter-channel-binding-evidence/' | relative_url }}) · [Related · TLS ALPN evidence]({{ '/wiki/tls-alpn-evidence/' | relative_url }})
