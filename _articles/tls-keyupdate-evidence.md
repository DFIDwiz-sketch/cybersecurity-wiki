---
title: "TLS 1.3 KeyUpdate · Follow Traffic Keys on the Same Connection"
description: "Distinguish an in-connection traffic key update from a new handshake and observe one-way and bilateral updates with OpenSSL."
category: network
tags: [TLS, Cryptography, OpenSSL, Network Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-08"
translation_url: /ko/wiki/tls-keyupdate-evidence/
---

**Learning path** · [TLS handshake evidence]({{ '/wiki/tls-handshake-evidence/' | relative_url }}) → KeyUpdate → [TLS 1.3 resumption and 0-RTT]({{ '/wiki/tls-resumption-evidence/' | relative_url }}).

## 1. Traffic keys and identity keys serve different purposes

A long-lived connection keeps carrying application data after an endpoint reports a key change. Did the client reconnect? Did a certificate change? In TLS 1.3, a **KeyUpdate** normally changes the symmetric protection of records in an existing connection. It is a handshake message sent after the sender's `Finished`, while application traffic keys are in use. It does not begin another handshake.

A **traffic secret** is an input to derive a traffic key and an initialization vector (**IV**, a value used to construct the per-record nonce). TLS maintains independent client-to-server and server-to-client application traffic secrets. Updating one direction advances its secret with the TLS key schedule, derives a new key and IV, and resets the record sequence number for that key. There is no new asymmetric key exchange during KeyUpdate. An endpoint's certificate identity and the agreed application protocol do not change just because its traffic keys advance.

Key usage limits matter on high-volume connections. A TLS implementation can update keys to protect more records without reconnecting. The standard discusses cipher-dependent usage limits. The timing and thresholds you observe also depend on the implementation and configuration.

<figure>
  <img src="{{ '/assets/diagrams/tls-keyupdate-evidence-en.svg' | relative_url }}" alt="After Finished, the sender sends KeyUpdate with its current write key and then switches to its new write key. The receiver updates its matching read key. If requested, the receiver sends its own KeyUpdate using its current write key before its next application data record.">
  <figcaption>Each arrow refers to a separate sending direction. The update message itself uses the old key for that direction.</figcaption>
</figure>

## 2. Read the message sequence

1. **The sender announces a change.** It sends `KeyUpdate` under the current write key. After sending the message, it uses its next-generation key for subsequent records.
2. **The receiver processes the announcement.** It reads the update under the prior read key and advances its read key for that sending direction.
3. **The reverse direction is separate.** With `request_update=0` (`update_not_requested`), this message does not ask the peer to change its own write direction. With `request_update=1` (`update_requested`), the peer sends its own update with value 0 before its next Application Data record, subject to the standard's epoch limit. This timing matters when the peer is idle. The sender must wait for a peer KeyUpdate before making another request with value 1.

| Event | Where it occurs | What to look for |
|---|---|---|
| TLS 1.3 KeyUpdate | Existing TLS connection | Encrypted handshake type 24 when decoded. Compare direction and `request_update`, then check post-update application traffic. |
| TLS 1.3 session resumption | New TLS handshake | A new ClientHello and confirmed selection of a pre-shared key (PSK). A prior session ticket by itself does not show successful resumption. |
| Certificate renewal or rotation | Certificate lifecycle and subsequent handshakes | Certificate serial, fingerprint and chain from the correct terminating hop. An installed renewal is not proof that an established session was replaced. |
| TLS 1.2 renegotiation | Another handshake within an existing TLS 1.2 connection, where supported | Confirm the negotiated version and an additional handshake. TLS 1.3 does not use renegotiation. |
| QUIC key update | QUIC packet protection | QUIC uses the Key Phase mechanism under RFC 9001 §6. QUIC endpoints do not send this TLS handshake message. |

**Illustrative normal example.** A client sends an update request with value 1 on an already established TLS connection. Its next request uses its new sending keys. The server reads the request, and its own update with value 0 precedes the next server application record. Application IDs before and after the update refer to the same TLS leg. In a one-way update with value 0, the server can keep its current write key and still successfully read under the client's new key.

## 3. Collect evidence and investigate anomalies

1. **Pick the TLS leg.** Identify the process terminating TLS, negotiated version, role, local and remote endpoints, connection identifier and UTC interval. A load balancer that terminates and re-encrypts creates separate TLS connections. An update on one leg does not establish an update on the other. Reused TCP tuples across time and HTTP request IDs alone are insufficient to establish connection identity.
2. **Know what the capture can show.** In a passive capture without session secrets, encrypted TLS 1.3 records do not reveal the inner handshake message type. Timing, record sizes and TCP segment counts cannot prove a KeyUpdate or count messages reliably. For approved sessions, use an endpoint TLS message trace, or protected capture and decryption with authorized session secrets and complete record reassembly. Keep those secrets out of shared reports and retain them only under the evidence policy. Prefer metadata such as direction and message type when plaintext is unnecessary.
3. **Check baseline and impact.** Compare update rates per connection with traffic volume, library upgrades and configuration changes. Investigate bursts or teardown near updates using endpoint alerts, TCP connection boundaries and application outcomes. A malformed sequence can cause a protocol failure. A spike in updates can also reflect legitimate key-use limits or a changed implementation. An update alone establishes neither compromise nor intent.
4. **Respond based on the evidence.** If the application stalls, reproduce the expected one-way and requested response behavior in an approved lab and compare both endpoints' logs. If traffic secret exposure is confirmed, KeyUpdate alone does not recover future confidentiality on that traffic-secret chain. Derive new secrets on a fresh connection with independent asymmetric key exchange as part of the incident response, and handle any compromised endpoint or credentials separately.

For a **decrypted, reassembled** TLS-over-TCP capture in Wireshark with matching authorized secrets, isolate the correct TCP stream and use the display filters below separately. These are display filters, not capture filters. A blank result can reflect undecrypted or missing records. Always inspect direction and subsequent application evidence.

```text
tls.handshake.type == 24
tls.handshake.key_update.request_update == 1
```

## 4. Offline lab · Three real TLS connections in memory

Download [observe-keyupdate.c]({{ '/assets/labs/tls-keyupdate-evidence/observe-keyupdate.c' | relative_url }}){: download="observe-keyupdate.c"}. Use an approved Linux shell with a C compiler, `pkg-config`, and OpenSSL 3.x command-line tools and development headers. The program exchanges real TLS records via an OpenSSL memory BIO pair, with no sockets or network requests. It uses a short-lived local certificate for `localhost`, verifies it on the client and leaves system trust untouched. The message callback observes the client side only. Messages are decoded by OpenSSL and the lab prints no secret or application payload.

Run the commands in one shell from the download directory. Keep the test key and certificate in the temporary directory and remove it when finished.

```sh
(
  lab_dir=$(mktemp -d) || exit 1
  trap 'rm -rf -- "$lab_dir"' EXIT
  openssl req -x509 -newkey rsa:2048 -noenc -days 1 \
    -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost' \
    -keyout "$lab_dir/local-key.pem" -out "$lab_dir/local-cert.pem" &&
  cc -std=c11 -Wall -Wextra -o "$lab_dir/observe-keyupdate" observe-keyupdate.c \
    $(pkg-config --cflags --libs openssl) &&
  "$lab_dir/observe-keyupdate" "$lab_dir/local-cert.pem" "$lab_dir/local-key.pem"
)
```

| Trial | Expected client observation |
|---|---|
| Control | One ClientHello and zero updates. |
| Change my sending keys | One ClientHello and a sent KeyUpdate with value 0. No reply update is requested. |
| Change sending keys and request a peer update | One ClientHello, a sent update with value 1 and a received update with value 0. |

Each trial verifies application bytes in both directions before and after the update point. Expect three `PASS` lines and exit status 0. If compilation fails, check compiler, `pkg-config` and OpenSSL headers. A certificate failure calls for checking the generated paths, hostname and validity window. With a deliberately nonexistent certificate path, the program should fail setup and exit nonzero. The three trials and missing-certificate control ran on cloud Linux with OpenSSL 3.5.9. Wireshark filters were reviewed against its field reference. The lab does not produce a PCAP or exercise a live proxy.

## 5. Check your understanding

1. **Does receiving KeyUpdate with value 0 immediately change the receiver's write key?** It changes the receiver's read key for the sender's direction. The receiver can advance its own write key independently.
2. **You see value 1 but no reply before your capture ends. What can you report?** Report the request and where observation ended. Check for subsequent peer Application Data on the same leg and whether it was decoded.
3. **Can a passive packet-size change distinguish KeyUpdate from resumption?** No. Use a decoded message or an endpoint trace for the update, or new handshake and PSK selection evidence for resumption.

Complete the lab when you can explain the one-way and requested response traces and document the connection, direction, flag, continued data transfer and visibility limits.

## Official references

Reviewed **2026-12-08**. RFC 9846 (July 2026) supersedes the original TLS 1.3 specification, RFC 8446 (August 2018). This chapter cites the current section numbering.

- IETF, July 2026. [RFC 9846 §4.7.3](https://datatracker.ietf.org/doc/html/rfc9846#section-4.7.3) · [§7.2 traffic secret updates](https://datatracker.ietf.org/doc/html/rfc9846#section-7.2) · [§5.5 usage limits](https://datatracker.ietf.org/doc/html/rfc9846#section-5.5)
- IETF, May 2021. [RFC 9001 §6 QUIC key updates](https://www.rfc-editor.org/rfc/rfc9001.html#section-6)
- OpenSSL 3.5 documentation. [SSL_key_update](https://docs.openssl.org/3.5/man3/SSL_key_update/) · [Memory BIO pair](https://docs.openssl.org/3.5/man3/BIO_s_bio/) · [Message callback](https://docs.openssl.org/3.5/man3/SSL_CTX_set_msg_callback/)
- Wireshark documentation as reviewed. [TLS display filter reference](https://www.wireshark.org/docs/dfref/t/tls.html) · [TLS decryption](https://wiki.wireshark.org/TLS)

Continue with [TLS 1.3 closure and HTTP message completion]({{ '/wiki/tls-close-notify-evidence/' | relative_url }}) to distinguish TCP FIN, the TLS shutdown alert and the HTTP body boundary.
