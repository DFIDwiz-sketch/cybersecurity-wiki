---
title: "TLS Delegated Credentials · Verify the Certificate and the Edge Key"
description: "Follow RFC 9345 from the certificate chain to the short-lived handshake key and interpret twelve offline evidence cases."
category: network
tags: [TLS, Cryptography, PKI, Certificates, Blue Team, DFIR]
level: Beginner
updated: "2026-12-08"
translation_url: /ko/wiki/tls-delegated-credential-evidence/
---

**Learning path** · [TLS handshake evidence]({{ '/wiki/tls-handshake-evidence/' | relative_url }}) → delegated credentials → [Certificate renewal evidence]({{ '/wiki/certificate-renewal-evidence/' | relative_url }}).

A CDN edge presents the expected certificate chain, but the handshake is signed by a different key. In TLS 1.3 this can be expected when an endpoint uses a **delegated credential (DC)**. A DC is a short-lived, signed authorization for another public key to authenticate within the scope of an end-entity certificate. The certificate holder can keep the longer-lived certificate key in a controlled signing environment while the edge uses the short-lived key.

## Three signatures, three roles

| Element | Verification key | What the check supports |
|---|---|---|
| End-entity certificate signature | Issuer CA public key | A certificate in a trusted chain binds a public key to an identity under the certificate policy. Verify the chain and expected peer identity. |
| Delegated credential signature | Public key from the end-entity certificate | The certificate key authorized this delegated key, algorithm and expiry. Check the certificate’s delegation permission and DC time bounds. |
| TLS `CertificateVerify` | Delegated public key when a DC is used | The peer used the matching private key to sign the handshake transcript. It is a separate signature from the DC signature. |

<figure>
  <img src="{{ '/assets/diagrams/tls-delegated-credential-en.svg' | relative_url }}" alt="The issuer signs the leaf certificate. The leaf key signs the short-lived delegated credential. The delegated key signs the TLS handshake transcript. The verifier checks each signature and time scope separately.">
  <figcaption>Each signature answers a different question. The client still verifies the certificate chain and expected service identity.</figcaption>
</figure>

1. In RFC 9345 server authentication, a willing client advertises `delegated_credential` (extension 34) and compatible signature schemes in ClientHello. The offer does not establish use. A server that has an appropriate credential may include it with the end-entity certificate in TLS 1.3 and use the delegated private key for `CertificateVerify`. A client receiving a DC without offering support aborts as specified. A compatible server may choose the certificate-only path.
2. The peer validates the ordinary certificate chain and expected identity. The leaf certificate must include non-critical `DelegationUsage` and the `digitalSignature` key usage.
3. Compute expiry as the leaf certificate’s `notBefore` plus the DC’s `valid_time` in seconds. The receiving peer’s current time must not exceed the DC expiry. The expiry must be **strictly before** the leaf expiry and, in the default profile, no more than **seven days ahead of the receiving peer’s current time**. An application profile can set an alternative maximum. A stored `valid_time` of 22 days does not imply a 22-day remaining lifetime, because the number is relative to the certificate’s start.
4. Check the advertised signature schemes and that the DC’s `dc_cert_verify_algorithm` matches the handshake scheme. Verify the DC signature with the leaf public key and verify `CertificateVerify` with the delegated public key. An invalid DC is a handshake failure under RFC 9345. Record declines and failures separately from an ordinary no-DC handshake.

**Example.** A fictional leaf starts on December 1 at 00:00 UTC and expires on December 31 at 00:00 UTC. A DC field of 22 days sets expiry at December 23 at 00:00 UTC. A check on December 21 at 00:00 UTC sees two days remaining. With chain, identity, advertised schemes and signatures verified, this fits the default timing profile. If the client clock reads December 24, the same DC looks expired. A clock that is too far behind can also make the remaining life exceed the allowed maximum.

## Collect, detect and respond

- **Collect connection context.** Keep the endpoint, capture point, SNI if available, TLS version, whether the handshake was resumed, the expected service identity, leaf fingerprint and validity bounds, and UTC clock evidence from the validating peer. From authorized endpoint telemetry, preserve whether a DC was offered, used, or rejected, the relevant signature schemes, DC expiry and validation reason. Map log fields to the installed implementation. TLS 1.3 encrypts the Certificate and CertificateVerify messages. A passive capture can sometimes observe an offer, but usually cannot establish DC use or its validity from public headers alone.
- **Check deployment boundaries.** Group handshake failures by edge, leaf fingerprint and client cohort. Compare rollout time, clock skew, certificate renewal, supported algorithms and DC inventory. Review short-lived key activity outside its approved edge or rotation window. Evidence of a key change, expired credential or failure on a single node also occurs during ordinary rollout errors, and does not identify an attacker.
- **Contain according to the affected key.** If a delegated private key is exposed, a holder can use it within the credential’s scope and validity if other checks pass. Preserve issuance and key inventory records and remove the affected key and credential from serving nodes. Rotation stops serving it locally but does not independently revoke copies. RFC 9345 defines no separate early revocation mechanism for a DC. Review parent-certificate revocation and replacement with PKI owners where required, and check the deployment’s session-resumption behavior. A leaf-key exposure has a wider scope because that key can authorize other DCs.

## Offline lab · review the default timing profile

Download [check-delegation.py]({{ '/assets/labs/tls-delegated-credential-evidence/check-delegation.py' | relative_url }}){: download="check-delegation.py"} into an authorized training directory. Run with Python 3.8+. The script uses synthetic UTC-relative seconds and assumed validation results. It generates no credentials, contacts no hosts, and does not validate TLS, certificate bytes or cryptographic signatures.

```sh
python3 check-delegation.py
```

| Cases | Expected result |
|---|---|
| normal / exactly-seven-days | Modeled checks pass, including the maximum remaining lifetime boundary. |
| one-second-over / expired / same-as-certificate-expiry | Distinguish excessive remaining validity, expiration, and violation of the leaf-bound rule. |
| unsupported-peer / certificate-only-path | Distinguish unsolicited DC presentation from no observed delegation. |
| wrong-name-or-chain / extension-absent / scheme-mismatch | Distinguish ordinary certificate checks, delegation permission, and algorithm mismatch. |
| bad-delegation-signature / bad-handshake-signature | Identify which reported signature check failed. |

If the command fails, check the filename and Python version. The script exits nonzero if a case’s output differs from its expected result. **Validation scope** · Twelve cases ran on cloud Linux with Python 3.12. TLS deployments, certificate-chain validation and signature verification were reviewed through official specifications and were outside the executed lab.

## Knowledge check and completion

1. **The ClientHello advertises extension 34. Was a DC used?** The client offered support. Verify the handshake path in endpoint telemetry or an authorized decrypted capture.
2. **Why does equal DC and leaf expiry fail?** RFC 9345 requires DC expiry to precede leaf expiry, even when the remaining time is below seven days.
3. **What evidence distinguishes a bad DC signature from a bad handshake signature?** The former is checked with the leaf key, the latter with the delegated key. Preserve the endpoint’s stage-specific result.

Finish when you can label all three verification keys, compute the expiry for the example, and explain all twelve fixture outcomes.

## Official references

Reviewed December 8, 2026. The July 2023 standards-track RFC is the basis for the default profile. The provider article describes an earlier design and deployment context; it does not establish current product support.

- [RFC 9345, sections 4–7](https://www.rfc-editor.org/rfc/rfc9345.html)
- [TLS 1.3 handshake authentication, RFC 8446 section 4.4](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.4)
- [Cloudflare engineering background on delegated credentials, 2019](https://blog.cloudflare.com/keyless-delegation/)
