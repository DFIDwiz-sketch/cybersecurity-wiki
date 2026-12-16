---
title: "X.509 Alternate Chains · Follow a Cross-Signed Certificate"
description: "Distinguish the certificates a TLS server sends from the path a client builds, with eleven offline OpenSSL checks."
category: network
tags: [PKI, Certificates, TLS, Cross-Signing, OpenSSL, Blue Team, DFIR]
level: Beginner
updated: "2026-12-17"
translation_url: /ko/wiki/x509-alternate-chain-evidence/
---

Two clients see the same service certificate. One accepts it and the other reports an unknown issuer. The clients may have different trust anchors or issuer candidates. Follow the actual inputs and validation decision before changing the server or a trust store. Start with [certificate validation]({{ '/wiki/certificate-validation/' | relative_url }}) for the basic checks.

## 1. One key can appear in two different certificates

A **leaf** identifies the service. An **intermediate CA** is authorized to issue certificates under stated constraints. A **trust anchor** is a public key and associated trust information supplied by the verifier's trusted configuration. Often it is installed as a self-signed root certificate. Its authority comes from that configuration. **Cross-signing** can provide another route by having a different CA sign a certificate for an existing CA identity and public key.

In this lab, Root Alpha and Root Beta each issue a separate certificate for the same intermediate subject and key. Cert A and Cert B have different issuers, serial numbers, signatures and certificate fingerprints. The service leaf was signed once with the intermediate private key. Its Authority Key Identifier uses the key identifier. Both intermediate certificates can verify that leaf's signature. Which full path is accepted still depends on the supplied candidates, trust and validation conditions.

| Item | Evidence it provides | What to check separately |
| --- | --- | --- |
| Server-sent certificate list | Which certificate bytes the selected endpoint sent | The actual path selected by the affected verifier |
| SHA-256 certificate fingerprint | Identity of one encoded certificate | Whether another certificate contains the same key |
| Public-key comparison or key identifier | Whether keys match, or which key an identifier points to | Issuer, validity and constraints of the candidate certificate |
| Configured trust anchor | A local basis for accepting a path, subject to policy | Whether the presented service name, purpose and time validate |

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/x509-alternate-chain-evidence-en.svg' | relative_url }}" width="360" height="442" alt="One service leaf leads to two certificates for the same intermediate key. Candidate A was issued by Root Alpha and candidate B by Root Beta. The client needs the appropriate candidate and configured trust.">
  <figcaption>Figure 1. The same leaf signature can participate in two paths. Candidate certificates and trust anchors are separate inputs.</figcaption>
</figure>

## 2. Follow the actual verification steps

1. Record target hostname, connection endpoint, time and the TLS terminator that answered. TLS 1.3 puts the sender's certificate first and normally follows it with issuer certificates. The trust anchor can be omitted because trust is distributed separately. In OpenSSL, `s_client -showcerts` displays what the server sent. It does not reconstruct the selected verifiable path.
2. **Path building** chooses possible issuers from the certificates available to that client, such as the server list and local stores. Some client implementations can use a cache or fetch issuer information. Record that capability and the actual source if it matters. **Path validation** checks signatures, CA authorization, time, constraints and applicable policy along the chosen path. Service identity and intended use need their own checks.
3. OpenSSL 3.5 documents a first suitable, time-valid issuer search and no general backtracking among equally matching issuer certificates. Trusted candidates are searched before untrusted candidates. In the lab, the Beta-only client sees an Alpha-issued intermediate first and fails. Reversing the candidate order lets it reach Beta. This observation is for OpenSSL 3.5.10 with these exact candidates. Other verifiers can build differently.
4. For a reproducible file test, OpenSSL `verify -show_chain` prints the path after successful verification. `-trusted` supplies the lab roots, and `-untrusted` supplies issuer candidates. The script passes `-purpose sslserver` and `-verify_hostname` for a TLS server name check. It does not open a connection or consult revocation status. Certificate file validation alone cannot prove that a live server has the private key.

## 3. Read a normal rollout and a divergent client result

A fictional platform migrates clients from Root Alpha to Root Beta. During the change window the service keeps the same leaf. Alpha-only clients validate when the server sends the Alpha-issued intermediate. Beta-only clients need a path to Beta, such as when the Beta-issued intermediate is available. If an endpoint sends only the Alpha-issued intermediate, the outage can be limited to newer clients. Adding Root Alpha to the bundle does not install it in the client's trust store.

A historical example provides context. Let's Encrypt announced production chain changes in 2021 and the end of its extended DST Root CA X3 cross-sign in September 2024. Read that as a documented migration case. For current names and chain availability, consult the CA's current documentation and the endpoint's actual response.

## 4. Gather what the affected client used

| Observation | Compare | Investigative decision |
| --- | --- | --- |
| Same leaf, divergent results | Exact server bundle fingerprints, verifier and version, trust store and cached issuers, captured at a known time | Isolate candidate availability, path policy or platform trust differences |
| Same intermediate name, differing fingerprints | Issuer, serial, public key, SKI/AKI if present, validity, Basic Constraints and Key Usage | Identify which intermediate was used and under which parent |
| Candidate path leads to a different root than expected | Approved root inventory, trust-store changes, endpoint identity and distribution history | Verify whether it is the approved alternate path or an unauthorized trust change |
| Valid chain but service check fails | Intended hostname, SAN, purpose and the verifier's policy | Check endpoint naming or intended use separately from issuer discovery |

A mismatched issuer or unexpected root can reflect a rollout, an endpoint misconfiguration or a trust-store change. Preserve exact certificate bytes and the client error, time, version and trust configuration. Compare with the approved change ticket and serving bundle at each relevant TLS terminator. If an unauthorized trust anchor is suspected, retain the policy and deployment history, review how widely it was distributed, and coordinate containment with the platform owners. A familiar CA name or matching leaf fingerprint alone does not establish which path was used or whether there was malicious interception. See [certificate renewal evidence]({{ '/wiki/certificate-renewal-evidence/' | relative_url }}) to compare the staged bundle and the live endpoint.

## 5. Run an approved offline exercise

Download [the Python alternate-chain exercise]({{ '/assets/labs/x509-alternate-chain-evidence.py' | relative_url }}). Use Python 3.9 or later and OpenSSL 3.x on PATH with P-256 support. The script creates two disposable roots, a single intermediate key certified twice, and one leaf in a temporary folder. All operations use disposable files. It does not modify system trust or connect to a host.

```sh
python3 x509-alternate-chain-evidence.py
```

| Checks | Expected result |
| --- | --- |
| Identity comparison and known-good paths | Same intermediate public key with different certificate fingerprints. The same leaf validates through Alpha or Beta with the matching candidate and trust |
| Missing, mismatched or self-signed candidate | A missing or wrong intermediate fails. Sending Alpha's root as an untrusted candidate does not authorize it |
| Dual trust and candidate order | A Beta path can validate with both roots trusted. In the Beta-only test, Alpha first fails and Beta first succeeds on the tested OpenSSL version |
| Name and time | A correct path fails for a mismatched name or an evaluation time before issuance |

Expected last line `11/11 checks matched.` Executed with Python 3.12.16 and OpenSSL 3.5.10. If signing fails, check whether OpenSSL's provider supports the requested curve and whether your temporary directory is writable. If a path or message differs, record the version and exact output before comparing with the controls. This lab checks OpenSSL file verification on disposable certificates. It does not test other clients, live TLS or revocation.

## 6. Check your reasoning

1. **The leaf fingerprint matches. Do clients necessarily trust the same root?** Verify the client-selected path and trust configuration. The leaf can be reused across paths.
2. **Two intermediate certificates have the same public key. Are they interchangeable for a client?** Their issuers and policy or validity can differ. Check the entire path to a trusted anchor.
3. **Can the server send a root to make a client trust it?** It can send certificate bytes. Trust still requires a locally accepted anchor or applicable trust policy.
4. **Does reordering always fix a cross-signing incident?** It helped the documented OpenSSL case. Diagnose affected client versions and candidates first, then verify the approved rollout.

Complete the chapter when you can reproduce the eleven checks and explain which input differs between an accepting and a rejecting verifier. Continue with [X.509 path length evidence]({{ '/wiki/x509-path-length-evidence/' | relative_url }}).

## Official references

Reviewed 2026-12-17.

- [RFC 4158](https://www.rfc-editor.org/rfc/rfc4158.html) · September 2005, certification path building and cross-certificates. [RFC 5280, section 6](https://www.rfc-editor.org/rfc/rfc5280.html#section-6) · May 2008, path validation inputs and trust anchors.
- [RFC 8446, section 4.4.2](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.4.2) · August 2018. TLS 1.3 Certificate message and ordering.
- [OpenSSL 3.5 verification options](https://docs.openssl.org/3.5/man1/openssl-verification-options/), [verify](https://docs.openssl.org/3.5/man1/openssl-verify/) and [s_client](https://docs.openssl.org/3.5/man1/openssl-s_client/) · OpenSSL 3.5 manuals reviewed December 2026. The offline lab used 3.5.10.
- [Let's Encrypt production chain changes](https://community.letsencrypt.org/t/production-chain-changes/150739) · Historical 2021 announcement and September 2024 milestone. [Current chains of trust](https://letsencrypt.org/certificates/) · Reviewed December 2026.
