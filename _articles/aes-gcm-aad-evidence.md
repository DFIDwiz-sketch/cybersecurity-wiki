---
title: "AES-GCM Evidence · Verify Nonces, AAD and Authentication Tags"
description: "Learn what authenticated encryption accepts or rejects, reproduce eight offline checks, and distinguish a cryptographic failure from its cause."
category: network
tags: [Cryptography, AES, AEAD, TLS, Blue Team]
level: Beginner
updated: "2026-12-16"
translation_url: /ko/wiki/aes-gcm-aad-evidence/
---

After a service upgrade, readers start reporting that stored messages fail authentication. Does that show the ciphertext was modified? First identify what the reader supplied to the decrypt operation. A wrong key version, a changed metadata encoding or truncated data can produce the same authentication failure.

## 1. What AES-GCM protects

**Authenticated encryption with associated data (AEAD)** combines encryption with integrity checking. The sender uses a secret symmetric key to turn plaintext into ciphertext and produces an authentication tag. The receiver uses the same key, nonce and exact associated data to authenticate the record and recover the plaintext. In **AES-GCM**, AES is the block cipher, and GCM defines how encryption and authentication are combined. This chapter uses AES-256-GCM with a 12-byte nonce and a 16-byte tag.

| Component | Role | Handling |
| --- | --- | --- |
| Key | Secret input shared by authorized encryptors and decryptors | Protect it and keep an identifier for the exact key version |
| Nonce, also called IV in GCM | Per-encryption input used with the key | Preserve it for decryption and enforce uniqueness under the same key |
| Ciphertext | Encrypted representation of the plaintext | Keep the original bytes and maintain framing |
| AAD | Metadata bytes authenticated with the ciphertext | Recreate exactly for verification. AEAD does not encrypt AAD |
| Tag | Authentication value checked during decryption | Preserve the full tag required by the protocol. Release plaintext only after verification |

AAD can contain nonsecret metadata that needs integrity protection, for example the record format version and type. The receiver may need to use metadata tentatively to select a decoder or key. Treat it as unverified until the tag is checked, and still apply authorization after successful authentication. An AEAD tag proves acceptance under a key and the supplied inputs. It does not identify an individual signer or confer permission on a caller. Distinguish this from the trust in a verification key described in [public keys and digital signatures]({{ '/wiki/public-key-cryptography/' | relative_url }}).

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/aes-gcm-aad-evidence-en.svg' | relative_url }}" alt="The sender encrypts plaintext and authenticates the AAD. The receiver checks the tag using the same key, nonce and AAD, releasing plaintext only when verification succeeds.">
  <figcaption>The tag check covers the associated data and encrypted record in the specified context. Input rejection can happen at framing or at authentication.</figcaption>
</figure>

## 2. Follow a normal record and a failure

In a fictional record format, a writer authenticates the UTF-8 bytes of `format=1|kind=receipt` as AAD. It allocates a fresh nonce under the current key and stores the nonce, ciphertext and tag in the documented order. It records the key version with the envelope. A receiver reads that exact envelope, obtains the allowed key version, reconstructs the same AAD bytes and releases the receipt only when verification succeeds.

During an upgrade, a reader changes the format marker to `format=2` when reconstructing AAD for an old record. The ciphertext can be unchanged and the tag still fails authentication. An altered tag, wrong key, wrong nonce or corrupted ciphertext can also cause failure. Compare the recorded format and key version with a known-good record from the same writer. Authentication succeeds only for an accepted cryptographic combination. It does not prove the record is fresh: a valid record can be replayed unless the surrounding protocol or application checks freshness, ordering or duplicates.

TLS 1.3 uses AEAD at a different boundary. Handshake and key schedule produce directional traffic keys. The record layer uses an IV combined with the per-direction record sequence number for the nonce and authenticates the TLSCiphertext header as AAD. A passive packet trace alone generally cannot check record tags without the relevant traffic keys and record state. Use [TLS cipher suite evidence]({{ '/wiki/tls-cipher-suite-evidence/' | relative_url }}) to separate negotiation from protected application records.

## 3. Understand nonce and framing risks

A nonce must not be reused for separate encryptions under the same AES-GCM key. Reuse can compromise confidentiality and authentication. A valid tag on one record does not establish that the writer used unique nonces. In production, use a vetted construction and follow its per-key limits. Check how it behaves across replicas, process restarts, restored state, and key rotations. A repeated observation of the same envelope can be a retransmission, duplicate collection or replay. Confirm separate encryption operations and the same actual key version before diagnosing nonce reuse. Identical nonce bytes on two different keys do not establish reuse under one key.

Framing errors happen before the cryptographic decision. For example, the lab enforces a 16-byte tag and rejects a truncated tag as malformed. An equal-length but wrong tag reaches authentication and is rejected there. Treat both failures as reasons to withhold plaintext. Avoid exposing detailed failure differences to untrusted clients; keep appropriately scoped diagnostics internally.

## 4. Collect, triage and respond

1. **Record the context of the failure.** Collect the algorithm, key identifier and version, format and AAD schema versions, producer and reader builds, failure stage, trace ID and UTC time. Note whether the cause was a parse rejection, key lookup failure or tag verification failure. Do not record keys, decrypted content or sensitive AAD. Preserve approved original envelopes and telemetry under evidence controls.
2. **Compare an expected and failing record.** Reproduce in an authorized isolated environment using generated test data or an approved handling procedure. Check lengths, byte encoding, field order, key routing, nonce serialization and whether AAD was reconstructed using the writer's schema. Change one component at a time. A successful reproduction that ties the failure to an upgrade is stronger evidence than the exception text alone.
3. **Look for reuse by encryption operation.** Where justified, correlate a scoped nonsecret nonce identifier within one algorithm and key version, together with producer identity and distinct encryption operation IDs. Exclude duplicate observations of a single stored envelope before escalating. Compare the nonce allocator with deployment, restart and restore history. Distinct encryption operations reusing the same key and nonce warrant urgent review.
4. **Contain and validate.** For a confirmed allocator problem, stop further affected encryption through the approved workflow and coordinate key retirement and impact assessment with the key owner. Preserve old versions needed for authorized recovery as policy allows. Verify the fix with isolated positive and negative cases before returning writers to service. Key rotation can address future encryption; investigate existing records with the affected key separately.

## 5. Offline lab · eight acceptance and rejection checks

<a href="{{ '/assets/labs/aes-gcm-aad-review.mjs' | relative_url }}" download>Download the Node.js AES-GCM lab</a>

Use Node.js 24 in an approved scratch workspace. The script uses only `node:crypto` and standard assertions. It generates an ephemeral key and nonce, uses a fictional receipt, opens no sockets and writes no files. It releases plaintext from the routine only after `decipher.final()` succeeds. The lab does not implement nonce allocation for a distributed service.

```sh
node aes-gcm-aad-review.mjs
```

Expect **eight PASS lines**. The checks cover a successful round trip, different AAD bytes, ciphertext mutation, tag mutation, wrong nonce, wrong key, truncated tag, and an empty plaintext associated with nonempty AAD. If a case fails, check the local Node version, exact AAD bytes, configured tag length and whether decryption output was kept private until verification finished. AES-GCM ran locally in the cloud lab. The TLS record example and operational triage were reviewed from documentation; no live service or TLS session was tested for this chapter.

## 6. Check your reasoning

- **The ciphertext is unchanged but the AAD changes order. Can authentication fail?** Yes. AAD is verified as bytes, so a different serialization can alter the authenticated input.
- **A reader reports authentication failure. Can you conclude that someone changed the ciphertext?** The reader rejected the given inputs. Compare the key version, nonce, AAD, tag and bytes with evidence from the producer before attributing the cause.
- **A log pipeline reports the same nonce twice. What additional facts do you need?** The actual key version and evidence of two distinct encryptions, rather than two observations of one envelope. Check the producer and collection path.

You are done when you can explain what each component protects, reproduce the eight checks, and separate tag verification, freshness and authorization in your findings.

## Official sources

Reviewed 2026-12-16. The lab uses the 16-byte tag and 12-byte nonce throughout. The NIST revision notice linked below is a pre-draft consultation, distinct from the final publication.

- [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final), final, November 2007, describes GCM and GMAC. [Rev. 1 second preliminary draft](https://csrc.nist.gov/pubs/sp/800/38/d/r1/2prd), June 2026, describes proposed changes.
- [RFC 5116](https://www.rfc-editor.org/rfc/rfc5116.html), January 2008, defines the AEAD interface and explains the consequences of AES-GCM nonce reuse.
- [RFC 8446 §§5.2–5.3](https://www.rfc-editor.org/rfc/rfc8446.html#section-5.2), August 2018, defines TLS 1.3 record protection and nonce derivation.
- [Node.js 24 Crypto API](https://nodejs.org/docs/latest-v24.x/api/crypto.html), maintained release-line documentation, describes `setAAD`, `setAuthTag` and `final`.
