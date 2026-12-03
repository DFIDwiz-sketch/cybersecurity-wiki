---
title: "HTTP Message Signatures · Verify Coverage, Content and Freshness"
description: "Read RFC 9421 signature evidence across a proxy and run nine local Ed25519 controls for target, content and freshness."
category: network
tags: [HTTP, HTTP Message Signatures, Cryptography, Ed25519, Blue Team, DFIR]
level: Intermediate
updated: "2026-12-03"
translation_url: /ko/wiki/http-message-signature-evidence/
---

An API gateway reports a valid signature. Before accepting the request, ask which method and target were signed, whether the received content matches the signed digest, and whether this signer is allowed to perform the operation now. RFC 9421 gives applications a common way to sign selected HTTP components. The application's verification profile defines what must be covered and how those checks lead to an authorization decision.

## 1. Separate the transport, digest and message signature

| Mechanism | What you verify | What else you need |
| --- | --- | --- |
| TLS | Protected transport between the TLS peers, with authentication according to their configuration | If TLS terminates at a gateway, identify who sees or rewrites the message after that point. |
| `Content-Digest` | A digest matches the received HTTP content bytes | A trusted binding to that digest and its algorithm. The field alone does not identify the sender. |
| RFC 9421 digital signature | The selected canonical HTTP components and signature parameters validate with a trusted public key | The coverage profile, content verification, freshness, request authorization and service outcome. |

A **covered component** is an HTTP field or a value derived from a message, such as method or authority. **Authority** names the target host and, where relevant under the RFC rules, its port. The **signature base** is the ordered, canonical byte string built from the selected values and the corresponding parameters. **Canonicalization** is the conversion specified by the standard. It is not an instruction to sort query parameters or to reserialize a JSON body. A digital signature uses the signer's private key and is checked with the trusted public key. RFC 9421 also supports shared-key MACs. See [public-key cryptography]({{ '/wiki/public-key-cryptography/' | relative_url }}) and [webhook HMAC evidence]({{ '/wiki/webhook-hmac-evidence/' | relative_url }}) for those trust models.

## 2. Follow a normal signed request

In this fictional API, a reporting service sends `POST https://reports.example.test/v1/reports?view=summary` with the bytes of `{"name":"daily"}`. The profile requires method, scheme, authority, path, query, content type and content digest. This is an example policy. Different applications can require different components.

1. The sender hashes the HTTP content bytes with SHA-256. It represents the binary digest as a Structured Field byte sequence in `Content-Digest`, for example the shape `sha-256=:...:`. See [HTTP digest evidence]({{ '/wiki/http-digest-evidence/' | relative_url }}) for byte scope, encodings and transfer framing.
2. The sender constructs `Signature-Input`, a dictionary whose selected label carries the ordered component list and metadata such as `created`, `expires`, `nonce` and `keyid`. The signature base contains one line per component and a final `"@signature-params"` line built from the same list and parameters. A matching label in the `Signature` dictionary carries the resulting signature bytes.
3. The receiver selects a signature that satisfies its application profile and resolves `keyid` through trusted configuration scoped to the signer and application. It checks the algorithm and coverage and reconstructs the base using the required context. In this profile it also recomputes the body digest, checks the time window and checks a receiver-tracked nonce. Once those checks pass, the application still evaluates the signer's permission for this action.

<figure>
  <img src="{{ '/assets/diagrams/http-message-signature-en.svg' | relative_url }}" alt="The sender derives the content digest and builds a signature base from covered fields. The receiver verifies the signature base with a trusted key and separately rehashes the received content before checking freshness and permissions.">
  <figcaption>The signature authenticates the covered digest field. Recomputing the digest connects that field to the received content.</figcaption>
</figure>

The label pairs two dictionary entries. A label such as `lab` is not an identity. A `keyid` is a lookup hint and does not establish trust on its own. A nonce is a value used to recognize repeat use under an application-defined scope. A timestamp or nonce carried in a valid signature helps only when the receiver enforces the policy around it. A receipt or successful HTTP response can indicate acceptance, while a later operation requires its own audit evidence.

## 3. Diagnose differences across a proxy

| Observation | First explanation to evaluate | Corroborating evidence |
| --- | --- | --- |
| Signature base differs at the backend | The proxy changed a covered route, authority or header, or the two components use different context | Edge and backend route/config versions, required coverage profile, approved provenance of external target metadata |
| Signature verifies but recomputed digest differs | The signed digest field remained in place while the content changed or the verifier hashed the wrong bytes | Content coding and byte scope at both observation points, and evidence of a transform |
| Signature and digest pass, but request is rejected | The application enforced freshness, nonce reuse, key status or authorization | Clock and window, replay store, trusted key registry and authorization logs |
| An unsigned field changed and the signature still verifies | That field sits outside the coverage | Check whether the application uses it for a security-sensitive decision. Require coverage or remove that dependency. |

A reverse proxy that rewrites an external path to an internal route can cause a legitimate signature failure if the backend reconstructs the base from the rewritten path. Verify at a boundary with the original components, or agree on a trusted way for the backend to recover them. Client-supplied forwarding headers need a clear trust policy. A public key, an allowed algorithm and a valid signature still leave a gap if an authorization-sensitive component is outside the required coverage. A genuine signed request can also arrive again. Enforce freshness and measure duplication independently of business idempotency.

For blue-team collection, keep the verifier version, coverage profile, key identifier and trust decision, reason class per check, UTC event time, request or operation ID and originating hop. Use approved, minimized evidence captures when you need to compare canonical components across gateways. Exclude live authorization credentials, private keys and sensitive message content from routine logs. Compare rejection rates by route, gateway or deployment revision. An unfamiliar key identifier may reflect a staged rotation. A burst of digest errors may reflect a new transform. Corroborate with the deployment timeline and trusted key inventory before attributing cause. If an authenticated request seems unauthorized, check the resource decision and operation audit. Where key misuse is supported by evidence, coordinate key revocation or rotation and verify affected trust mappings.

## 4. Run nine local checks

Download [http_message_signature_lab.py]({{ '/assets/labs/http_message_signature_lab.py' | relative_url }}). Run on a system you own or are authorized to use, with Python 3 and OpenSSL 3.x supporting Ed25519 and `pkeyutl`. It generates a fresh private key in a temporary directory, signs one synthetic message, verifies with the public key, and removes the temporary files. No HTTP requests or external endpoints are used.

```sh
python3 http_message_signature_lab.py
```

| Control | Expected result |
| --- | --- |
| Original message | Signature and digest satisfy the lab profile. |
| Path, authority or content type changed in separate cases | Each covered component change invalidates the signature. |
| Unsigned diagnostic note changed | Signature still validates. The note has no role in authorization. |
| Body changed while signed digest field stays the same | Signature verifies, but the recomputed content digest fails. |
| Body and digest field changed | The covered digest field changed, so signature verification fails. |
| Intact message after expiry | Signature and digest still pass. The lab's time policy rejects it. |
| Intact message repeated in the same nonce scope | The first is accepted and the second is flagged as a duplicate. |

Expect `9 controls passed.` If OpenSSL fails, check `openssl version` and Ed25519 support. Compare the base lines and their order if a modified case behaves unexpectedly. Every run uses a fresh key, so the signature string changes even when the same synthetic base is printed. The exercise uses one fixed, pre-parsed profile and a simulated clock with an in-memory nonce set. It is not a generic Structured Fields parser, a network integration test, a production clock policy or a shared replay store. The packaged lab ran with OpenSSL 3.5.9 and Python 3.12.16 on Linux.

## 5. Review and completion criteria

1. **Is a valid signature over Content-Digest enough to verify the body?** You must also recompute the digest from the received HTTP content bytes and compare it with the covered value.
2. **Why can a proxy rewrite make a valid client request fail verification?** The receiver may derive a covered component from a different target context. Compare the trusted external view and actual internal view.
3. **What can stop reuse of an intact signed request?** A receiver-enforced freshness window and an appropriate replay policy. Separately verify authorization and any operation effect.

Finish when you can predict all nine checks, explain how the ordered component list matches the base, and identify the evidence needed to decide whether an accepted request performed an authorized operation.

## Official references

Reviewed on 2026-12-03. The standards define the format and verification model. The lab exercises an explicitly chosen subset on the tested OpenSSL version.

- IETF, February 2024. [RFC 9421 HTTP Message Signatures](https://www.rfc-editor.org/rfc/rfc9421.html), especially [signature base construction](https://www.rfc-editor.org/rfc/rfc9421.html#section-2.5) and [message content](https://www.rfc-editor.org/rfc/rfc9421.html#section-7.2.8).
- IETF, February 2024. [RFC 9530 Digest Fields](https://www.rfc-editor.org/rfc/rfc9530.html).
- IETF, September 2024. [RFC 9651 Structured Field Values for HTTP](https://www.rfc-editor.org/rfc/rfc9651.html) supersedes RFC 8941, the Structured Fields reference used in RFC 9421.
- OpenSSL 3.5 series. [openssl-pkeyutl](https://docs.openssl.org/3.5/man1/openssl-pkeyutl/).

Previous · [HTTP digest evidence]({{ '/wiki/http-digest-evidence/' | relative_url }})  
Related · [Investigate authenticated webhook delivery]({{ '/wiki/webhook-hmac-evidence/' | relative_url }})
