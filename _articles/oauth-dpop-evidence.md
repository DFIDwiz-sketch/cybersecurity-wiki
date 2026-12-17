---
title: "OAuth DPoP Evidence · From Bound Token to API Outcome"
description: "Distinguish key binding, request proof, nonce challenges and application outcomes using thirteen offline evidence cases."
category: cloud
tags: [OAuth 2.0, DPoP, Access Tokens, IAM, Cloud Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-17"
translation_url: /ko/wiki/oauth-dpop-evidence/
---

**Learning goal.** Explain why an issued OAuth token can still fail at an API, identify the failed check, and use application audit evidence to determine what happened. Start with [OAuth and OpenID Connect]({{ '/wiki/oauth-oidc-evidence/' | relative_url }}) for the roles and token types.

## 1. Why bind a token to a key?

An **authorization server** issues an access token. A **resource server** is the API that receives it and decides whether to serve the request. A bearer token can be used by whoever holds it, subject to checks such as audience and expiration. **Demonstrating Proof of Possession (DPoP)** binds an OAuth token to a client public key and requires a signed proof in the HTTP request. The client keeps the private key and signs each proof. The verifier uses the public key to validate that signature. TLS still protects the connection, and application policy still controls access.

| Mode | What the API checks in addition to ordinary token validation |
| --- | --- |
| Bearer token | Possession of the token. |
| OAuth mTLS certificate-bound token | The TLS client certificate's SHA-256 thumbprint matches the token binding, `cnf.x5t#S256`. |
| DPoP-bound token | An application-layer proof is valid for this request, the proof key matches the token's binding `cnf.jkt`, and the proof's token hash `ath` matches the presented access token. |

A **JWK** is a JSON representation of a key. A **thumbprint** identifies selected public JWK fields with a hash. `cnf.jkt` identifies a key, whereas the proof's `ath` identifies the exact token value. `ath` is base64url-encoded SHA-256 of the ASCII token value. In OAuth introspection, the issuer can report `active` and `cnf.jkt` for a bound token. The API still verifies the proof against the binding locally.

## 2. Follow a normal API request

In this synthetic example, a reporting app holds a key pair labeled **K1**. During token issuance it sends an HTTP proof signed with K1 to the authorization server. The issuer validates the proof and records K1's public thumbprint as the token binding. The client then requests `GET https://reports.example/reports/42?format=json` with the access token in the `Authorization` header using the `DPoP` scheme and a fresh proof in the separate `DPoP` header.

1. The API validates the token for its expected issuer, audience and expiration using its token format and validation method. It checks the proof separately. A DPoP proof has the type `dpop+jwt`, uses an allowed asymmetric signature algorithm and includes the public JWK.
2. The API checks `htm` for `GET` and `htu` for the target URI without query or fragment, in this case `https://reports.example/reports/42`. It evaluates the proof's creation time, its identifier `jti`, and any nonce required by that server. A **nonce** is a server-supplied value used to limit when a proof can be prepared or accepted.
3. It checks the proof key against `cnf.jkt` and the token hash against `ath`. The route authorizes the requested report and the app commits a read audit entry under the API request ID. That audit entry confirms what the application recorded.

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/oauth-dpop-evidence.en.svg' | relative_url }}" width="360" height="382" style="max-width:100%;height:auto" alt="The issuer binds a token to a key. The API checks the proof, matches both hashes, and checks the app audit for the operation.">
  <figcaption>Use separate records for issuance, the API verification decision, and the application outcome.</figcaption>
</figure>

## 3. Interpret exceptions and signals

**A nonce challenge can be routine.** RFC 9449 specifies HTTP 400 with `use_dpop_nonce` at the authorization server and HTTP 401 with a DPoP challenge at the resource server when the corresponding nonce is required. Use the server role, the challenge reason and the result of the new attempt. The authorization server and the API can use independent nonce values. A failed challenge alone establishes neither token theft nor transaction completion.

**A repeated proof and a repeated business operation are different.** Retries, client bugs, and telemetry duplication can resemble replay. An actual verifier rejection and a duplicated log delivery are distinguishable only with request or event provenance. Understand how your deployment handles duplicate `jti` values within its proof window, including replica consistency. A timestamp disagreement can also be clock skew. A verifier that derives the target URI from an internal gateway address can disagree with a proof for the external address. Check the authoritative external host, scheme and route at the trusted proxy boundary.

**A valid proof has limits.** A stolen token by itself ordinarily cannot satisfy key binding on a correctly configured DPoP API. If both the token and access to the signing key are compromised, this protection is weakened. DPoP does not cover the request body or query string and does not establish a person's identity, device health, or authorization for a particular resource. Test application permissions separately.

## 4. Collect a decision trail and respond

| Source | Collect where supported | What it establishes |
| --- | --- | --- |
| Issuer | Issuance time, issuer and audience IDs, client ID, recorded binding result, policy revision | Which token type and binding the issuer reports issuing. |
| Gateway or API verifier | UTC time, trusted request or trace ID, route, instance, result of each check, nonce challenge and policy outcome | What passed or failed at the boundary. |
| Resource application | Request ID, operation, approved resource identifier and success/failure status | What the application recorded doing. |

Collect verdicts and approved correlation identifiers. Exclude raw tokens, proof JWTs, nonces and key material from general telemetry. Keep the original event identity and ingestion time so collectors can distinguish a redelivered event from a distinct API attempt. Correlate across systems using supported IDs. Where an issuance event cannot be definitively joined, record account, client, audience and time as circumstantial context only.

Start a detection with failed bindings or verifier replay decisions for the same client and route, scoped by policy and a baseline. Check deployment version, key rotation, time synchronization and proxy changes before escalating. If compromise is corroborated, scope it using resource audit events, revoke affected grants or tokens as the issuer supports, and replace the affected client key through the approved procedure. Confirm the resulting denial at the API and account for token lifetimes, caches and replica convergence.

## 5. Authorized offline evidence exercise

[Download the Python lab]({{ '/assets/labs/oauth-dpop-evidence.py' | relative_url }}). Run this in a directory you control using Python 3.10 or later. The lab interprets standardized labels in synthetic records. It creates no tokens, keys, signed proofs or HTTP traffic. Its single-label order is for teaching and need not match any product's validation order.

~~~bash
python3 oauth-dpop-evidence.py
~~~

Expect `13/13 matched`. In `nonce-retry`, look for a separate new attempt and its result. In `key-binding-mismatch`, check the reported issuance binding and the key used by the client, including approved key rotation. Compare `authorization-denied` with `operation-unconfirmed`: in the first case policy denied the operation, while in the second the supplied evidence contains no application result. If the command cannot find the lab, use the directory with the downloaded file. Python 3.12 ran all thirteen cases here. The standards and vendor behavior were reviewed in documentation, with no live provider, OAuth library or cryptographic verification exercised.

## 6. Check your understanding

1. **The issuer says the token is active and the API reports a binding mismatch. Is that inconsistent?** No. Introspection describes the token and its expected binding. The API checks the actual proof key.
2. **Does a nonce challenge followed by a successful request establish a compromise?** No. A normal nonce negotiation can produce that sequence. Confirm request provenance and application outcome.
3. **The proof passed but the user lacks report access. What should the audit say?** The proof check passed and the policy denied the operation. Record any application result separately.

**Completion.** Reproduce thirteen matching results and explain these distinctions in your own words: `cnf.jkt` versus `ath`, a request challenge versus rejection of an invalid proof, and proof acceptance versus a confirmed application action.

## 7. Official references

Reviewed **17 December 2026**. The RFC defines protocol behavior. The vendor example illustrates a specific deployment.

- DPoP proof, token binding, nonce and security considerations, September 2023. [IETF RFC 9449 §§4–11](https://www.rfc-editor.org/rfc/rfc9449.html#section-4)
- Current OAuth recommendations for sender-constrained tokens, January 2025. [IETF BCP 240 / RFC 9700 §2.2](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.2)
- Okta resource-server configuration and nonce exchange, vendor documentation as reviewed. [Okta Developer guide](https://developer.okta.com/docs/guides/dpop/oktaresourceserver/main/)

[Previous · OAuth mTLS token binding]({{ '/wiki/oauth-mtls-token-binding-evidence/' | relative_url }}) · [Next · OAuth token introspection]({{ '/wiki/oauth-token-introspection-evidence/' | relative_url }})
