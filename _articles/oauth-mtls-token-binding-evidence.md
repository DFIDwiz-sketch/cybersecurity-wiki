---
title: "OAuth mTLS Token Binding · Investigate Certificate Mismatches"
description: "Follow the certificate from token issuance to API use, identify the failed check, and test nine controls with disposable certificates."
category: cloud
tags: [OAuth 2.0, mTLS, PKI, Access Tokens, Cloud Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-08"
translation_url: /ko/wiki/oauth-mtls-token-binding-evidence/
---

**Learning path** · [OAuth 2.0 and OpenID Connect]({{ '/wiki/oauth-oidc-evidence/' | relative_url }}) → certificate-bound access tokens → [token introspection]({{ '/wiki/oauth-token-introspection-evidence/' | relative_url }}). Use [mTLS client identity evidence]({{ '/wiki/mtls-client-identity-evidence/' | relative_url }}) to diagnose the connection itself.

After a certificate rollout, an API returns 401 even though mTLS completes and the authorization server reports the access token active. Before replacing trust roots or escalating the request as suspicious, compare the certificate that was bound at issuance with the leaf certificate observed at the API edge.

## 1. What the binding adds

An OAuth **client** asks an **authorization server** for an access token and presents the token to a **resource server**, such as a reports API. A bearer token can generally be used by whoever presents it while the token is valid and local policy permits. A **sender-constrained token** adds proof that the presenter holds a particular credential. RFC 8705 binds an access token to a specific X.509 client certificate. The TLS exchange provides proof of possession of the matching private key, while the API checks that the presented leaf certificate matches the token binding.

mTLS authentication at the token endpoint, certificate binding of an access token, and authorization for an API action are separate checks. An installation can use mTLS for OAuth client authentication without issuing certificate-bound tokens. Check the deployed issuer and resource policy before interpreting the connection.

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/oauth-mtls-binding-en.svg' | relative_url }}" alt="The authorization server binds the token to certificate A. At the API, mTLS proves possession of the key for the presented certificate. The API compares the presented certificate thumbprint with the token binding and checks authorization." width="420" height="382">
  <figcaption>Figure 1. Issuance and resource access are separate exchanges. Compare the token's trusted binding with the leaf certificate from the client-side TLS hop.</figcaption>
</figure>

| Check | Question answered | Evidence to collect |
| --- | --- | --- |
| Client authentication | Who is asking the authorization server for a token? | Issuance outcome, client ID and authentication method. |
| Token validation | May this resource server evaluate this token? | Trusted issuer, audience, time validity and the JWT validation or authenticated introspection result. |
| Certificate binding | Does the connection present the certificate bound to the token? | Expected and observed leaf thumbprints or a reliable match result. |
| API authorization | May this client or subject perform this action? | Requested route, scopes, resource policy decision and application audit event. |

## 2. Walk through a normal request

1. The client presents certificate A during mTLS to the token endpoint. The authorization server issues an access token bound to A. A JWT can carry `cnf.x5t#S256`. In an introspection-based setup, the authorization server returns the same structure as top-level `cnf` metadata in the introspection response. Locate the value in a validated JWT or a trusted introspection response before comparing it.
2. The client presents certificate A and the access token to the reports API. The relevant certificate is the **leaf** actually used on the client-facing connection, rather than an issuing CA or a certificate on an internal hop. For `x5t#S256`, hash the certificate's binary **DER** representation with SHA-256, then encode the digest as base64url without trailing `=`. DER is the binary certificate encoding. PEM is the textual wrapper often used for certificate files. The hash covers the entire certificate, including fields such as serial and validity.
3. The resource server checks that the actual leaf matches the token binding and applies local authorization. A match and a `reports.read` scope can allow the read under local policy. An application audit record helps establish whether the read actually happened.

**Fictional rotation.** At 10:00 UTC a worker obtains a token bound to A. At 10:05 it begins using A2, a new leaf with the same subject and public key. Its mTLS handshake can succeed, yet the old token fails the binding check because A2's DER changed. The RFC specifies HTTP 401 with `invalid_token` on a binding mismatch. At 10:06 the worker obtains a fresh token over mTLS with A2, and the API evaluates that token against A2. Use matching request IDs and the issuer's token issuance time to confirm the sequence. A generic 401 can have other causes.

## 3. Investigate misuse and false alarms

A copied certificate-bound token presented without the corresponding certificate and private key should fail at TLS or binding enforcement. Exposure of both the token and its private key can defeat that protection for the affected credential. A deployment that accepts bound tokens without checking the binding also loses this property. Certificate rotation, stale token caches and missing proxy metadata are common alternative hypotheses to investigate before concluding that a credential was stolen.

| Observation | Next evidence or action |
| --- | --- |
| TLS fails before the API sees the request | Collect handshake logs on the client-facing edge. Check certificate validity, trust and the client-certificate request. A missing application event is expected when HTTP was never reached. |
| TLS succeeds and `active=true`, but binding fails | Correlate issuer, edge and API by time, client and approved correlation IDs. Compare expected and observed thumbprints and recent rotations. Check whether clients obtained a fresh token with the new certificate. |
| The API sees the proxy's certificate or no peer metadata | Confirm which hop terminated TLS. If the architecture relays certificate metadata, ensure the trusted edge derives it from the connection, removes client-supplied equivalents and sends it over an authenticated, authorized path. RFC 8705 leaves that transport design to the deployment. |
| Binding matches but the API still denies | Check scope, audience, expiration and resource policy. Preserve the API's internal reason and application audit result before changing access. |

Collect only what is needed under local policy. Prefer an approved token reference, trusted certificate thumbprint, timestamp, issuer, audience, client ID, route and validation reason. Do not record full access or refresh tokens, private keys or raw Authorization headers. Keep clock and retention coverage for each component. For an unexpected successful use, preserve issuer and resource records, evaluate whether a token or private key was exposed, and coordinate issuance, revocation and certificate rotation with the credential owner.

## 4. Test the thumbprint offline

Download [oauth-mtls-binding-lab.py]({{ '/assets/labs/oauth-mtls-binding-lab.py' | relative_url }}){: download="oauth-mtls-binding-lab.py"}. Use Python 3.8+ and OpenSSL 3.x on a training host you control. The script generates disposable certificates in a temporary directory and runs without a network or account.

```bash
python3 oauth-mtls-binding-lab.py
```

Predict cases 03 and 04. The original certificate matches. The reissued certificate has the same key but a different serial and does not match. Case 09 uses the original certificate and still fails the fixture's scope check. Expect `PASS 9/9 RFC 8705 thumbprint and decision controls`. If OpenSSL is missing, install it using your system's package manager and check `openssl version`. If comparing an approved test certificate produces a different string, check leaf versus CA, DER versus PEM bytes, and unpadded base64url versus hex. Use the certificate recorded for the specific connection.

**Validation scope.** The lab used OpenSSL 3.5.9 and Python 3.12.16 to generate and hash real disposable certificates. Token metadata, peer-certificate selection and API decisions are fixtures. No live TLS handshake, OAuth issuer, JWT verification, introspection endpoint or proxy was tested in this lab.

## 5. Check your understanding

1. **Why can A2 fail when it reuses A's public key?** The binding covers the whole DER certificate. A new serial changes that input even with the same key.
2. **Does an active introspection response establish API access?** It supplies token metadata. The resource server must still apply its token, certificate-binding and authorization checks.
3. **Two services logged different TLS peers for the same API request. Which certificate can the API use for the binding?** Use the leaf from the authenticated client-facing connection, either supplied by that TLS layer or securely conveyed from the trusted edge. The backend TLS peer can describe a different connection.

Completion means reproducing all nine controls, identifying the failed check from a rotation timeline, and explaining which logs would support or rule out each hypothesis.

## Official references

Reviewed on 2026-12-08. The introspection and mTLS profiles were published in 2015 and 2020. RFC 9700 gives the January 2025 OAuth security recommendations. OpenSSL CLI behavior was checked for the 3.x series.

- [RFC 8705 · Certificate-bound access tokens and introspection](https://www.rfc-editor.org/rfc/rfc8705.html#section-3)
- [RFC 8705 · Resource-server considerations, certificate expiry and TLS termination](https://www.rfc-editor.org/rfc/rfc8705.html#section-6)
- [RFC 7662 · OAuth 2.0 Token Introspection](https://www.rfc-editor.org/rfc/rfc7662.html)
- [RFC 9700 · Access token replay prevention](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.10)
- [OpenSSL 3.5 · x509 and DER output](https://docs.openssl.org/3.5/man1/openssl-x509/)

[OAuth DPoP Evidence · From Bound Token to API Outcome]({{ '/wiki/oauth-dpop-evidence/' | relative_url }}) shows how to check the request proof key, token hash, and actual application outcome.
