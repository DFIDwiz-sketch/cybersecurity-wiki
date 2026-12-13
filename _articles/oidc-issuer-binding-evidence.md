---
title: "OpenID Connect Discovery · Keep the Issuer Bound to the Login"
description: "Distinguish metadata discovery, the callback issuer and ID token validation, then investigate wrong-provider failures before token exchange."
category: cloud
tags: [OpenID Connect, OAuth, Identity, Blue Team, DFIR]
level: Beginner
updated: "2026-12-13"
translation_url: /ko/wiki/oidc-issuer-binding-evidence/
---

A portal supports two identity providers. Users can reach the login page, but some return to an issuer-mismatch error. Before calling it a signing-key outage, identify the provider selected for the transaction, the metadata the portal loaded, and the stage at which it rejected the response. The issuer is the identity that ties those stages together.

## 1. Identify what the issuer names

In OpenID Connect (OIDC), the **OpenID Provider** issues identity information. The **Relying Party** is the application that uses it to sign the user in. An **issuer identifier** is an HTTPS URL identifying the provider in that protocol, with no query or fragment. The path can distinguish tenants on the same host. The browser hostname, an email domain and a signing key ID are supporting context. None uniquely identifies the protocol issuer.

A **metadata document** is the provider's published configuration. It names the issuer and advertises locations such as the **authorization endpoint** for the browser interaction, the **token endpoint** used for the code exchange, and `jwks_uri`, the location of public verification keys. Those endpoints are relationships described by the metadata. A legitimate provider can publish a key endpoint under a different hostname. Validate the provider and endpoints according to the approved product and deployment configuration.

<figure>
  <img src="{{ '/assets/diagrams/oidc-issuer-binding-evidence-en.svg' | relative_url }}" alt="Start from a trusted issuer and verify the metadata issuer. Bind the selected provider to the login, check the authorization response issuer before exchanging the code, then verify the ID token and its issuer." width="620" height="354">
  <figcaption>Keep the trusted issuer and selected transaction together from metadata retrieval to token validation.</figcaption>
</figure>

| Evidence | What it answers | Boundary |
| --- | --- | --- |
| App configuration and expected issuer | Which provider the app is approved to use | Preserve the full issuer string and active configuration revision. |
| Metadata response `issuer` and endpoints | Whether the document describes that issuer and where it advertises operations | Verify HTTPS server identity and exact issuer equality. Retrieval success alone establishes only a response. |
| Callback `iss` under RFC 9207 | Which issuer the authorization response identifies for this flow | Compare the decoded string with the issuer bound to the transaction before code exchange. This field by itself is not cryptographic proof of user identity. |
| ID token `iss` and verifier result | Which provider issued the ID token under the verified token contract | Verify the signature with the trusted key set and apply all other required checks such as audience, expiry and nonce when applicable. |

## 2. Choose the metadata convention before reading the result

The two specifications serve related uses and build different paths for an issuer that includes a path. For this fictional issuer, `https://login.example.test/teams/blue`, the expected requests are:

| Convention | Metadata path on `login.example.test` |
| --- | --- |
| OIDC Discovery 1.0 provider configuration | `/teams/blue/.well-known/openid-configuration` |
| OAuth authorization server metadata, RFC 8414 default suffix | `/.well-known/oauth-authorization-server/teams/blue` |

OIDC appends its well-known suffix, removing a terminating slash when constructing the request from an issuer with a path. RFC 8414's construction inserts its well-known label between the authority and issuer path and also specifies handling of the terminating slash. RFC 8414 allows other registered suffixes. Use the convention your client and provider actually support. With a path-bearing issuer, simply copying another client's request form may retrieve a different document or return 404.

Apply path construction rules to build the request URL. Compare issuer identifier strings exactly at protocol validation. A trailing slash, differently cased path or unexpected tenant value is a difference to investigate. A supported TLS connection to the same DNS name does not make sibling tenant paths interchangeable.

## 3. Follow a healthy transaction and its lookalikes

Consider these **synthetic** UTC observations for a reports portal that supports the blue and green issuers.

1. At 09:10 the portal loads the approved blue issuer's OIDC document. The returned JSON has the expected issuer and advertises approved authorization, token and key endpoints. The portal records blue as the provider for the login transaction.
2. After the browser interaction, the portal receives a callback. In this example the provider supports RFC 9207 and returns `iss`. The portal compares it with the stored blue issuer before it sends the code to the blue token endpoint.
3. The code exchange succeeds. The portal validates the ID token against the blue key set, checks its issuer and intended client audience, and applies the remaining OIDC validation rules. A session is established only after those checks pass.
4. At 09:12 an older client uses the OAuth default discovery path for the deployment's OIDC-only endpoint and gets 404. At 09:14 a callback for a blue transaction reports green. Treat these as separate stages. The first is a metadata routing failure. The second should stop the grant before code exchange. Neither record alone establishes compromise.

An OAuth **mix-up** occurs when a multi-provider client loses the association between its authorization request and the issuer or endpoints it should use. A resulting request could send sensitive authorization material to an unintended destination. Configuration mistakes can also break that association. RFC 9700 requires a defense when clients can interact with multiple authorization servers. With the issuer-identification defense, retain the selected issuer with the user-agent transaction and abort when the returned issuer differs. RFC 9700 also describes distinct redirect URIs per issuer as a separate defense with its own requirements.

## 4. Collect and respond by stage

1. **Metadata.** Preserve the approved issuer and configuration revision, exact discovery URL used, UTC retrieval time, source of the cached metadata, status and effective response URL if available. Record advertised issuer and endpoint changes. For the OIDC endpoint, a successful configuration response is a JSON object over HTTPS with HTTP 200 and the proper media type. A login page or generic gateway response has a different diagnostic meaning.
2. **Authorization response.** Collect the original selected issuer, transaction ID or a safe correlation identifier, whether response `iss` was expected and present, the compared issuer values and whether code exchange was attempted. RFC 9207-capable clients form-decode the `iss` parameter and compare it exactly. For providers known to support it, a missing value must be rejected. Providers may use another supported defense. Confirm the actual policy and feature support before labeling a missing parameter an attack.
3. **Token and session.** Recover the validator's result, expected issuer and audience, key set source and key ID if available, and the outcome of session creation. A callback `iss` is distinct from the issuer claim checked during ID token validation. Log validation results and opaque correlation IDs. Keep raw authorization codes, tokens, state values, cookies, and client secrets out of incident exports.
4. **Detection and recovery.** Group rising discovery failures by issuer, client profile and release. Group callbacks rejected before exchange separately from later token and signature failures. Investigate an unexpected token or key endpoint using the approved inventory and change record. If evidence shows a credential went to an unintended endpoint, follow the authorized response for the material involved and review downstream session activity. Recheck the full transaction after correcting configuration, including that a wrong-issuer callback stops before exchange.

For an approved provider, the following documentation example uses GET and records the response status and content type without following redirects. Substitute only the approved endpoint and do not add authorization headers. Fetching metadata successfully does not perform issuer or token validation.

```sh
curl --silent --show-error --include --max-time 10 \
  https://login.example.test/teams/blue/.well-known/openid-configuration
```

## 5. Authorized offline exercise

Run the <a href="{{ '/assets/labs/oidc-issuer-binding-lab.py' | relative_url }}" download>Python lab file</a> under Python 3.9 or newer. The program constructs two metadata URLs and compares fictional evidence records. Response issuer strings are already decoded. The token issuer value is a stand-in for evidence from a real validator. There are no network calls, issued tokens or signature operations. The exercise tests an explicit policy that expects RFC 9207 issuer identification for these transactions.

```sh
python3 oidc-issuer-binding-lab.py
```

| Synthetic case | Expected finding |
| --- | --- |
| Normal response | Issuer comparisons passed. This is the lab's comparison result. |
| 404 or HTML response | Metadata HTTP failure or body that is not JSON, respectively. |
| Sibling tenant or added slash in metadata issuer | Metadata issuer mismatch. |
| Provider does not indicate support | Issuer-response support absent for this exercise's selected policy. |
| Response issuer missing or different | Stop at authorization-response validation. |
| Callback issuer matches, ID token issuer differs | Stop at ID token issuer validation. |

Python 3.12 ran all nine cases and both URL constructions and printed `PASS: 2 metadata URL constructions and 9 evidence cases`. If a result differs, check that the example issuer path survived URL construction and that the full comparison strings were preserved. Verify JSON and the field source independently. The protocol and curl guidance were reviewed against official documentation. The exercise verifies the matching logic and has no live provider integration.

## 6. Check your reasoning

- **Can two tenants on one hostname share the same expected issuer?** Compare the full approved identifier for each integration. Different paths can name different issuers on the same host.
- **The signed ID token would be checked later. Why check the callback first?** The client may exchange a code before seeing that token. The callback check protects the decision about whether and where to proceed with the exchange.
- **A metadata response is 200 but its issuer differs in the trailing slash. What should the client do?** Reject the mismatch and verify the configured identifier and provider documentation. Keep the URL construction and issuer comparison rules separate.

Finish by reproducing the two paths and all nine cases, then explain which stage failed and whether the evidence shows a code exchange or a session.

## Official references and next reading

Reviewed 2026-12-13. The specifications define the stage and comparison rules. The example profile requires RFC 9207 support and is independent of any particular identity provider's rollout.

- OpenID Foundation [OpenID Connect Discovery 1.0, errata set 2](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderConfig) and [OpenID Connect Core 1.0 ID token validation](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation).
- IETF [RFC 8414 §3](https://www.rfc-editor.org/rfc/rfc8414.html#section-3), June 2018, and [RFC 9207 §2.4](https://www.rfc-editor.org/rfc/rfc9207.html#section-2.4), March 2022.
- IETF [RFC 9700 §4.4](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.4), OAuth security best current practice, January 2025.
- [OAuth and OIDC evidence]({{ '/wiki/oauth-oidc-evidence/' | relative_url }}) and [JWT signing-key rotation]({{ '/wiki/jwt-key-rotation-evidence/' | relative_url }}) for token validation and key-refresh evidence.
