---
title: "OAuth Token Introspection · Trace the API Decision"
description: "Distinguish an inactive token, a failed introspection call, a stale cached result and a local authorization denial using an offline timeline."
category: cloud
tags: [OAuth 2.0, IAM, Cloud Security, Access Tokens, Blue Team, DFIR]
level: Beginner
updated: "2026-12-04"
translation_url: /ko/wiki/oauth-token-introspection-evidence/
---

At 10:00 an identity administrator revokes a token. An API still returns a successful response one minute later. Before interpreting the event, find out which token the API evaluated, where it obtained the token state, and which local policy allowed the operation. If the architecture is new to you, start with [OAuth and OpenID Connect evidence]({{ '/wiki/oauth-oidc-evidence/' | relative_url }}).

## 1. Who answers which question?

A **client** presents an **access token** to a **resource server**, such as an API gateway or an application API. The **authorization server** issues tokens and may operate a TLS-protected **introspection endpoint**. A resource server with permission to use that endpoint sends the token in an authenticated, form-encoded POST. The token being inspected and the credential authorizing the introspection call have different jobs. An **opaque token** cannot be interpreted by the recipient without a supported lookup or validation mechanism. Introspection can also be used for structured tokens if the issuer supports it.

| Question | Evidence | What remains to check |
|---|---|---|
| Could the resource server query the endpoint? | Introspection transport result, HTTP status and calling service identity | Which token was inspected, and whether the response included a token status |
| Did the authority report the token active? | Required boolean `active` and the time and source of the result | Target API, scope, tenant and other request-specific checks |
| Should this request be allowed? | Resource server policy decision for the route and protected object | Whether the API actually read data, returned it or changed state |
| Did revocation take effect on this path? | Revocation record where available, a fresh token status and a later API result linked to the same token | Other replicas or regions, cached decisions and replacement credentials |

RFC 7662 defines `active` as the endpoint's token status. Its meaning depends on issuer implementation and the caller's access to the information. Optional fields can include `aud` (intended API), `scope` (delegated permissions), `iss` (issuer) and `exp` (expiry as seconds since the Unix epoch). If a field is absent, consult the documented issuer–API contract. An API that requires an audience value under its contract needs to reject an unverifiable audience. A valid scope also leaves object ownership, tenant boundaries and any sender-binding checks to the applicable resource policy.

## 2. Follow one normal request

![The API receives a bearer token, obtains its status from an authorized introspection call or an eligible cached result, and applies route and object policy before verifying the outcome.]({{ '/assets/diagrams/oauth-token-introspection-evidence.svg' | relative_url }})

*The same resource request can have a separate introspection correlation ID and a later application audit ID.*

A fictional export client requests the ledger report in its own tenant. The ledger API accepts tokens from its configured issuer. It performs introspection using its registered service identity. At 10:00:00 UTC the endpoint returns:

~~~json
{
  "active": true,
  "aud": "ledger-api",
  "scope": "reports.read",
  "iss": "https://issuer.example",
  "exp": 1796378700
}
~~~

The expiry in this example is 10:05:00 UTC on 2026-12-04. The API checks its audience, the report-read scope and the tenant's access to the report. The application then records a successful response for that report. That application record gives evidence of the outcome for this route. If the API had returned a different response or an intermediary supplied it, inspect the application and gateway records separately.

## 3. Read the response at the correct boundary

- **Introspection HTTP 200 with `active: false`.** A properly authorized query can yield this response for an inactive or unknown token, or a token this caller is unauthorized to inspect individually. It normally does not disclose which condition applies. Correlate issuer records before asserting revocation.
- **Introspection HTTP 401, timeout or 5xx.** The API has no new token status from that call. An introspection 401 can indicate invalid caller authentication or insufficient permission to call the endpoint with the caller's bearer credential. A timeout or 5xx can reflect an infrastructure failure. For a route that requires a verified status with no eligible cached result, deny access under the configured policy and record the dependency failure separately. It should not be counted as confirmed use of a revoked token.
- **`active: true` with an API denial.** An audience mismatch, missing scope or object-level control can explain the split. On bearer-protected resources RFC 6750 gives 401 for `invalid_token` and 403 for `insufficient_scope` as typical responses. Do not assign an API 401 or 403 to the introspection endpoint without checking its source.
- **Revocation and cache timing.** Under RFC 7009, a successful revocation endpoint response can also mean the submitted token was already invalid. Even when a revocation is confirmed in issuer records, distribution can take time. An API can also be using a previously positive cached result. For an introspection result that includes `exp`, RFC 7662 forbids caching beyond that expiry. The effective cache horizon is no later than the earlier of the configured cache cutoff and expiry. Correlate the cache fill time, hit time, issuer response, API replica and actual decision before attributing a post-revocation success to caching.

## 4. Collect evidence and contain misuse

1. **Correlate without retaining tokens.** Collect UTC timestamps and time source, resource and introspection request IDs, issuer, route and method, policy version, decision reason, and instance or region. Record whether the state came from a fresh call or cache, cache age and expiry where approved, introspection endpoint transport/status and the application result. Preserve the minimum approved evidence. Use a designated non-secret audit reference or an approved access-controlled pseudonymous reference when available. Do not copy bearer tokens, client credentials or full Authorization headers into logs or tickets.
2. **Separate detection signals.** Cluster introspection caller failures by endpoint and caller identity during credential rotation. Cluster local audience and scope denials by route and policy revision. Investigate successful requests that can be reliably tied to a token after a confirmed revocation, especially where a fresh result conflicts with a cached one. Confirm that both records refer to the same credential and compare clock offsets. An IP address or User-Agent cannot establish token possession or source identity on its own.
3. **Respond at both layers.** A stolen bearer token can be used within its grants while the relevant API still accepts it. Audience restriction narrows the set of APIs where it is valid. Where applicable and supported, sender-constrained tokens bind use to proof from the intended sender. Coordinate issuer-side containment with the resource owner, verify each affected API path and check the protected data or operation for actual effects. Preserve cache and issuer evidence before altering it if incident procedures allow. See [Entra session revocation evidence]({{ '/wiki/entra-session-revocation-evidence/' | relative_url }}) for a product-specific comparison and [JWT signing key rotation]({{ '/wiki/jwt-key-rotation-evidence/' | relative_url }}) for local signature verification.

## 5. Authorized offline timeline exercise

Download <a href="{{ '/assets/labs/oauth-token-introspection-evidence/introspection-cases.json' | relative_url }}" download>introspection-cases.json</a> and <a href="{{ '/assets/labs/oauth-token-introspection-evidence/review-introspection.py' | relative_url }}" download>review-introspection.py</a> into the same directory. The fixture contains fictional records and no credentials. It uses integer seconds on a shared timeline in place of absolute clocks. For this mock route the policy requires an active token, a matching audience, `reports.read` and an eligible response. For a cached result the lab requires both the cache deadline and token expiry. This is a deliberately strict lab contract. Real issuers can omit optional fields, and an API's handling must follow its documented contract.

~~~sh
python3 review-introspection.py introspection-cases.json
~~~

The script compares the evidence available to this policy with a fictional observed API status. It never sends requests. Predict each result first.

| Case | Policy result | Point to verify |
|---|---|---|
| A | `allow` | Fresh active response with the required audience and scope. |
| B | `inactive` | No exact cause from the introspection response alone. |
| C | `status-unavailable` | Endpoint caller receives 401. Investigate that credential. |
| D | `audience-denied` | An active token can target another API. |
| E | `scope-denied` | The required scope must be a complete space-delimited entry. |
| F | `cached-allow-after-revocation` | Same-token revocation is recorded while a positive cache entry is still eligible under the lab policy. |
| G | `cached-result-expired` | Exactly at token expiry, the cache entry is ineligible even before its configured deadline. |
| H | `status-unavailable` | The call times out and no eligible cache result was recorded. |

Expected output has eight lines. It includes `F cached-allow-after-revocation | observed=200` and `G cached-result-expired | observed=503`. Status 503 is the fixture API's choice when verified state is unavailable. It is not an OAuth-mandated status. If the input cannot be opened, check both filenames and the current directory. If the content fails JSON parsing, check that it is the JSON file, not a saved article page. Verified with Python 3.12 against the supplied fixture. The exercise does not test an issuer, TLS transport, a cache implementation or an API gateway.

## 6. Check your reasoning

1. **Can you report revocation from `active: false`?** Only the reported inactive status is established. Use issuer evidence tied to the same credential to establish revocation.
2. **The API returns 401, while the introspection log is missing. Can you diagnose caller authentication failure?** First identify the layer that issued 401, then find the paired request or equivalent endpoint evidence.
3. **A cache entry expires at 10:10 but its token's `exp` is 10:08. When does eligibility end?** At 10:08 at the latest. Compare the time source and preserve both fields.

**Completion criterion.** Classify eight rows and explain why B, C and H provide different evidence. Write a handoff for F that names the verified token reference, the cache timeline and the resource operation to investigate next.

## Official references

Reviewed 2026-12-04. Exact wire semantics come from the protocol specifications. Use the current OAuth security BCP when evaluating the deployment.

- [RFC 7662, sections 2 and 4](https://www.rfc-editor.org/rfc/rfc7662.html) · October 2015, introspection requests, response status and cache bounds.
- [RFC 7009, section 2.2](https://www.rfc-editor.org/rfc/rfc7009.html#section-2.2) · August 2013, revocation response semantics and propagation.
- [RFC 6750, section 3.1](https://www.rfc-editor.org/rfc/rfc6750.html#section-3.1) · October 2012, bearer-resource errors. Read with the updated security guidance in RFC 9700.
- [RFC 9700, section 4.10](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.10) · January 2025, current OAuth security BCP on audience restriction and sender constraint.

[OAuth token exchange and current actor]({{ '/wiki/oauth-token-exchange-actor-evidence/' | relative_url }}) distinguishes the issued credential's subject, the delegation history, and the API's decision.

[OAuth DPoP Evidence · From Bound Token to API Outcome]({{ '/wiki/oauth-dpop-evidence/' | relative_url }}) shows how to check the request proof key, token hash, and actual application outcome.
