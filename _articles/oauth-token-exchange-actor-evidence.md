---
title: "OAuth Token Exchange · Trace the Subject and Current Actor"
description: "Follow an RFC 8693 token exchange from issuance to API authorization and distinguish the token subject, current actor, prior delegation and target audience."
category: network
tags: [OAuth 2.0, Identity, API Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-14"
translation_url: /ko/wiki/oauth-token-exchange-actor-evidence/
---

A front-end service may need to call an API for a signed-in user. An authorization server that supports OAuth 2.0 Token Exchange can evaluate the input credentials and issue a new token for a downstream target. The API can then evaluate the new credential under its own policy. During an investigation, it matters whether a log identifies the user whose data was accessed, the service currently acting for that user, or a service that participated earlier.

Read [OAuth 2.0 and OpenID Connect]({{ '/wiki/oauth-oidc-evidence/' | relative_url }}) for the roles of client, authorization server and resource server. Here the resource server is the API that receives the issued access token.

## Identify each role at the right stage

| Evidence | Stage | What it says |
| --- | --- | --- |
| `subject_token` | Exchange request | Input security token representing the party on whose behalf the request is made. The authorization server validates it according to its type and policy. |
| `actor_token` | Exchange request | Optional input token representing the party that will act. The client exchanging the tokens and this actor must be distinguished in evidence even when they are the same service. |
| `resource`, `audience`, `scope` | Exchange request | The requested target and rights. Compare those requests with the policy and actual issued token. A target can be mapped to a distinct audience identifier. |
| Top-level `sub` and `aud` | Issued token or suitable introspection response | Subject of that credential and intended audience. Apply the relevant token profile, including validation of the trusted issuer and the audience for the receiving API. |
| Outermost `act` object | Issued token or suitable introspection response | The current actor. A nested `act` is historical and RFC 8693 excludes its prior actors from access-control decisions. |
| `may_act` claim, if used | Authorization to exchange | Identifies a party that may be allowed to act for the subject. A server can consult it together with policy. Its presence alone does not show that an exchange occurred or that the API permitted access. |

`act` describes an actor's identity. Any `iss` inside it qualifies that actor identity. It does not replace the top-level token issuer. The authorization server and API must agree on how to identify principals, including what namespace applies when an actor object lacks an issuer. Do not infer identity from a display name or unqualified `sub` string. The claims alone also do not prove which client process held or presented a credential. Use request and, where configured, sender-binding evidence as well.

RFC 8693 distinguishes **delegation**, in which a current actor acts for a subject, from **impersonation**, in which the downstream credential identifies the subject as the acting entity within its granted rights. Providers and token profiles vary in the claims they issue. Absence of `act` alone does not prove that the subject directly made a request, or that impersonation or a specific exchange happened. Check the issuer's supported contract and audit records.

<figure>
  <img src="{{ '/assets/diagrams/oauth-token-exchange-actor-en.svg' | relative_url }}" width="640" height="420" alt="Subject and actor evidence enter the authorization server. The issued token goes to the downstream API, where the top-level subject and current actor inform policy. Earlier actors go only into history.">
  <figcaption>Keep issuance and resource authorization separate. Historical actors can explain a path without satisfying the API's current-actor rule.</figcaption>
</figure>

## Follow a normal delegated API request

The identifiers and timings below are fictional. There are no real tokens in the exercise.

1. At 09:00 UTC, `report-worker` authenticates to the exchange endpoint. The exchange request supplies validated input material for `user-17` as subject and `report-worker` as actor. It asks for reports API access with `report.read`. The authorization server checks permitted subjects, actors, targets and rights.
2. The authorization server issues a token for the reports API. In the issued claims view, `sub=user-17`, `aud=reports-api`, `scope=report.read` and the outer `act.sub=report-worker`. An inner `act.sub=frontend` records an earlier step under this fictional deployment's policy. The example assumes the authorization server established that history from validated evidence. A client's desired scope or submitted identity is never a substitute for issued claims.
3. At 09:01 UTC, the API validates the token under its configured profile, confirms its audience and scope, checks that the **current** actor can act for this subject on this route, and applies the object's access policy. If allowed, the API action and outcome provide separate evidence of use. An exchange success without an API decision establishes issuance only.

If the issued audience were `billing-api`, the reports API would reject it under the example policy even with `report.read` present. If the current actor were unapproved but `report-worker` appeared deeper in `act` history, searching for any matching actor would wrongly grant permission. Overbroad targets and scopes, missing issuer checks, and confusing the exchange client with the current actor are policy and investigation gaps. Correlate before attributing one to misuse.

## Collect and interpret defensive evidence

1. **Capture the exchange decision safely.** Record UTC time, issuer, environment, exchange request ID, authenticated client ID, policy version, requested resource/audience/scope, result, and identifiers the provider safely exposes for the subject, actor and issued credential. Restrict access to identity data and omit token bodies, authorization headers and client credentials. Capture actor history only when needed and permitted.
2. **Capture the API decision separately.** Preserve route, resource, UTC time, validated issuer and audience, subject, current actor, effective scope and allow/deny reason. Where supported, also keep an issuer-qualified non-secret token reference such as an approved `jti` value, or an approved correlation identifier propagated between services. Treat exchange and API request IDs as separate namespaces unless tracing proves the mapping. Token IDs can be absent, and a subject plus a nearby timestamp is weak linkage.
3. **Investigate opposite outcomes.** For exchange success followed by API denial, compare issued audience and scope, expiry and route policy. For an apparently unauthorized success, inspect the validated actor at the outer level, the issuer's mapping policy and the resource decision. Baseline known client–actor–audience combinations. Prioritise new combinations and broad requested scope alongside evidence of the actual grant and use.
4. **Respond within the proven scope.** Identify affected clients and APIs, preserve their configurations and decision logs, and coordinate changes to grants, policies or credential lifecycle with the relevant owners. RFC 8693 does not make input tokens invalid merely by exchanging them, and renewing an input does not automatically renew an output. Revocation relationships and containment must be checked against the deployed issuer and resource servers.

Introspection can expose a validated view from the authorization server, but the API still owns the decision to use it for this audience, operation and resource. See [OAuth token introspection]({{ '/wiki/oauth-token-introspection-evidence/' | relative_url }}) for response authority and freshness.

## Run the offline exercise

Use Python 3.9+ in an approved environment. [Download the Python exercise]({{ '/assets/labs/oauth-token-exchange-actor-evidence.py' | relative_url }}) and run it from its download folder.

```bash
python3 oauth-token-exchange-actor-evidence.py
```

Expect 10 `PASS` lines and `10 synthetic cases passed.` The script reviews invented claim dictionaries and a narrow example policy requiring an explicit current actor on a delegated route. It creates no credential, performs no cryptographic token validation, makes no request, and reaches no API. The input status models whether separate token validation succeeded. Its output is one authorization gate, before object-level authorization. Product claim emission, trust configuration, and revocation were reviewed only in official documentation.

If the outcomes differ, first check the simulated validation status. Then compare the issuer, audience, exact scope entries and issuer-qualified **outer** actor. In the case with an allowed prior actor and an unapproved current actor, the expected result is denial.

## Check your understanding

1. **Who acts when `sub=user-17`, the outer `act` names `report-worker`, and a nested one names `frontend`?** The user is the token subject, the worker is the current actor, and the front end is historical.
2. **The issuer granted exchange, but the API returned a denial. What happened?** Issuance succeeded. Review the credential delivered to the API and the receiving policy to explain its separate decision.
3. **Can the API permit an unapproved worker because a trusted service is present earlier in the actor chain?** No. Apply the policy using top-level claims and the current actor. Retain prior actors only for investigation.
4. **Does `may_act` show that a downstream call happened?** It can express eligibility to act. Verify exchange and resource authorization with their own logs.

Finish when you can reproduce all ten checks and write a timeline that identifies the authenticated exchange client, subject, current actor, issued target and separate API decision, marking any correlation that remains uncertain.

## Official references

Reviewed 2026-12-14. References cover the January 2020 exchange standard, the October 2021 JWT access-token profile, and the January 2025 OAuth security BCP.

- Exchange request and response. [RFC 8693 §2](https://www.rfc-editor.org/rfc/rfc8693.html#section-2)
- Current actor, nesting and eligibility. [RFC 8693 §4](https://www.rfc-editor.org/rfc/rfc8693.html#section-4)
- Resource server validation for the JWT access-token profile. [RFC 9068 §4](https://www.rfc-editor.org/rfc/rfc9068.html#section-4)
- Audience restriction and access-token privilege. [RFC 9700 §2.3](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.3)
