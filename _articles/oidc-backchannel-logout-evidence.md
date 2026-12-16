---
title: "OpenID Connect Back-Channel Logout · Verify Which Sessions Ended"
description: "Trace a logout notice from the provider to application session state and verify twelve offline session-matching cases."
category: cloud
tags: [OpenID Connect, Logout, Identity, Session Management, Blue Team, DFIR]
level: Beginner
updated: "2026-12-17"
translation_url: /ko/wiki/oidc-backchannel-logout-evidence/
---

A user signs out of the identity provider. One app returns to sign-in, a second still accepts its existing session, and a background request can still reach the API. Step through three decisions: which relying party received a valid logout notice, which local session ended, and what the protected resource accepted afterward.

## 1. Know who sends which request

The **OpenID Provider (OP)** authenticates the user. The **relying party (RP)** is the application that consumes the OP's identity result. A browser can keep an OP session and a separate RP session. An API can also accept an OAuth access token on its own terms. These states have separate lifetimes. For sign-in context, see [OAuth and OpenID Connect]({{ '/wiki/oauth-oidc-evidence/' | relative_url }}).

| Mechanism | Sender and destination | Evidence to request |
| --- | --- | --- |
| RP-initiated logout | The application directs the user agent to the OP's logout endpoint. | Browser request and OP logout outcome. |
| Front-channel logout | The OP uses the browser to reach registered RP logout URLs. | Browser delivery and RP action. Browser restrictions can affect access to RP state. |
| Back-channel logout | The OP posts a signed Logout Token directly to the RP. | OP delivery attempt, RP validation and application session-store change. |
| OAuth token revocation | An OAuth client requests revocation at the authorization server. | Revocation outcome and later acceptance or rejection at the resource. |

Back-channel support can be advertised with `backchannel_logout_supported`. The RP registers a `backchannel_logout_uri`; the OP posts form-encoded `logout_token` there. The OP may advertise session-ID support and the RP can require `sid` in registration. Confirm both parties' effective settings. The direct request does not need a browser cookie to identify the session.

<figure>
  <img src="{{ '/assets/diagrams/oidc-backchannel-logout-evidence-en.svg' | relative_url }}" alt="The provider sends a signed Logout Token to the registered app endpoint. The app validates it and clears matching local sessions. A separate protected request verifies the following access decision." width="360" height="330">
  <figcaption>Record delivery, validation, session state and access at the point where each decision occurs.</figcaption>
</figure>

## 2. Follow a normal sign-out across two app sessions

In this fictional example, the reports app has two sessions for `user-42` from issuer `https://id.example.test`. The OP's opaque session IDs are `op-session-A` and `op-session-B`. They are associated with the correct issuer and client when the RP creates the sessions.

1. The user ends session A at the provider. The OP delivers a Logout Token addressed to the reports client. Do not infer delivery from an OP sign-out screen alone.
2. The RP validates the token and looks up the approved issuer, intended client and `sid`. If both `sub` and `sid` are present, the sample app confirms that the session maps to both. If only `sub` is present and registration permits it, the intended scope is the user's sessions at that RP for that issuer.
3. The RP clears session A's local state. B remains active in this fixture. The OP can treat an HTTP 200 response, or a framework's 204 success response, as success. The specification considers an already logged-out user a successful outcome as well.
4. Evaluate an authorised follow-up with A's existing browser session on the reports app. Then test the relevant API resource separately. Removing a local session does not itself demonstrate that an access token is no longer accepted. The specification recommends revoking refresh tokens issued without `offline_access` for a session being logged out, and normally retaining those issued with it. Confirm the deployment's actual behavior.

## 3. Read the validation and failure evidence

A **Logout Token** is a signed JWT with a specific purpose. Inspect the RP's validation decision, using the issuer and signing keys already bound to the integration. The signed token contains `iss`, `aud`, `iat`, `exp`, `jti`, an `events` object with the back-channel logout event, and at least one of `sub` or `sid`. `nonce` is prohibited. Explicit `typ: logout+jwt` is recommended. The published specification describes required and optional checks. Keep the expected algorithm and keys tied to the registered configuration. Use separate JWT validation rules for each token purpose and see [issuer binding]({{ '/wiki/oidc-issuer-binding-evidence/' | relative_url }}) for how that trust starts.

| Observation | First check | Limit |
| --- | --- | --- |
| OP audit says sign-out completed | Did the OP attempt the registered RP callback, and did it reach the intended RP? | This proves an OP-side event within the audited scope. |
| RP returns 400 for a logout request | Inspect the recorded reason and whether the application saw it. The protocol uses 400 for an invalid request or a failed logout. | A proxy or application can also emit 400. Status alone cannot identify why. |
| RP logs a successful validation but ends zero sessions | Check whether the session already ended, whether the mapping was persisted, and whether the correct app store was queried. | Validation does not identify a session-store mutation. |
| RP says it ended the session, but API still succeeds | Identify the actual credential used and check policy and expiry at that resource. | Browser and API evidence need separate timelines. See [Entra session revocation and resource evidence]({{ '/wiki/entra-session-revocation-evidence/' | relative_url }}). |

Mismatched issuers, audiences and event types can reflect a configuration error, delayed delivery, key rotation or an invalid notice. Treat repeated identifiers as a signal to investigate documented retries and token age. Checking recently seen `jti` values is optional in the specification. Design local processing so a repeated delivery does not repeat an already completed state change, and preserve the ability to distinguish a retry after an interrupted change. A key or signature problem is not evidence of an intrusion by itself.

## 4. Collect, detect and respond by stage

| Stage | Minimum useful fields | Where the evidence comes from |
| --- | --- | --- |
| Provider send | UTC time, configured issuer, target client and registered endpoint identity, correlation ID, attempt, response or transport outcome. | OP audit or delivery telemetry, where enabled. |
| RP receive and validate | UTC time, known client and issuer scope, local request ID, validation stage/reason, configuration revision, and clock or key-cache context where relevant. | RP application and ingress records. Do not assume the proxy saw the validation decision. |
| Session effect | Sanitized session correlation ID, match count, end time and store result. Note cache or replica context when multiple nodes participate. | RP session-store and application logs. |
| Resource consequence | Follow-up operation, credential class, result, resource and timing. | Protected app or API audit from an authorised test session. |

Avoid logging a raw Logout Token, bearer token, browser cookie or unnecessary subject data. Use an approved internal correlation identifier or appropriately keyed pseudonym. Capture validation failures without echoing untrusted claim values into shared logs. For detection, compare OP sends against RP receives, valid notices against store outcomes, and store outcomes against approved test access. Treat a logging or retention gap as an unknown stage.

In a **synthetic** incident timeline, the OP sends at `03:11:20Z`. Ingress logs 200 at `03:11:21Z`, while the RP records zero affected sessions. An authorised follow-up with the pre-existing app session still succeeds. The app logs show that one replica lost the session mapping during rollout. Preserve the access and rollout evidence, correct the mapping or state propagation, and verify the existing app session and resource behavior separately.

## 5. Practise with twelve offline cases

[Download the Python exercise]({{ '/assets/labs/oidc-backchannel-logout-evidence.py' | relative_url }}). Python 3.8+ is sufficient. The input contains fictional session rows and validation decisions already transcribed from an imaginary upstream stage. It changes only in-memory sets, sends no requests, and has no live token, key or provider configuration.

~~~sh
python3 oidc-backchannel-logout-evidence.py
~~~

Cases 1–5 compare session, subject, client and issuer scope. Cases 6–8 cover mismatched mapping, a repeat after removal, and required `sid`. Cases 9–12 verify that upstream validation failures or missing selectors leave state unchanged. Predict which rows remain before running. If the output differs, compare the fixture's issuer/client pair, selectors and active set. A `no active match` worksheet result is a state observation. HTTP response handling is outside the exercise.

All twelve cases ran under Python 3.12.16. The worksheet exercises local session matching. JWT signature validation, an HTTP endpoint, distributed sessions and any identity provider product were outside execution verification.

## 6. Check your understanding

1. **Can the same `sid` from two issuers be treated as one session?** No. `sid` is issuer-scoped. Use the trusted issuer and target app context in the mapping.
2. **What changes if the token provides `sub` without `sid`?** When registration permits it, the intended scope is that subject's sessions at this RP for the issuer.
3. **Does a 200 prove at least one row was removed?** No. The user may already be logged out. Check the application and store evidence.
4. **Does a successful RP logout terminate all API access?** The resource evaluates the presented credential. Verify its decision separately.

Completion means classifying all twelve cases and recording an OP attempt, RP validation, local state and follow-up resource outcome separately in an investigation note.

## Official references

Reviewed 2026-12-17.

- [OpenID Connect Back-Channel Logout 1.0, errata set 1](https://openid.net/specs/openid-connect-backchannel-1_0.html) · December 2023 corrected final text, sections 2.1–2.8 and 4.1.
- [OIDC RP-Initiated Logout](https://openid.net/specs/openid-connect-rpinitiated-1_0.html) and [Front-Channel Logout](https://openid.net/specs/openid-connect-frontchannel-1_0.html) · September 2022 final texts.
- [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725.html) · February 2020 JWT Best Current Practices, especially issuer, audience and token-type separation.
- [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009.html) · August 2013 OAuth token revocation protocol.
