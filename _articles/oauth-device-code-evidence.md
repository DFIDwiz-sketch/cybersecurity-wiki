---
title: "OAuth Device Code · Trace Sign-in, Session Origin and Resource Use"
description: "Read the device authorization flow and distinguish a direct Entra sign-in, an inherited session marker and a confirmed resource action."
category: cloud
tags: [OAuth 2.0, Microsoft Entra, IAM, Conditional Access, Blue Team, DFIR]
level: Beginner
updated: "2026-12-16"
translation_url: /ko/wiki/oauth-device-code-evidence/
---

A sign-in screen can show the legitimate identity provider and successful multifactor authentication (MFA) while the user is approving a request they did not start. This chapter follows the evidence from the original request through the API. Start with [OAuth and OpenID Connect]({{ '/wiki/oauth-oidc-evidence/' | relative_url }}) if the roles are new to you.

## 1. Two screens, one authorization request

OAuth 2.0 Device Authorization Grant, often called **device code flow**, serves clients with limited input or browser capability. A meeting-room display is an example. The **requesting client** starts authorization. The user signs in and approves or declines in a browser, often on another device. An **authorization server** connects the two interactions. A **resource server**, such as an API, receives the resulting access token and makes the access decision.

| Item | Where it is used | What it establishes |
| --- | --- | --- |
| User code (`user_code`) | The displayed code that the user confirms at the verification site | Associates the browser interaction with a pending authorization request |
| Device code (`device_code`) | The requesting client holds it and uses it to check the pending request at the token endpoint | Identifies the request on the client side and must be protected |
| Verification URI and lifetime | The client directs the user to the server's verification site. `expires_in` limits the pending codes | Defines where the interaction occurs and how long the request can remain usable |
| Access and refresh tokens | The requesting client receives successfully issued tokens. A refresh token is optional | An access token is for a resource. A refresh token, if issued, can request new tokens subject to server policy |
| Entra transfer method | The issuer may carry the initial flow into later sign-in records | Describes session origin. The current request can use a different protocol |

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/oauth-device-code-evidence-en.svg' | relative_url }}" width="360" height="536" alt="A requesting client opens a pending request at the authorization server. The user reviews it in a browser. After approval the server issues tokens to the requesting client, which may present an access token to a resource API.">
  <figcaption>Figure 1. The user reviews the request in a browser. The client that started the request receives the tokens.</figcaption>
</figure>

RFC 8628 distinguishes waiting, throttling, refusal and expiry. With `authorization_pending`, the client waits at least the advertised interval between polls (five seconds if absent). With `slow_down`, it adds five seconds to the interval for that and later polls. A denial (`access_denied`) or expired device code (`expired_token`) ends polling for that request. These are protocol results and do not necessarily have corresponding entries in an exported Entra sign-in table. The pending-code lifetime and the lifetime of an issued token are different timers.

## 2. Read the normal path before investigating misuse

In a fictional company, a room display starts pairing at 08:00 UTC. The room operator recognizes their display and checks the app and account on a trusted second device. Entra records a successful sign-in. The display receives an access token, and the calendar service records a read of that room's availability at 08:01 UTC. A room inventory, approved pairing ticket and resource audit record explain the sequence. The browser and client can have different egress IPs. That difference by itself cannot distinguish legitimate pairing from misuse.

The same separation creates risk when someone is induced to approve another party's request. The legitimate provider can authenticate the user successfully, and the code can still refer to a client the user did not intend to authorize. An MFA success proves that a factor was satisfied or previously satisfied under policy, depending on the record. It does not establish which physical device initiated the flow or whether the activity was authorized by the user. Microsoft's February 2025 campaign analysis documents this abuse in the wild. Use it as historical context. An application name, IP, or protocol match alone cannot establish attribution.

## 3. Collect three kinds of evidence

| Question | Evidence to keep | Boundary of the conclusion |
| --- | --- | --- |
| What authenticated now? | Tenant and user IDs, app and resource identifiers, current `AuthenticationProtocol`, UTC event time, sign-in result, authentication details, and policy details | `deviceCode` identifies the observed grant family. Success at this layer leaves resource use unproven |
| How did this session start? | `OriginalTransferMethod`, sign-in/session identifiers, and the original sign-in if retained | A marker may carry forward on refresh. It cannot establish that the user entered a code again |
| What did the resource do? | Service audit source, UTC time, operation and object, result, and a matching token or request identifier documented for both sides | An exact verified linkage supports that operation on that path. Similar times and account names alone are leads |

In Entra, work from both interactive and non-interactive user sign-ins. Preserve raw records and note the workspace, tenant, time range, coverage and export time. Record the missing log categories or fields explicitly. If you have a downstream audit log, verify the namespace and meaning of a shared identifier first. Entra's `CorrelationId` is helpful within its documented scope. A service's similarly named field can refer to a different identifier. Use tenant, app, resource, account, operation, and time to narrow candidates before making a linkage. Never include codes or token values in a ticket or dataset.

### Find candidate records in Log Analytics

The KQL example is for a workspace receiving **both** Entra sign-in categories as `SigninLogs` and `AADNonInteractiveUserSignInLogs`. Confirm table visibility, authorized query access, field availability, retention and actual values in that workspace. If a table is absent, query the available table and explicitly record the coverage gap. Entra's current-grant field documents `deviceCode`. Microsoft Graph's beta sign-in schema documents `deviceCodeFlow` for session origin. Verify how your export represents the latter before relying on that branch. `TimeGenerated` selects a workspace time window, and `CreatedDateTime` gives the sign-in time. Widen the query for delayed ingestion. This is a discovery filter, so unknown or missing origins do not appear in the results. Query those rows separately for coverage.

```kusto
union withsource=SourceTable SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated >= ago(7d)
| extend Evidence = case(
    AuthenticationProtocol =~ "deviceCode", "direct-device-code",
    OriginalTransferMethod =~ "deviceCodeFlow", "carried-device-code",
    "other")
| where Evidence != "other"
| project CreatedDateTime, TimeGenerated, SourceTable, AADTenantId, UserId,
          AppId, ResourceDisplayName, IPAddress, AuthenticationProtocol,
          OriginalTransferMethod, Evidence, ResultType, ConditionalAccessStatus,
          CorrelationId, SessionId
| order by CreatedDateTime desc
```

Record any successful result as a **sign-in outcome**. Open the Conditional Access tab of the actual event for the specific policy and inspect whether it was enforced. A report-only result estimates what that policy would have done. Another enabled policy can affect the actual decision. Entra can apply authentication-flows policy on later requests from a protocol-tracked session. If a refresh attempt is unexpectedly blocked, check the original transfer method and the policy match before interpreting it as a fresh device authorization. The KQL was reviewed against Microsoft documentation. It was not executed in an Entra workspace.

## 4. Triage, contain and verify

1. Verify the business context through a trusted channel. Ask whether the user initiated the request, on which approved device and at what time. Compare the app and resource IDs against the approved workflow and preserve any user report separately.
2. Check whether a resource action is attributable to the suspicious session. Use the operation, target, result and documented join key. A later success from the same account can belong to another session. Prioritize corroborated unauthorized operations and explicitly mark logs that are missing.
3. Coordinate containment with identity and resource owners if evidence warrants it. Preserve the relevant records, assess access grants and app activity, and use the incident process for session revocation. Verify refresh and access outcomes independently for each affected resource. See [Entra session revocation]({{ '/wiki/entra-session-revocation-evidence/' | relative_url }}).
4. Review current policy against legitimate device dependencies. Microsoft documents blocking device code flow where it is unnecessary. Inventory authorized uses, review report-only results, and test enforcement and any scoped exception in an approved environment before changing production. Some legitimate room equipment and device registration flows may be affected.

## 5. Approved offline exercise

Download [the Python device code evidence exercise]({{ '/assets/labs/oauth-device-code-evidence.py' | relative_url }}) and run the following in a directory you control with Python 3.9 or newer. The eight fixtures are fictional observations. The script runs offline, never initializes authentication, and contains no usable codes or tokens. The reference in each fixture stands for a non-secret key already established to match across these fictional sources. An `Action` row represents an operation present in the synthetic resource audit. The exercise evaluates the linkage, independent of the sign-in's actual policy result.

```sh
python3 oauth-device-code-evidence.py
```

| Cases | What to compare |
| --- | --- |
| A and B | Both link to a resource operation. A saw the grant directly. B saw a different current grant with a carried session origin |
| C, E and H | A different token reference, tenant, or user breaks the claimed link |
| D and G | Neither has a resource audit row in the fixture. Only G has evidence for device-code session origin |
| F | No device-code signal and no token reference. Two empty references cannot be treated as a match |

Expect `8/8 synthetic cases matched.` If the file fails to open, check the current directory and the filename. If values differ after editing, compare the evidence flags with the table and restore the downloaded fixture. The Python exercise was executed with fictional records. To validate product coverage separately, use an organization-approved lab in your own test tenant with approved test accounts and devices, a legitimate pairing and a harmless resource read. Check that both sign-in categories and resource audit are exported, and record enforcement from the actual policy. Do not use real user approvals as test input.

## 6. Check your reasoning

1. **A later event has `deviceCodeFlow` as its origin, while the current grant is different. Did someone enter a new code?** The evidence identifies how the session started. Locate a direct event or approved device record before claiming a new code entry.
2. **A success row and API read occur a minute apart for the same user. Can you attribute the read to that session?** Use a documented shared identifier and compatible tenant, account and resource context. Treat timing as a lead.
3. **Report-only would have blocked a familiar room display. Was its API access stopped?** Check enabled policy results and resource audit. The report-only observation informs impact assessment.
4. **The workspace returns zero candidates. Is use ruled out?** Verify both exports, time and schema coverage, actual column values, and whether source logs were retained.

Complete the chapter when you can explain who gets the tokens, reproduce the eight results, and show which record would establish an operation. Continue with [Entra sign-in investigation]({{ '/wiki/entra-signin-evidence/' | relative_url }}) or [OAuth token introspection]({{ '/wiki/oauth-token-introspection-evidence/' | relative_url }}).

## Official references

Reviewed 2026-12-16.

- [RFC 8628, sections 3 and 5](https://www.rfc-editor.org/rfc/rfc8628.html#section-3) · August 2019. Device grant flow, polling and security considerations.
- [Microsoft Learn, Authentication flows in Conditional Access](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-authentication-flows) and [Block authentication flows](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-authentication-flows) · Current guidance reviewed in December 2026. Protocol tracking, device registration considerations, and deployment planning.
- [Azure Monitor interactive table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs), [non-interactive table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadnoninteractiveusersigninlogs), and [Microsoft Graph beta sign-in schema](https://learn.microsoft.com/en-us/graph/api/resources/signin?view=graph-rest-beta) · December 2026 schema review. Check the actual connector export separately.
- [Microsoft Threat Intelligence, Storm-2372](https://www.microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign/) · February 2025 reporting and updates. A historical investigation of misuse, with product guidance kept in the current documentation above.
