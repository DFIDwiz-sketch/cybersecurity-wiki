---
title: "SCIM Deprovisioning · From Account Disable to Access Denial"
description: "Follow an offboarding change from the provisioning job to the SCIM account and the SaaS session. Classify twelve fictional cases offline."
category: cloud
tags: [SCIM, Identity, Microsoft Entra ID, SaaS, Audit Logs, Blue Team]
level: Beginner
updated: "2026-12-12"
translation_url: /ko/wiki/scim-deprovisioning-evidence/
---

When someone leaves an organisation, a provisioning job can report a successful disable while a browser that was signed in earlier still reaches the SaaS application. Investigate the provisioning job, the target account and the specific access attempt as three separate records.

[Previous · SAML SSO evidence]({{ '/wiki/saml-sso-evidence/' | relative_url }}) · [Next · Entra session revocation and resource evidence]({{ '/wiki/entra-session-revocation-evidence/' | relative_url }})

## 1. SCIM, sign-in and sessions

**SCIM** (System for Cross-domain Identity Management) defines a schema and HTTP API for provisioning identities. A **provisioning client** reads a source directory and sends changes to a **service provider**, the target SCIM service. **Deprovisioning** is the removal or disabling of accounts when they should no longer have access. SAML or OpenID Connect handles sign-in or federation in a different flow. An app may establish its own browser session after federation, and the app's handling of that session depends on its own controls.

| Evidence | What it describes | What still needs a check |
| --- | --- | --- |
| Source directory or assignment audit | A change to the source user, assignment or scope | Whether the connector processed it, and which target object it matched |
| SCIM write response | The target's API result for a particular operation | Current target state and any other target account for the same person |
| Scoped read of SCIM user | The returned account and attributes at the observed time | How sign-in and existing sessions are enforced in the application |
| Application access audit or approved session check | An access decision for the observed account, action, time and session | Other sessions, local credentials and separate access paths |

<figure>
  <img src="{{ '/assets/diagrams/scim-deprovisioning-en.svg' | relative_url }}" alt="Trace the source offboarding event to the SCIM response, read the matching target account in the correct tenant, then check a specific application session separately.">
  <figcaption>A provisioning result, an account state and a session decision each need their own evidence. <a href="{{ '/assets/diagrams/scim-deprovisioning-en.svg' | relative_url }}">Open the full-size diagram</a>.</figcaption>
</figure>

## 2. Identify the account and distinguish disable from delete

The target assigns the SCIM `id`, a stable identifier within that provider's resource scope. The provisioning client can supply an `externalId` from its own scope. Check the configured mapping before treating it as a copy of the source object's ID. Email or `userName` can change or be reused. For investigations, record the source tenant and object ID, target tenant and application, and the exact SCIM user ID. Include an app-native user ID if the application logs use a different identifier.

- **Disable.** The core User schema defines `active` as a Boolean administrative state whose concrete interpretation is up to the provider. With Microsoft Entra's SCIM provisioning, a disable requests `active=false`. Verify the specific connector's operation and configured mapping. A normal successful PATCH can return `200 OK` with a representation or `204 No Content` without a body. When response attributes are explicitly requested as described in RFC 7644 section 3.5.2, the successful response must be 200. Check the actual request before interpreting an empty response.
- **Delete.** A successful SCIM DELETE returns 204. The provider can retain the resource internally, but subsequent operations on that previously deleted resource must return 404 and queries must omit it. A 404 is meaningful in the correct tenant and route with an appropriate credential and the exact ID. It does not attest to physical erasure or retention policy.
- **Read-back.** A later successful read with the matched ID and JSON Boolean `false` supports an inactive state at that observation time. A missing attribute or the string `"false"` does not verify the Boolean. A 404 after PATCH does not by itself explain whether the account was deleted, hidden by the product or sought in the wrong context.

## 3. Follow a normal offboarding case

In this fictional example, source identity `user-src-17` was removed from the assignment of the Reports application at 09:00 UTC. The service's provisioning job processes the change at 09:07 UTC. Its matching step identifies Reports tenant `reports-test` and SCIM user `u-app-42`. The target returns 204 for a disable. At 09:09 UTC, a read in the same target tenant shows the intended user as inactive.

```text
Fictional evidence excerpt
09:00Z  Source assignment removed     user-src-17 / Reports
09:07Z  Disable result                reports-test / u-app-42 / PATCH 204
09:09Z  SCIM read-back                reports-test / 200 / {"id":"u-app-42","active":false}
09:12Z  Application access audit      reports-test / same user / existing test session / protected read denied
```

The final line supports denial for the observed session and protected action. A sign-in rejection for a new browser would answer a different question. A cached page or visible menu alone does not demonstrate that the service still authorised a request for protected data.

## 4. Collect, detect and respond

Check the following in order. Use the effective source scoping and attribute mappings when interpreting any provider status. Microsoft Entra records provisioning results and steps in **Provisioning logs**. A `Skipped` result can have several explanations, including scope. Review the step details and application job status before deciding whether the user was ever matched or a write was attempted.

1. **Source.** Collect the authorised offboarding or assignment change, actor, event time, source ID and desired target apps. Keep service identity changes and app-local administrators in scope where relevant.
2. **Provisioning.** Preserve job and change identifiers, action, reported status, match and update steps, target identifier, and connector and retry state. Keep clock and time zone information. If available, use a redacted connector or target audit to confirm the same SCIM request and response, including the method, scoped route, response code and operation. Exclude bearer tokens, session cookies and unnecessary attributes from exported evidence.
3. **Target.** Read the user through a permitted target admin or SCIM interface. Confirm application and tenant, identity, attribute type and observation time. Inspect app-native records if the connector view differs from the application's account state.
4. **Access.** Where approved, use a controlled test account and an already established test session to request a harmless protected resource. Record the app-side result tied to the account, session, endpoint and time. Check new sign-ins separately. If a response can come from browser cache, record an app-side audit or other evidence of the protected server request.

Review offboarding cases in which a target write fails, repeats unusually, is absent after the expected provisioning window, or appears acknowledged while an authoritative read still returns an active account. Use the connector's configured cadence and target retry behaviour to set the review window. Check for accidental mappings or duplicate local accounts before treating the anomaly as malicious. A stale account, an app-native credential or an existing session can retain access when controls only cover federated sign-in. A compromised provisioning identity can also affect which accounts are changed, so verify scope and actor against the approved workflow.

If an approved check or independent audit confirms continued unauthorised access, coordinate immediate target-side controls with the app owner, including the app's supported session revocation and account controls. Preserve the provisioning, read-back and application evidence. Record and verify the scope of containment before marking the case resolved.

## 5. Offline defensive validation

Use the [Python lab file]({{ '/assets/labs/review-scim-deprovisioning.py' | relative_url }}){: download="review-scim-deprovisioning.py" } with Python 3.10+ in a sandbox you control. It uses the standard library, opens no network connections and contains only fictional in-memory observations. The lab models triage logic for already correlated observations. It is not a SCIM server or client and does not validate target-specific session policy.

```bash
python3 review-scim-deprovisioning.py
```

The cloud run used Python 3.12.16 and returned `12/12 fictional cases matched.` The expected outputs distinguish an acknowledgement without a read, inactive read-back, a tenant or account mismatch, incorrect attribute type and an observed existing-session decision. For a negative control, copy the file and change the user `id` in the initial `disabled = Observation(...)` fixture to `u-app-99`. Keep the expected outcomes unchanged. The matching inactive read case should fail and the program should exit 1. Restore the original and check that all twelve pass. If your own records disagree, compare the target tenant and ID, capture time and raw JSON attribute type before revising a finding.

## 6. Check your understanding

1. **Does PATCH 204 establish that an existing app session is dead?** It is the target's successful SCIM response. Check the matching account's state and the application's handling of the specific existing session.
2. **What does DELETE 204 followed by a correctly scoped 404 show?** The target acknowledged resource removal and then reported the resource as absent through that API. Internal retention and existing sessions require separate evidence.
3. **Why do a 200 response with the wrong ID and one with the string `"false"` fail to verify the expected state?** Proper scope and identity are prerequisites for the observation. The SCIM `active` field uses a Boolean.
4. **Why can a skipped event appear for an already unassigned user?** A provisioning service can see changes for identities outside its scope. Inspect steps, match status and actual target action before inferring what happened.

**Completion criterion.** Pass all twelve cases, reproduce the ID mismatch failure, and explain which independent app-side record would prove denial for one existing session.

## Official references

Reviewed 2026-12-12. The protocol and core schema references are the September 2015 SCIM specifications. The Microsoft guidance describes the Entra provisioning service and logs available in the reviewed documentation. Live Entra connectors and SaaS sessions were reviewed in documentation. The executed exercise used fictional observations.

- [RFC 7643 · SCIM core schema, common IDs and User attributes](https://www.rfc-editor.org/rfc/rfc7643.html)
- [RFC 7644 · SCIM protocol, PATCH and DELETE](https://www.rfc-editor.org/rfc/rfc7644.html#section-3.5.2)
- [Microsoft Learn · How application provisioning works and deprovisions accounts](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/how-provisioning-works#deprovisioning)
- [Microsoft Learn · Provisioning logs](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-provisioning-logs)
