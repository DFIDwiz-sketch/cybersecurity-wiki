---
title: "WebAuthn Attestation · Verify What Was Trusted at Enrollment"
description: "Read the attestation statement, trust path, policy decision and credential binding as separate pieces of enrollment evidence."
category: cloud
tags: [Passkeys, WebAuthn, FIDO2, IAM, Blue Team, DFIR]
level: Intermediate
updated: "2026-12-16"
translation_url: /ko/wiki/webauthn-attestation-evidence/
---

A security key can be genuine and still be enrolled through an unauthorized account recovery. A public site can also legitimately accept a passkey with no proof of its manufacturer. This lesson shows how to distinguish the account decision, authenticator provenance and the actual creation of a credential binding. Start with [passkey sign-in evidence]({{ '/wiki/passkey-signin-evidence/' | relative_url }}) if you are new to WebAuthn.

## 1. What does attestation prove?

The **relying party (RP)** is the service that registers and later verifies a credential. The **authenticator** creates the credential key pair. The **client**, usually a browser and platform together, mediates enrollment and controls how attestation is conveyed. A **credential binding** links the credential ID and public key to an account at the RP. A subsequent sign-in uses that key to verify a fresh assertion.

**Attestation** is evidence about a newly created credential and its authenticator. Depending on the format, a signature binds the credential and ceremony context. An independently trusted attestation authority can vouch for characteristics such as the model or provider, subject to the format and trust policy. **AAGUID** is a 128-bit authenticator type identifier, commonly shared by units of the same model. Its value can help find metadata. Its authenticity needs supporting attestation, and the identifier does not ordinarily identify one physical device.

| Observation | What it can establish | Evidence still needed |
| --- | --- | --- |
| RP requested `direct` or `enterprise` | The RP's preference at registration | Returned statement, verification and policy result |
| Returned `fmt: none` | The object carries no attestation statement | Account authorization and basic registration checks still matter |
| Valid self attestation | The new credential key signed the relevant data for the format | Independent proof of model or provider |
| Valid statement and trusted path | Provenance within the scope of the accepted authority and format | Relevant status, enrollment authorization and a committed binding |
| Credential binding committed | The RP stored the credential for the account | Subsequent assertion verification and application access |

## 2. Follow one workforce enrollment

![Four stages of enrollment: authorize the account and issue a challenge, verify the registration context, evaluate attestation and policy, then confirm the stored binding.]({{ '/assets/diagrams/webauthn-attestation-evidence-en.svg' | relative_url }})

*The relying party records each stage. Failure or unavailable evidence at one stage changes what an analyst can conclude about the others.*

1. A newly issued security key is registered to an authorized test employee. The RP creates an expiring, one-time challenge and binds it to the enrollment transaction, intended account and current policy. The browser invokes credential creation. The registration response includes client data and a CBOR-encoded attestation object. The object holds authenticator data, a format identifier (`fmt`) and a format-specific statement (`attStmt`).
2. The RP checks the ceremony type (`webauthn.create`), challenge, expected origin, RP ID hash, user-presence flag and user-verification flag when required. It also checks the credential key and algorithm and prevents an existing credential ID from being bound again. The RP ID is the credential's domain scope. The origin is the web caller's scheme, host and port where applicable.
3. For a returned statement, the verifier follows the **returned format's** procedure. For example, packed attestation uses a signature over authenticator data followed by the hash of the exact serialized client data bytes. With certificate-backed packed attestation, the verifier uses the attestation certificate key, then evaluates the returned path against acceptable anchors. With packed self attestation, the verifier uses the credential public key. The `packed` label alone does not tell these modes apart.
4. The service applies its policy to the verified result, then stores the account-to-credential binding on success. An audit entry for the completed write is stronger evidence than a policy allow or a browser confirmation alone. If the app later opens a session, corroborate that in a separate sign-in transaction.

### Request preferences and returned evidence

| Preference | Meaning at the RP | What to check |
| --- | --- | --- |
| `none` | Provenance information is unnecessary for this ceremony | The default. The client can remove attestation, and a self statement may still be conveyed. |
| `indirect` | The RP prefers verifiable attestation and allows client mediation | Verify whatever is actually returned. A verifiable result is not guaranteed. |
| `direct` | The RP prefers the statement generated by the authenticator | Validate the format, signature and any relevant trust path. |
| `enterprise` | A controlled deployment requests attestation that can identify an individual authenticator | The client or authenticator configuration must permit conveyance for the RP ID. Protect any identifying value. |

Two trust chains may be involved. A FIDO Metadata Service (MDS) signature authenticates the **metadata BLOB** using a configured metadata-signing anchor. Attestation roots listed in verified metadata or established by policy are used separately to evaluate the **authenticator's certificate path**. Record the BLOB serial and freshness information, the metadata entry used and the status scope. A status can apply to a model, certificate or batch and may have a relevant effective date. A valid old signature does not establish that the status was current at enrollment.

## 3. Abuse, collection and response

An unauthorized registration may add a real authenticator during an account takeover or an improperly approved recovery. A model-list error can also misclassify unsupported or unattested credentials as approved. A stale metadata refresh or a weak trust-anchor configuration can leave a verifier accepting credentials whose provenance should have been reviewed. Separate these mechanisms before responding.

- **Collect at the enrollment service.** Enable audit for registration start, ceremony verification, policy outcome and credential creation or removal. Record UTC, RP or tenant scope, a transaction ID, account and credential references, initiator and enrollment path, policy revision, requested preference, returned format/type, and verifier outcome. Where available, record the attestation anchor reference, metadata serial and age, status scope and the committed write result. Prefer pseudonymous references and reason codes. Restrict raw enrollment payloads and any device-identifying fields. Never log private keys or session secrets.
- **Correlate recovery and policy changes.** Join by stable account and tenant, then use the transaction ID within that scope for registration records. Compare new bindings after recovery with approvals and audit history. For a burst of provenance failures, group by RP, verifier version, policy revision, metadata freshness and supported client population. A drop in successful enrollment after a rollout is also consistent with configuration or compatibility problems.
- **Respond to the observed stage.** If unapproved binding is confirmed, preserve evidence, disable the suspect credential according to the response procedure, verify the remaining enrollment and recovery methods, and check sessions and resource access separately. For a status change, scope existing registrations by affected batch or certificate, date and policy before deciding on re-enrollment. An attestation key compromise undermines confidence in provenance and does not by itself establish that users' separate credential keys were extracted.

**Product example.** Microsoft Entra's passkey configuration guide separates attestation enforced at registration from AAGUID restrictions that can affect registration and authentication. Turning on attestation later does not by itself block sign-in with a previously registered unattested passkey. Check the applicable passkey profile and audit coverage. The vendor's documented credential provenance preview describes the identity-verification journey separately from device/provider attestation. Treat each as a distinct field and use the recorded operation when available.

## 4. Offline defense validation

[Download the JavaScript exercise]({{ '/assets/labs/webauthn-attestation-review.js' | relative_url }}). With Node.js installed, run the following command from the download directory. The exercise uses fictional normalized events only. It performs no WebAuthn exchanges, certificate validation or network requests. The sample managed profile requires independent attestation. The sample public profile accepts none or valid self attestation, while this exercise rejects an untrusted statement and defers when required metadata is stale. These are local exercise decisions.

```sh
node webauthn-attestation-review.js
```

| Case | Expected judgment | Decisive evidence |
| --- | --- | --- |
| R01 | Registered with attestation | Trusted path, allowed status and same-scope binding |
| R02 | Registered without provenance | Public policy accepts none and the write is observed |
| R03 | Denied, provenance required | Valid self statement under the managed policy |
| R04 | Denied, untrusted statement | Trust path was not accepted |
| R05 | Deferred for metadata | Stale metadata in the managed policy |
| R06 | Denied by status policy | Compromise report applies to the batch in this case |
| R07 | Denied at ceremony | Origin failed despite favorable provenance fields |
| R08 | Eligible, write unconfirmed | The matching ID appears only in a different RP scope |

Expect eight case lines and `Passed 8 fictional enrollment cases.` A Node error before the first case calls for checking the file name and runtime. If R08 is reported as registered, compare both scopes before trusting the join. If R05 is treated as a known bad authenticator, distinguish a stale snapshot from a positive status match. Only the offline logic was executed for this chapter. For an authorized product comparison, use an existing test RP and disposable account, perform one ordinary enrollment with a supported authenticator and compare policy, verification and storage records. Keep that product observation separate from the exercise.

## 5. Knowledge check and completion

1. **The RP requested enterprise attestation and the credential was created. Was the device uniquely identified?** Check the returned evidence, the applicable RP-ID configuration and what the verified format actually establishes.
2. **A trusted enrollment appears immediately after unapproved recovery. What remains unresolved?** The authenticator may be genuine. Investigate who authorized the binding and whether it led to a session.
3. **A new metadata report covers some batches under an AAGUID. Which bindings are affected?** Use the report's certificate or batch scope and effective date with stored enrollment evidence. The model label alone can include unaffected keys.
4. **The browser reports completion but the server write log is absent. Is registration confirmed?** Preserve the transaction context and check the credential store or correlated audit. A missing event could be a visibility gap.

Finish by explaining R03, R06 and R08 with one observed field, one conclusion and one remaining uncertainty each.

[Previous · Passkey sign-in evidence]({{ '/wiki/passkey-signin-evidence/' | relative_url }}) · [Next · Entra sign-in evidence]({{ '/wiki/entra-signin-evidence/' | relative_url }}) · [Related · Certificate validation]({{ '/wiki/certificate-validation/' | relative_url }})

## Official references

Reviewed December 16, 2026. Product coverage and policy fields depend on the deployed configuration.

- W3C Level 3 Recommendation, August 25, 2026. Conveyance preferences, attestation, registration verification and privacy. The 2021 Level 2 text is an earlier baseline. [Level 3](https://www.w3.org/TR/2026/REC-webauthn-3-20260825/) · [Level 2](https://www.w3.org/TR/webauthn-2/)
- FIDO Alliance Metadata Service 3.1.1 Proposed Standard, January 5, 2026. Metadata BLOB validation, caching and status report scope. [FIDO MDS](https://fidoalliance.org/specs/mds/fido-metadata-service-v3.1.1-ps-20260105.html)
- NIST SP 800-63B-4, July 2025. Attestation and syncable authenticators in federal enterprise and public-facing contexts. [Authenticators](https://pages.nist.gov/800-63-4/sp800-63b/authenticators/)
- Microsoft Entra passkey guidance, including the November 17, 2026 method overview. [Configuration](https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-authentication-passkeys-fido2) · [Method overview](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-authentication-passkeys-fido2)
