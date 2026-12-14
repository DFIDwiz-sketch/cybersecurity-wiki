---
title: "Microsoft Entra Service Principals · Verify a Credential Rotation"
description: "Trace an app credential from directory change to sign-in and API outcome, and test ten fictional rollout cases."
category: cloud
tags: [Microsoft Entra ID, Service Principals, Cloud Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-14"
translation_url: /ko/wiki/entra-service-principal-credential-evidence/
---

**Learning path** · [Entra sign-in investigation]({{ '/wiki/entra-signin-evidence/' | relative_url }}) → service principal credential rotation → [managed identity evidence]({{ '/wiki/azure-managed-identity-evidence/' | relative_url }}) · [Key Vault operation evidence]({{ '/wiki/azure-key-vault-read-evidence/' | relative_url }}).

A scheduled job should switch to a new certificate. The change ticket says the certificate was added. The resource still reports successful reads. To verify the switch, identify which principal authenticated with which credential after the rollout, and check the resource operation independently. Either result by itself leaves part of the question open.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/entra-service-principal-credential-evidence.en.svg' | relative_url }}" width="600" height="360" style="max-width:100%;height:auto" alt="Three layers of evidence: directory audit for credential change, workload sign-in for credential use, and resource log for the API result.">
  <figcaption>A recorded credential change, a successful sign-in, and a successful resource operation establish different facts.</figcaption>
</figure>

## Start with the right identity

An **application object** describes the registered app in its home tenant. Its **application/client ID** identifies that app. An application **service principal** is its local representation in a tenant. Two tenants can use the same app ID with different service principal object IDs. Use the source tenant and the local principal object ID to scope the investigation. Record whether the credential change targeted the application object or a service principal object. Map between the objects rather than equating their IDs.

A **credential ID** identifies a credential record. It is not a secret value or a private key. Certificate credentials can have a thumbprint. Federated credentials have separate evidence such as `FederatedCredentialId` when populated. This chapter's old/new comparison concerns a secret or certificate where the sign-in export records `ServicePrincipalCredentialKeyId`. Do not assign a missing credential field to the new or old key. Managed identities are also represented by service principals, but Entra reports their sign-ins in a separate stream. Non-interactive user sign-ins have user context and are a different stream again.

## Read one approved rotation

| Stage | Fictional evidence | What it establishes |
|---|---|---|
| 09:00 UTC, directory change | A successful audit activity records a new certificate credential for the reporting app. The target object and metadata agree with deployment approval. | The new credential is registered. This does not establish that the job loaded it. |
| 09:12 UTC, first new-key use | The app's local service principal records a successful sign-in with the new key ID for the intended resource. | Entra recorded use of the new credential. Check each expected job or runtime before generalizing. |
| 09:14 UTC, coexistence | The same principal has a successful old-key sign-in after the agreed 09:10 cutover. | At least one observed authentication still used the old credential. Look for a remaining job, instance or stale configuration. |
| 09:16 UTC, resource event | The target service records a successful operation by the expected identity. | That resource accepted that operation. Verify any link to a particular token or sign-in using identifiers documented in both sources. |

A workload can hold a cached access token across the rotation. Continued resource activity can occur without a fresh sign-in in the same window. Conversely, the new credential can authenticate and still receive an API denial because of missing resource permissions. A shared app ID, a nearby timestamp, IP address or user-agent alone cannot join one sign-in to one API call.

## Collect and interpret the evidence

1. **Preserve the change.** In Entra directory audit records, examine the initiator, activity time, result, target object type and ID, and modified properties where available. Microsoft lists activities such as `Update application - Certificates and secrets management` and `Add service principal credentials`. The displayed activity depends on the object and operation. Preserve the approved old/new credential identifiers and expected change window. Never export secret values, private keys or bearer tokens into investigation notes.
2. **Verify observation coverage.** Check the source tenant, diagnostic export, destination, access, time range and retention. The Entra portal groups service principal sign-ins. Expand grouped rows for individual activity timestamps and avoid equating the number of rows with the number of requests. Check whether failed events or empty fields are present in the exported data. A result of zero rows supports only a statement about the queried data until coverage is established.
3. **Scope the sign-in comparison.** Retain the actor's principal ID, app ID, credential type, key ID or thumbprint when present, resource principal, status and correlation fields. Compare the activity timestamp with the cutoff and keep the table timestamp separately. Verify result representations against known local records before classifying success. An old-key failure can show a residual attempt without proving successful use.
4. **Check authorization and impact.** Find resource-side audit or data-plane logs for the relevant operation, target, caller and result. Preserve the token audience and resource-side identity fields when available. Do not assume that the Entra `CorrelationId` automatically matches a resource-side request ID. If a deterministic link is unavailable, describe the records as separate observations.

### Read-only Log Analytics starting point

Use this query in an authorized workspace receiving the Entra **ServicePrincipalSignInLogs** category, with permission to read `AADServicePrincipalSignInLogs`. Scope to a workspace or a validated source filter for the intended Entra directory. Do not use a workspace identifier as a substitute for the directory identity. Replace the fictional principal and UTC range. Set the query's outer time picker wide enough to cover collection latency as well as the activity window.

```kusto
let since = datetime(2026-12-14T08:50:00Z);
let until = datetime(2026-12-14T09:40:00Z);
let principal = "11111111-1111-1111-1111-111111111111";
AADServicePrincipalSignInLogs
| where CreatedDateTime between (since .. until)
| where ServicePrincipalId == principal
| project CreatedDateTime, TimeGenerated, Id, AppId, ServicePrincipalId,
          ServicePrincipalCredentialKeyId, ServicePrincipalCredentialThumbprint,
          ClientCredentialType, FederatedCredentialId, ResourceServicePrincipalId,
          ResultType, ResultSignature, ResultDescription, CorrelationId
| order by CreatedDateTime asc
```

This query keeps raw outcomes for review. It was checked against the table schema and was not executed in a live workspace. If an expected result is absent, confirm that the app used its own credential rather than a managed identity or delegated user context, then check the export and settle time.

## Investigate unexpected changes

A legitimate overlap window allows old and new credentials while deployments converge. An unexplained credential addition, unexpected actor, or successful use outside the approved window warrants correlating directory audit, deployment history and resource operations. A leaked credential or an unauthorized addition can be used to authenticate as the application within its granted permissions. A key ID in a sign-in does not explain where the signing material was obtained or prove that a particular operator used it.

For a planned change, verify each expected runtime and test the intended resource operation before retiring the old credential. For a suspected compromise, preserve the audit trail and coordinate revocation or containment with the application owner. Recheck later authentication attempts and resource activity across the affected token lifetime. Removing an old credential does not by itself demonstrate that a resource stopped honoring every previously issued token.

## Authorized offline exercise

[Download the Python exercise]({{ '/assets/labs/entra-service-principal-credential-evidence.py' | relative_url }}) and run it with Python 3.10 or later in a directory you control.

```sh
python3 entra-service-principal-credential-evidence.py
```

The script reads only embedded fictional observations and uses a normalized success label, UTC-relative minutes and an inclusive cutoff. It does not connect to Entra or query logs. Ten cases passed in the cloud. Compare `old and new after cutoff` with `old only before cutoff`, and see why `key not recorded` remains separate. `no exported events` provides no evidence of credential use. If a case fails after you edit it, check principal scope, time and normalized result before changing the expected output. A passing result validates only the offline interpretation.

## Check your understanding

1. **You see a successful certificate addition. Has the job switched?** Check a successful workload sign-in with the new key ID and the expected workload context.
2. **Two tenants report the same app ID. Can you count them as one local principal?** Scope by source tenant and local service principal object ID.
3. **A successful sign-in has no key ID. Can you count it as old or new?** Leave it unclassified unless independent evidence identifies that credential.
4. **The new key signs in successfully and the API denies access. Did rotation restore the workflow?** Authentication succeeded. Review the resource authorization and check the actual operation after remediation.

Completion means distinguishing credential registration, observed use, resource acceptance and evidence gaps for one rollout.

## Official references

Reviewed 2026-12-14. The guidance applies to the current Microsoft Entra ID sign-in and audit documentation, Microsoft Graph v1.0 credential metadata and the Azure Monitor table schema available at review.

- Microsoft Learn, [Application objects and service principals](https://learn.microsoft.com/en-us/entra/identity-platform/app-objects-and-service-principals) and [service principal sign-ins](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-service-principal-sign-ins).
- Microsoft Learn, [audit activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities) and [diagnostic settings](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-configure-diagnostic-settings).
- Azure Monitor, [AADServicePrincipalSignInLogs column reference](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadserviceprincipalsigninlogs).
- Microsoft Graph v1.0, [passwordCredential](https://learn.microsoft.com/en-us/graph/api/resources/passwordcredential?view=graph-rest-1.0) and [keyCredential](https://learn.microsoft.com/en-us/graph/api/resources/keycredential?view=graph-rest-1.0).
