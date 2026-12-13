---
title: "Azure Key Vault Recovery · Separate Soft Delete, Purge, and Service Restoration"
description: "Use platform and vault audit evidence to tell whether an item is recoverable, whether purge succeeded, and whether a workload can use the recovered vault."
category: cloud
tags: [Azure, Key Vault, Azure Monitor, Cloud Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-13"
translation_url: /ko/wiki/azure-key-vault-recovery-evidence/
---

An application loses access to its configuration after a Key Vault change. One team says the secret was deleted, and another says the vault was recovered. Both claims can be accurate while the application is still down. Start by identifying what was deleted, which API accepted the operation and whether the application's own access recovered. This chapter concerns Azure Key Vault vaults and their secrets. For what a successful read proves, see [Azure Key Vault secret reads]({{ '/wiki/azure-key-vault-read-evidence/' | relative_url }}).

## 1. Identify the object and its state

A **vault** is an Azure resource managed through Azure Resource Manager. Secrets inside a vault are **data-plane** objects. A secret has a name and may have versions. Microsoft's Delete Secret API operates on the named secret, not a single version. Keep the exact scope when comparing this event with application failures on a specific version.

**Soft delete** keeps a deleted vault or object recoverable for a retention period while normal access is unavailable. Microsoft documents a retention setting of 7–90 calendar days, defaulting to 90 days if unspecified and selected at vault creation. **Purge** permanently removes a soft-deleted object. **Purge protection**, when enabled, prevents early purge during that retention period and cannot be disabled or bypassed by an administrator. Recovery is possible in the retention window if the item is still retained and the caller is authorized. After the period ends, the service can permanently remove the item. Recovery of a retained item and restoration from a separately created backup are different mechanisms.

| Observation | What it supports | What to check next |
| --- | --- | --- |
| Secret delete is successful | A data-plane delete request was accepted for the named secret | Check deleted-object metadata and scheduled purge time. |
| Deleted-object record is present | Azure still exposes the retained marker at observation time | Verify permissions, recovery deadline and exact scope. |
| A purge request was denied | The recorded request did not succeed | Inspect the error and actual purge-protection setting. A status alone cannot identify the policy that denied it. |
| Secret purge returns HTTP 204 | The documented data-plane purge operation reported success | Confirm object identity, result and subsequent state with an authorized view. |
| Resource or secret is active again | Recovery is reflected in the recorded resource or object view | Verify external integrations and the workload's access path. |

## 2. Follow an ordinary recovery

<figure>
  <img src="{{ '/assets/diagrams/azure-key-vault-recovery-evidence-en.svg' | relative_url }}" alt="Identify the affected vault or secret, confirm it is retained after soft deletion, verify the active state after recovery, then retest the application's access and integrations." width="460" height="390">
  <figcaption>Figure 1. Resource recovery and workload recovery require separate observations.</figcaption>
</figure>

1. **Before deletion.** A fictional application uses its own managed identity to read a configuration secret. Record the intended vault resource ID, name and version selection. A client using an explicit version could behave differently from one using a versionless reference. Preserve the access and networking baseline.
2. **During triage.** The vault resource is still active, but a matching secret delete is recorded. An authorized lookup of the deleted secret shows `deletedDate` and `scheduledPurgeDate`. The evidence supports retention at that time. It does not show which principal can recover it or that the application has stopped using a cached copy.
3. **After the approved recovery.** Confirm an active object and an available version matching the workload's configuration. Check the application's normal identity and network route. A successful operation by an administrator and a successful operation by the workload answer different questions. Validate a safe application health check without recording secret values.
4. **If the vault itself was deleted.** Verify the management-plane operation, then verify the active resource. Microsoft documents that restoring a soft-deleted vault does not restore integrations such as deleted Azure RBAC role assignments and Event Grid subscriptions. Reconcile those integrations with approved configuration, then test through the workload path. The ARM Create Or Update API can use a recovery mode, so the presence of a vault write record alone is insufficient to classify it as recovery.

A recoverable state protects availability against some accidental or unauthorized deletions. It does not undo secret disclosure, and a recovered older value can differ from what its downstream service expects. If disclosure is credible, coordinate rotation and dependent access checks independently from the recovery investigation.

## 3. Collect and correlate by plane

| Evidence source | Where it helps | Collection requirements |
| --- | --- | --- |
| Azure Activity Log | Vault resource-level changes and associated control-plane activity | Select the subscription and UTC interval. Retain source, operation and status stages, caller, scope and correlation ID where present. |
| Key Vault `AuditEvent` | Object operations, including `SecretDelete`, `SecretRecover`, `SecretPurge` and `SecretGet` | Diagnostic settings must have routed the category at the time. Check destination, retention and rights to read the logs. |
| Deleted-object and active-object views | Retention marker, scheduled purge and observed current state | Query the correct vault and object with an authorized identity. Preserve both time and scope. |
| Application and identity evidence | After-recovery authorization and actual workload behavior | Capture application and identity logs for the expected workload, environment and version. A denied or cached read can coexist with successful admin recovery. |

In a workspace receiving Key Vault `AuditEvent` in `AzureDiagnostics`, use the following read-only filter with the approved vault resource ID and the incident's UTC time range selected in Logs. Verify the schema on that workspace before use. The fallback accommodates an absent HTTP status column, so an empty status must be reviewed in the source evidence. It does not mean the operation succeeded.

```kusto
AzureDiagnostics
| where _ResourceId =~ "<approved vault resource ID>"
| where Category == "AuditEvent"
| where OperationName in~ ("SecretDelete", "SecretRecover", "SecretPurge", "SecretGet")
| extend HttpStatus = toint(column_ifexists("httpStatusCode_d", real(null)))
| project TimeGenerated, _ResourceId, OperationName, HttpStatus
| order by TimeGenerated asc
```

For detailed investigation, correlate object identifier, caller identity claims, status and request ID where recorded, using restricted access to the original records. Operation names and time proximity alone are weak joins. Do not project payloads or copy unrestricted raw URIs into shared case notes. Detect unexpected deletes and purge attempts by scope and role, then correlate with deployment records and correlated read failures. An empty query can reflect collection gaps, the wrong workspace, or a control-plane event. A later 404 can reflect ordinary deletion, permanent removal, a wrong object path or version, or a client looking in the wrong scope. Compare multiple observations before attributing the cause. The query and Azure event descriptions were reviewed against documentation.

## 4. Offline lab · Seven recovery decisions

Use Python 3.10 or later on an authorized host. Download the <a href="{{ '/assets/labs/azure-key-vault-recovery-evidence.py' | relative_url }}" download>Python lab file</a> and run it from the download folder.

```sh
python3 azure-key-vault-recovery-evidence.py
```

The fixture represents seven fictional cases, each scoped to one item. The script classifies pre-correlated observations. It does not call Azure, query Kusto, delete anything, or read secret values.

| Cases | Expected interpretation |
| --- | --- |
| Delete with retained marker; 403 with retained marker | Retention observed in both. The 403 alone leaves the denial reason open. |
| Secret purge returns 204; delete without marker check | Purge success response needs state corroboration. A delete alone leaves retained state unverified. |
| Active vault with missing integrations; active secret without workload test | Recovery appears in the active view. The service remains unverified. |
| Active secret and matching workload check | Workload recovery observed for the checked path. |

Expect `7 synthetic recovery checks matched`. For a control, replace the inner `if evidence.workload_check_ok:` in a copy with `if evidence.actively_present:`. The recovered-vault case must fail because an active vault alone cannot establish that the workload recovered. If the original fails, check Python version and the first expected/observed result. The original and changed control ran under Python 3.12.16.

## 5. Check your interpretation

1. **Can a 403 prove purge protection blocked the request?** No. Verify the configured protection, identity permissions and the specific error. The status reports denial, while the cause needs more evidence.
2. **Does recovering the vault restore an application's RBAC access?** Verify the actual assignment. Microsoft documents that deleted integrations such as Azure RBAC role assignments and Event Grid subscriptions are not restored automatically.
3. **What does a successful SecretGet after recovery prove?** A value request succeeded for that identity and target. Compare the caller, expected version and application health before calling the workload recovered.

You have completed the chapter when you can identify the two planes, read the retained-state evidence, reproduce the seven cases and control, and state what evidence would justify closing a workload outage. For identity validation, continue with [Azure managed identity evidence]({{ '/wiki/azure-managed-identity-evidence/' | relative_url }}).

## Official references

Reviewed December 13, 2026. The API references distinguish secrets data plane (2025-07-01) from the vault ARM API (2024-11-01). Azure Monitor references describe the documented collection schemas at review.

- Microsoft Key Vault deletion, retention, recovery and purge protection behavior. [Soft-delete overview](https://learn.microsoft.com/en-us/azure/key-vault/general/soft-delete-overview) · [Recovery management](https://learn.microsoft.com/en-us/azure/key-vault/general/key-vault-recovery)
- Microsoft data-plane and control-plane API details. [Delete Secret](https://learn.microsoft.com/en-us/rest/api/keyvault/secrets/delete-secret/delete-secret?view=rest-keyvault-secrets-2025-07-01) · [Get Deleted Secret](https://learn.microsoft.com/en-us/rest/api/keyvault/secrets/get-deleted-secret/get-deleted-secret?view=rest-keyvault-secrets-2025-07-01) · [Purge Deleted Secret](https://learn.microsoft.com/en-us/rest/api/keyvault/secrets/purge-deleted-secret/purge-deleted-secret?view=rest-keyvault-secrets-2025-07-01) · [Vaults Create Or Update](https://learn.microsoft.com/en-us/rest/api/keyvault/keyvault/vaults/create-or-update?view=rest-keyvault-keyvault-2024-11-01)
- Microsoft Azure Monitor collection, event names and the Activity Log. [Key Vault logging](https://learn.microsoft.com/en-us/azure/key-vault/general/logging) · [Monitoring reference](https://learn.microsoft.com/en-us/azure/key-vault/general/monitor-key-vault-reference) · [Azure Activity Log](https://learn.microsoft.com/en-us/azure/azure-monitor/platform/activity-log)
