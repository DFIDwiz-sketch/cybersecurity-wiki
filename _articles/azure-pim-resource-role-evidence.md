---
title: "Azure PIM Resource Roles · Follow Activation to Resource Use"
description: "Separate an eligible role, an activation request, a timed assignment, and a resource operation using eleven offline cases."
category: cloud
tags: [Azure, Microsoft Entra ID, PIM, Azure RBAC, Key Vault, Blue Team, DFIR]
level: Beginner
updated: "2026-12-17"
translation_url: /ko/wiki/azure-pim-resource-role-evidence/
---

A team member activates temporary access for a maintenance task. The approval record appears, and later a vault records a secret read. To investigate, determine which role was activated, where it applied, and what the vault actually returned. This chapter covers **PIM for Azure resource roles** and Azure role-based access control (Azure RBAC). Microsoft Entra directory roles and PIM for Groups have their own assignment and audit surfaces.

## 1. Four stages produce different evidence

**Microsoft Entra Privileged Identity Management (PIM)** can give an eligible person time-limited access when they need it. A **principal** is the identity being granted access. A **role definition** describes what the role permits. The **scope** is the part of Azure where the assignment applies, such as a subscription, resource group or particular vault. An **eligible** assignment lets someone request activation. An **active** assignment is the grant created for a period after activation. Where applicable, inherited assignments must also be checked up the resource hierarchy.

| Stage | Evidence to look for | What still needs confirmation |
| --- | --- | --- |
| Eligibility | Principal object ID, role definition ID, scope and eligibility schedule | Whether an activation was requested and what policy applied |
| Activation request | Request type and status, related eligibility, reason, approval record if required | Whether the requested grant was provisioned at the expected scope |
| Active assignment | Linked schedule and instance, principal, role, scope, start and end times | Whether the relevant resource observed and authorized a particular operation |
| Resource operation | Resource ID, operation, caller identity, event time and result | Which effective grant enabled the operation when more than one applies |

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/azure-pim-resource-role-evidence-en.svg' | relative_url }}" width="360" height="490" alt="An eligible Azure resource role permits an activation request. Policy and approval can allow a timed assignment. A separate resource operation produces its own audit result.">
  <figcaption>Figure 1. Eligibility, approval, a timed grant and a resource result are four distinct observations.</figcaption>
</figure>

## 2. Pair a request with the assignment it produced

1. Start with the approved work or access request. Record the **tenant**, principal object ID, role definition ID and full ARM scope. A display name can change, and an ARM resource ID identifies the scope independently of its friendly name. Record the original event time in UTC.
2. In Azure PIM, a user activation of an eligible role is represented by a schedule request with `requestType=SelfActivate`. In the documented ARM API version `2020-10-01`, `linkedRoleEligibilityScheduleId` identifies the eligibility being activated when populated. `PendingApproval` is a request state. Approval or a successful HTTP response to a request is different from the final observed `Provisioned` status.
3. Compare the request's `targetRoleAssignmentScheduleId` with `roleAssignmentScheduleId` on the corresponding role assignment schedule instance. Where historical state is available, verify its principal, role, scope, `startDateTime` and `endDateTime`. Match identifiers in their documented form and context. Do not join two rows solely on display names or timestamp proximity. A current list of instances is a snapshot. An instance missing there may have existed during an earlier window.
4. Independently find the resource operation, with the same tenant or verified tenant context, principal, resource and time. Compare scope inheritance where present. If overlapping active or permanent grants apply, time alignment alone cannot prove which grant Azure used.

PIM role settings can require approval, MFA, justification or other controls depending on policy. Use the policy and audit history that applied at the time. Microsoft also describes propagation and client caching around activation and deactivation. Check the resource's own result before reporting that access succeeded or was stopped.

## 3. Walk a normal Key Vault example

This fictional vault uses the **Azure RBAC** permission model. An eligible engineer requests **Key Vault Secrets User** at vault A's scope, with approval for a 30-minute maintenance window and a disposable training value. The linked instance is active from 09:02 through the end of its approved interval at 09:32 UTC. At 09:05 the Key Vault resource audit shows `SecretGet` succeeding for the same identity and vault. Those records are consistent with expected work. They do not by themselves prove that the temporary role was the only sufficient grant or what the caller did with the value.

If a request was approved but there is no matching instance in the retained evidence, document that gap. If the vault recorded a denial during the interval, report the denial and inspect applicable role permissions, vault permission model, network policy and propagation. If another success appears after expiry, preserve the operation, verify event time and clock reliability, and review inherited or permanent assignments, policy changes and possible caching before assigning a cause. See [Key Vault secret-read evidence]({{ '/wiki/azure-key-vault-read-evidence/' | relative_url }}).

## 4. Collect and respond in the right systems

| Source | Collect | Common interpretation error |
| --- | --- | --- |
| **Azure resources** in the PIM Resource audit | Request, role changes and policy changes for the relevant resource. Record the event, actor and target, scope, role, approval, and reason or ticket when present | Treating an Entra directory role event as the Azure grant under investigation |
| ARM request and schedule instance evidence | Exact IDs, status, `principalId`, `roleDefinitionId`, scope, UTC timestamps; preserve an authorized export or snapshot | Interpreting the current instance list as a full history |
| Azure Activity Log | Administrative events and their status or correlation fields, subject to coverage and retention | Using a management-plane success to claim a data-plane secret read |
| Key Vault resource logs and independent app evidence | Enable and retain the vault's **AuditEvent** diagnostic category as appropriate. Preserve `SecretGet`, resource, outcome, identity claims when present, and request IDs if available | Joining different sources on a same-named ID without checking its namespace, or assuming an absent row proves there was no access |

Microsoft documents 30 days of PIM Resource audit history for Azure resource roles. Azure Monitor retains Azure Activity Log entries for 90 days by default. Longer retention and resource diagnostics require their own collection settings. Record subscriptions, vaults, diagnostic destinations, date range, and known audit gaps. Keep secret values and bearer tokens out of investigation exports and notes.

A compromised identity or an improperly approved request can exercise privileges through a legitimate activation. Review unexpected role or scope, the timing and approver context, and any independent identity evidence. A business-hours or geographical anomaly alone does not establish misuse. If independent evidence supports incident response, coordinate with the resource and identity owners. Preserve the request, instance and resource records. Review intersecting grants and confirm containment at the affected resource after changes. For sign-in context and response, see [Entra sign-in investigation]({{ '/wiki/entra-signin-evidence/' | relative_url }}).

## 5. Run an approved offline exercise

Download [the Python PIM evidence exercise]({{ '/assets/labs/azure-pim-resource-role-evidence.py' | relative_url }}). Run it with Python 3.9 or later. It uses only the standard library and fictional records, makes no Azure calls and accepts no tenant input. Each synthetic case concerns the evidence for one known eligible identity. Times are minutes on the same fictional UTC clock. The exercise models a direct vault grant and uses the interval `start <= operation < end`. For real evidence, document time precision, policy, scope inheritance, revocations and other grants.

```sh
python3 azure-pim-resource-role-evidence.py
```

| Cases | Expected interpretation |
| --- | --- |
| Eligibility, pending approval, missing instance and wrong schedule | Distinguish the request state from a matching active-instance record |
| No resource audit, matching success, denial and unknown outcome | Preserve the observed data-plane outcome or the limits of what was collected |
| Different vault, different tenant and after expiry | Do not attribute the resource event to that activation. Check the differing context or timing |

The last line is `11/11 cases matched.` Tested with Python 3.12.16. A failed check names the fixture. Compare its identifiers and times with the expected evidence, then re-download the script if you changed it. For separate product validation in an approved test tenant, use one temporary vault-scoped role and a dummy value, capture the request and matching instance, and compare authorized observations during and after the window. This run did not activate a role or read any secret in Azure.

## 6. Check your reasoning

1. **An approved request appears. Can you report that a grant was active?** Record the approval, then verify the final request status and matching historical instance at the intended scope.
2. **A vault records a successful read inside the window. Did PIM necessarily grant it?** The records can be consistent with the activation. Check other grants and any available authorization detail before attributing the decision.
3. **A read succeeds after the scheduled end. Did PIM fail?** Check independent access paths, timing, cache or propagation and service evidence. Report the success and the expired window as separate observations.
4. **There are no resource audit rows. What can you conclude?** State the coverage and the missing evidence. Verify diagnostic settings, retention and the query window before narrowing the explanation.

Complete the chapter when you can reproduce the eleven cases and explain what would link a request, an instance and a resource operation. Continue with [Entra sign-in evidence]({{ '/wiki/entra-signin-evidence/' | relative_url }}) or the [Key Vault read guide]({{ '/wiki/azure-key-vault-read-evidence/' | relative_url }}).

## Official references

Reviewed 2026-12-17.

- [Activate Azure resource roles in PIM](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-resource-roles-activate-your-roles) and [PIM Resource audit history](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/azure-pim-resource-rbac) · December 2026 review of activation, deactivation and Azure resource audit scope.
- [ARM schedule request](https://learn.microsoft.com/en-us/rest/api/authorization/role-assignment-schedule-requests/get?view=rest-authorization-2020-10-01) and [schedule instance](https://learn.microsoft.com/en-us/rest/api/authorization/role-assignment-schedule-instances/list-for-scope?view=rest-authorization-2020-10-01) · API version 2020-10-01. Status, identifiers and instance fields.
- [Azure Activity Log](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log) · December 2026 review of management operations and retention.
- [Key Vault Azure RBAC guide](https://learn.microsoft.com/en-us/azure/key-vault/general/rbac-guide) and [Key Vault logging](https://learn.microsoft.com/en-us/azure/key-vault/general/logging) · December 2026 review of role permissions and the `SecretGet` audit operation.
