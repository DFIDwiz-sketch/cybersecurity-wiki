---
title: "Google Cloud IAM Deny · Explain a Blocked Permission"
description: "Trace Google Cloud IAM allow and deny policies through the resource hierarchy and interpret nine offline evidence cases."
category: cloud
tags: [Google Cloud, IAM, Cloud Security, Audit Logs, Blue Team, DFIR]
level: Beginner
updated: "2026-12-08"
translation_url: /ko/wiki/gcp-iam-deny-evidence/
---

**Learning path** · [Service account impersonation evidence]({{ '/wiki/gcp-service-account-impersonation-evidence/' | relative_url }}) → IAM deny evidence → [Cloud Storage object read evidence]({{ '/wiki/gcs-object-read-evidence/' | relative_url }}).

A report job uses a service account with a role that includes object reads. One request succeeds, but a read against a different project returns permission denied. To explain the difference, identify the **principal** that actually made the request, the **permission** checked, and the **target resource**. A role listing shows a source of permissions, while the resource's inherited policies can still block a particular permission.

## Follow the target resource's policy path

An **allow policy** grants a role, which bundles permissions, to a principal under any applicable conditions. An **IAM deny policy** attaches to an organization, folder or project. Its rules can block supported permissions on that resource and its descendants. Look up the hierarchy of the **target resource**, even if the calling service account lives in another project. In Cloud Storage, an IAM deny policy cannot be attached directly to a bucket, managed folder or object.

<figure>
  <img src="{{ '/assets/diagrams/gcp-iam-deny-evidence-en.svg' | relative_url }}" alt="A resource belongs to a project, folder and organization. Evaluate inherited deny rules for the principal and permission. An applicable deny blocks; otherwise verify a matching allow and any other controls.">
  <figcaption>Trace policies from the target's hierarchy. Use request and audit evidence to verify what happened in a historical call.</figcaption>
</figure>

| Evidence or policy type | What it answers | Limitation |
|---|---|---|
| Role binding and optional allow condition | Is there a grant that can apply to the principal, permission and resource? | An applicable inherited deny can block a granted permission. |
| Deny attachment and rule | Does this rule match the principal and permission for the target, after exceptions and condition? | Check every applicable rule on the target path, including the ancestors. |
| Principal Access Boundary (PAB) | Is the resource eligible for the principal for permissions enforced by the applicable boundary? | Eligibility alone does not grant the permission. |
| Policy Troubleshooter explanation | How do the supported policies the analyst can view evaluate for the supplied request context? | Check missing policies, group information and context. Tool coverage does not include Cloud Storage ACL grants, Unified Access Policies or VPC Service Controls. |
| Request outcome and audit records | What was observed at operation time and what policy changes were recorded? | A single permission denial does not identify the specific blocking rule. Available records depend on the service and logging scope. |

For a **single deny rule**, check `deniedPrincipals` and `deniedPermissions`. Then check `exceptionPrincipals` and `exceptionPermissions`. An exception removes that rule's effect for the matching item. It does not grant access or override another rule. If present, `denialCondition` uses supported resource tag functions. For an otherwise matching rule, Google Cloud applies the deny when the condition is true **or cannot be evaluated**. If it is false, that rule does not apply. An evaluator's inability to evaluate a condition is different from an analyst's inability to see the policy or required context.

## Compare a normal read with an inherited denial

Consider a fictional reporting service account with an applicable allow grant for `storage.objects.get` on two lab buckets. In the first project, no blocking policy applies in this example, and the approved application's logs show a successful read. The other project sits in a restricted folder. A deny rule attached to that folder matches the reporting principal and `storage.googleapis.com/objects.get`, the deny policy form of the permission. The same allow grant cannot overcome that applicable deny.

If a separate recovery principal is excepted from the folder rule, look for its own allow grant and any other blocking policies. A second matching rule, for example at the organization, can still block it. A successful read in the first project cannot establish access to the second. A permission-denied response in the second does not by itself prove that this folder rule caused it. Compare the effective identity, resource path, rule and request context.

## Collect, detect and respond

1. **Capture the operation.** Preserve UTC, full resource name, method, the exact permission from the application's or service's evidence, status and request correlators when available. Record the effective caller separately from the original caller if impersonation is involved. For Cloud Storage, review the applicable Data Access logging and access to the log scope. Where available, examine the permission decisions in `authorizationInfo` alongside the service's overall outcome. A permission check inside a request does not prove service completion.
2. **Reconstruct the policy inputs.** Record the target's organization, folder and project, inherited deny attachments, role bindings, relevant group and tag state, and any PAB or service restrictions. Check supported permission spellings. In an authorized project where the Policy Troubleshooter API is available, enter the effective principal, supported full resource name and permission. Use a mode that includes the required policy types. Check which policies and context the analyst could actually see. Preserve previous policy snapshots or change records when investigating a past request.
3. **Correlate policy changes separately.** Use the Logs Explorer filter below in a scope where you can read Admin Activity for the IAM policies attached to the target's hierarchy. It selects the v2 policy methods only. Where necessary, also inspect the API versions and policy systems used by your environment. Correlate operation metadata for long-running methods, the attachment point, actor, change time and approved ticket. A create or update event documents a policy operation, while a separate request record supports the access outcome.
4. **Investigate deviations.** Compare unusual principal exceptions, newly excluded permissions and unapproved deny removals with reviewed baselines. Investigate denial spikes after project moves or tag changes alongside legitimate deployments. Prefer narrow, reviewed corrections and validate with approved positive and negative control requests if needed. Record visibility gaps explicitly. When an IAM explanation looks successful but the service blocks access, check controls outside its coverage.

```text
log_id("cloudaudit.googleapis.com/activity")
protoPayload.serviceName="iam.googleapis.com"
protoPayload.methodName=(
  "google.iam.v2.Policies.CreatePolicy" OR
  "google.iam.v2.Policies.UpdatePolicy" OR
  "google.iam.v2.Policies.DeletePolicy"
)
```

## Offline exercise · nine policy evidence cases

Save [review-iam-deny.py]({{ '/assets/labs/gcp-iam-deny-evidence/review-iam-deny.py' | relative_url }}){: download="review-iam-deny.py"} in an approved training directory. Run with Python 3.8+. The fixtures contain already-resolved policy matches and condition outcomes. They simulate allow and deny decisions only, without evaluating CEL, group membership, PAB or other service controls. The program has no credentials and makes no calls.

```sh
python3 review-iam-deny.py
```

| Cases | Expected result |
|---|---|
| `ancestor-deny`, `scope-other-project`, `different-permission` | A matching inherited deny blocks. A rule on another path or for a different permission does not block this modeled call. |
| `exception-without-grant`, `exception-other-deny`, `permission-exception` | A rule exception cannot grant access and has no effect on other rules. |
| `tag-condition-false`, `tag-condition-unevaluable` | A false condition skips the rule. A condition that cannot be evaluated applies the otherwise matching deny. |
| `policy-visibility-gap` | With incomplete evidence the investigator cannot conclude that the modeled check passes. |

Expect nine lines and exit status zero. For a failure control, in a copy change the first expected result to `passes-modeled-iam-checks` and confirm the script exits nonzero with a mismatch. If it cannot start, check your Python version, filename and working directory. **Validation scope** · The offline cases and failure control ran on cloud Linux with Python 3.12. Google Cloud policy behavior, Logs Explorer syntax and service logging were checked against provider documentation.

## Knowledge check

1. **A service account lives in project A but reads an object in project B. Which path do you check for an inherited deny on that read?** Start from the object and the project, folder and organization that own it. The account's home project serves a different purpose.
2. **Does an exception restore an allow grant that never existed?** No. It removes only that deny rule's effect for the matched principal or permission.
3. **Your analyst cannot view one ancestor policy. Is that the same as an unevaluable denial condition?** No. The former is an evidence gap. The latter is an evaluation outcome on an otherwise matching rule.

Complete the lab when you can explain all nine outcomes and write a short finding that names the principal, permission, target path, relevant rule and limits of the evidence.

## Official references

Reviewed **2026-12-08**. Google Cloud documentation describes the IAM v2 deny rule model and the current scope of the Policy Troubleshooter and audit logging endpoints. Confirm applicable permissions and tool coverage before using this process in your environment.

- [Google Cloud IAM · deny policies, inheritance and exceptions](https://docs.cloud.google.com/iam/docs/deny-overview)
- [Google Cloud IAM · supported deny permissions](https://docs.cloud.google.com/iam/docs/deny-permissions-support)
- [Cloud Storage · IAM and deny attachment scopes](https://docs.cloud.google.com/storage/docs/access-control/iam)
- [Google Cloud · Policy Troubleshooter](https://docs.cloud.google.com/policy-intelligence/docs/troubleshoot-access)
- [Google Cloud IAM · audit logging](https://docs.cloud.google.com/iam/docs/audit-logging)
- [Cloud Storage · audit logging](https://docs.cloud.google.com/storage/docs/audit-logging)

## Trace federated identity before the resource call

For externally issued credentials, check the STS exchange, mapped identity and collection scope before interpreting the downstream API record. [Workload Identity Federation evidence]({{ '/wiki/gcp-workload-identity-federation-evidence/' | relative_url }})
