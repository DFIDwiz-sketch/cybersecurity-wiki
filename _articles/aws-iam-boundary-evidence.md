---
title: "AWS IAM Permissions Boundary Evidence · Trace the Policy Version in Force"
description: "Reconstruct a role’s permissions boundary at request time and distinguish a policy change from observed access."
category: cloud
tags: [AWS, IAM, CloudTrail, Cloud Security, DFIR]
level: Intermediate
updated: "2026-12-09"
translation_url: /ko/wiki/aws-iam-boundary-evidence/
---

**Learning path** · [IAM roles and CloudTrail]({{ '/wiki/aws-iam-role-evidence/' | relative_url }}) → permissions boundaries → [AWS service control policies]({{ '/wiki/aws-scp-evaluation-evidence/' | relative_url }}). For potential access through a resource policy, see [IAM Access Analyzer]({{ '/wiki/aws-access-analyzer-external-evidence/' | relative_url }}).

An application’s S3 request begins succeeding after a change window. Its IAM role lists the same permissions boundary ARN as before. That ARN identifies the managed policy. The policy document in effect may still have changed. Investigate the binding, the default version and the particular service request separately.

## 1. Understand the permission layers

A **principal** is the identity making a request, such as an assumed-role session. An **identity-based policy** attached to the role can grant actions on resources. A **permissions boundary** is a managed policy attached to a user or role in a special capacity. It limits what identity-based policies can grant. An **implicit deny** occurs when a required allow is absent. An **explicit deny** is a matching policy statement with `Effect: Deny` and takes precedence over an allow.

| Policy or record | Question it answers | Evidence to preserve |
| --- | --- | --- |
| Role trust policy | Who can obtain a role session, under what conditions? | Trust document and relevant STS event |
| Role identity policy | Which actions, resources and conditions can the role grant through this path? | Attached and inline documents as of the request |
| Permissions boundary | Which identity-policy permissions are within the allowed ceiling? | Role’s boundary ARN, managed policy’s default version ID and document |
| Session or organization controls | Does another ceiling or veto apply to this request? | Session context, session policy and applicable organization policies |
| Resource policy | Does the resource itself grant or deny access, and to which principal? | Resource policy, exact principal type and conditions |

For the same-account identity-policy path used in this lesson, evaluate one action, one resource and the request conditions. Establish both identity and boundary allows where the boundary is attached. Then account for the other applicable layers. The boundary alone grants zero permissions. Resource policies have principal-specific rules. In particular, an implicit absence of allow in a boundary does not constrain a direct same-account grant to a role session ARN in the same way it constrains a grant to the role ARN. An applicable explicit deny still wins. Check the resource policy and principal type before treating a boundary as the complete access decision.

<figure style="margin-left:0;margin-right:0">
  <img src="{{ '/assets/diagrams/aws-iam-boundary-en.svg' | relative_url }}" alt="The role points to a boundary ARN that can stay fixed. The default version and document are checked at request time before comparing the policy assessment with the service result." width="440" height="340">
  <figcaption>Figure 1. The binding, operative policy version and service result are distinct pieces of evidence.</figcaption>
</figure>

## 2. Follow a normal request and a version change

A fictional `ReportReader` role reads one object called `reports/daily.json` in a same-account general-purpose S3 bucket. Assume the object exists, the role identity policy allows the read, applicable organization and session controls permit it, and there is no direct resource grant or matching explicit deny.

- At 10:00 UTC, the role’s boundary points to the customer managed policy `ReportCap`. Its default version is `v1`, which allows this read. The service records a successful `GetObject`. Another request for an archive object is denied in this example because the identity policy allows it but `v1` lacks the required matching allow.
- At 10:15, a planned release selects `v2` of `ReportCap` as the default. Its allow now covers the archive object in this example. The role’s boundary ARN and identity policy stayed the same. The policy diff shows a broader possible read. A later, matching S3 event is needed to establish that the archive read actually occurred.
- If a request occurred close to the change, keep propagation as an uncertainty. AWS IAM changes may take time to appear across endpoints. A management event timestamps a change operation, and it does not identify the exact moment every endpoint began evaluating the new version.

## 3. Collect and triage boundary changes

1. **Find the request.** Record account, UTC time, request and event IDs, action, resource, role session ARN and issuing role where present, plus the service result. Review raw `userIdentity`, `requestParameters` and any `errorCode` or `errorMessage`. CloudTrail event history covers management events. S3 `GetObject` needs object data-event coverage for the resource and interval in the configured trail or event data store. If absent, verify selectors, account, retention and delivery before drawing a conclusion.
2. **Reconstruct history.** Search collected IAM management events with `eventSource = iam.amazonaws.com`. For roles, include `CreateRole` when a boundary was supplied, plus `PutRolePermissionsBoundary` and `DeleteRolePermissionsBoundary`. For policy changes, include `CreatePolicyVersion` and `SetDefaultPolicyVersion`. A successful version creation can also select the default. Confirm whether it did. Use approved snapshots, version documents and change records to recover the prior binding and default. A current snapshot cannot establish either at an earlier time.
3. **Assess impact.** Compare action, resource and conditions before and after the change. Use the read-only IAM inventory operation `ListEntitiesForPolicy` with `PolicyUsageFilter=PermissionsBoundary` to scope current use of the identified policy ARN. This needs approved access to `iam:ListEntitiesForPolicy` for that policy and complete pagination. Use historical inventory to establish past scope. Correlate changes with approved records and follow-on requests. Some S3 denial responses identify one policy type, and additional applicable blockers may still exist.

Monitor protected roles for removed or replaced boundaries, and policies shared as boundaries for unexpected default-version changes. Separate failed attempts, confirmed configuration changes and observed access. Compare with approved deployments. If a change is unapproved, preserve both policy versions and the raw management events, scope affected roles and sessions, and coordinate restoration of the approved configuration. Restrict who can change the binding or the operative version of a shared boundary. Treat a new successful request as evidence of that action on that resource, with the limits of its event coverage.

## 4. Authorized offline practice

Download [aws-iam-boundary-lab.py]({{ '/assets/labs/aws-iam-boundary-lab.py' | relative_url }}){: download="aws-iam-boundary-lab.py"} and use Python 3.8 or newer in your own workspace. The eight fictional cases already encode which statements match. The script reports a policy interpretation alongside the independent service observation. It neither evaluates AWS policy JSON nor contacts AWS.

```bash
python3 aws-iam-boundary-lab.py
```

Expect `PASS 8/8 synthetic boundary cases`. Compare 02 (ceiling excludes the archive read) and 04 (changed default allows it, service result unobserved). In 05, a denial is recorded but the historical boundary version is unknown. Case 07 routes a resource-policy path to further review. For a failure check, copy the script and change case 02’s expected policy result from `boundary_allow_missing` to `identity_path_allows`. The copy should fail on case 02 with exit status 1. If it does not, confirm the edited filename and the expected result field.

**Validation scope.** Python 3.12.16 ran the synthetic cases and the negative control. AWS behavior and API fields were reviewed against documentation. No AWS account, service calls, configuration changes or simulation API were exercised.

## 5. Check your understanding

1. **Does a boundary allow grant access when the identity policy lacks a matching allow?** It cannot grant access by itself. Check any independent resource-policy path separately.
2. **The boundary ARN stayed the same. Can you close the investigation?** Verify the operative version and document at request time, plus the request and other controls.
3. **The recovered version allows reads. Was an object downloaded?** Search scoped S3 request evidence and any relevant downstream transfer evidence. Policy analysis establishes possible access in its modeled context.

Complete this chapter when you can separate binding, default version, policy outcome and observed service result for all eight cases, and identify the evidence missing in case 05.

## Official references

Reviewed 2026-12-09 using current public AWS IAM and CloudTrail documentation. Example times above are fictional.

- [AWS IAM · Permissions boundaries](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html) and [policy evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html)
- [AWS IAM · Managed policy versioning](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_managed-versioning.html), [ListEntitiesForPolicy](https://docs.aws.amazon.com/IAM/latest/APIReference/API_ListEntitiesForPolicy.html) and [IAM propagation](https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot.html)
- [AWS IAM · CloudTrail integration](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html), [CloudTrail event fields](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html) and [S3 denial context](https://docs.aws.amazon.com/AmazonS3/latest/userguide/troubleshoot-403-errors.html)
- [AWS S3 · S3 object data events](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)
