---
title: "AWS STS Session Tags · Trace Attributes from Issuance to Access"
description: "Trace tag provenance, role chaining and tag-based conditions with nine offline authorization evidence cases."
category: cloud
tags: [AWS, IAM, STS, Session Tags, ABAC, CloudTrail, Blue Team, DFIR]
level: Intermediate
updated: "2026-12-04"
translation_url: /ko/wiki/aws-sts-session-tags-evidence/
---

Two AWS sessions have the same role and session name. One can read a project resource and the other receives AccessDenied. Which evidence shows whether a tag mattered? Trace the attributes from their source through the STS issuance, then find the later API operation. Start with [AWS IAM roles and CloudTrail]({{ '/wiki/aws-iam-role-evidence/' | relative_url }}) if temporary credentials are new to you.

## 1. Follow one attribute across three decisions

A **session tag** is a key-value attribute associated with temporary AWS credentials. A **role tag** is attached to the IAM role itself. An identity provider (**IdP**) can supply session attributes for federation. A caller can also request tags on supported STS operations. **Attribute-based access control (ABAC)** uses attributes in a policy condition. A project boundary might compare a caller's project attribute with the target resource's project attribute.

1. **Attribute origin.** Identify the IdP mapping or caller, the inputs it used and who was allowed to edit them.
2. **Session issuance.** STS evaluates the role-assumption request. Passing tags requires the applicable `sts:TagSession` authorization in the target role trust policy. The trust policy and its conditions determine what that role accepts under the relevant caller and account rules.
3. **Resource request.** Policies applicable to the new session evaluate the particular action and resource. For supported contexts, `aws:PrincipalTag/Project` can represent the session principal's project. An attribute match can satisfy one condition. The full authorization decision also depends on applicable allows and denies.

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/aws-sts-session-tags-en.svg' | relative_url }}" width="360" height="336" alt="An identity provider or caller supplies attributes. STS checks the trust policy and issues a session. A service evaluates a later request using its applicable policies.">
  <figcaption>Figure 1. Preserve the input, issuance and downstream outcome as separate observations.</figcaption>
</figure>

## 2. Know which tag you are reading

| Item | Where it applies | Investigation use |
| --- | --- | --- |
| `aws:RequestTag/Project` | The request attempting to pass a project tag | Check the requested value at issuance |
| `aws:TagKeys` | The requested tag-key set | Check which keys a policy allows; check required-key presence separately |
| `sts:TransitiveTagKeys` | Session-tag keys designated to persist across role chaining | Determine which attributes were eligible to carry forward |
| `aws:PrincipalTag/Project` | The caller's principal context for a policy evaluation | Reconstruct the effective attribute for the specific hop |
| `aws:ResourceTag/Project` | The resource context, where supported | Verify the historical tag and that the action supports the condition key |
| `SourceIdentity` | A separately configured session identity attribute | Trace its provenance as described in [SourceIdentity evidence]({{ '/wiki/aws-sts-source-identity-evidence/' | relative_url }}) |

Transitive tags can persist to a subsequent role session. Ordinary session tags do not carry across by default. A supplied session tag can override a role tag of the same key. If the request attempts to supply a key already inherited from the caller session, the STS API reports failure. AWS also describes matching inherited tags replacing role resource-tag values after target role trust evaluation. Record tag provenance and policy evaluation stage before interpreting a mismatch. Use a consistent tag-key convention. AWS documents case-insensitive key matching for session tags, with case preserved.

## 3. Normal example and investigation

**Fictional normal example.** An approved IdP maps a workload to `Project=atlas`. STS issues a session for a read role. A later API event for that session shows a successful read of an Atlas resource. The approved mapping and trust-policy snapshot explain the attribute, while the read event demonstrates the observed outcome.

**Fictional investigation.** A sensitive reader receives an unexpected project attribute or a new transitive key. If a caller can supply or influence an attribute that a downstream policy trusts, the result can be an unintended allow. Investigate both the attribute source and who can change the downstream resource tag. A requested tag in an issuance record is evidence of a request. Confirm whether credentials were issued and whether a later operation succeeded before reporting impact. A narrow trust policy can constrain the issuer, keys, values and transitivity. When reviewing an allowlist with a set operator such as `ForAllValues`, check absent-key semantics and an explicit required-key condition. Review the policy and target service together.

## 4. Collect and verify scope

1. Preserve the STS management event, including source account, target role ARN, timestamp, operation, caller, request parameters, error and issuance response where present. Inspect the original CloudTrail record before relying on parsed fields. AWS's SAML example uses `requestParameters.principalTags` and `transitiveTagKeys`. The operation and collection path affect field names and availability.
2. For each role hop, compare the expected IdP mapping, trust policy, role tags and incoming/transitive attributes as they existed at the time. Join issued and later-used access key IDs where both event records expose them, and check account, issuer, time and role context. Reused session names are weak evidence. Keep log access limited and avoid collecting secret access keys or session tokens.
3. For a claimed object read, first confirm the service and resource are covered by relevant CloudTrail data event selectors. Data events such as S3 object reads require collection configuration. Where coverage is missing, report the read as unconfirmed. Examine action support for tag conditions and other applicable controls, including [SCPs]({{ '/wiki/aws-scp-evaluation-evidence/' | relative_url }}).
4. Alert on deviations from the approved tag source, keys, allowed values or chain for important roles. Compare the issuance result with downstream evidence. Preserve current and historical policy before changing trust. Coordinate containment with the cloud owner, account for existing temporary credentials, and verify a fresh expected allow and deny in an authorized test environment.

## 5. Offline defensive lab

In an authorized environment with Python 3.9 or later, download [aws_sts_session_tags_lab.py]({{ '/assets/labs/aws_sts_session_tags_lab.py' | relative_url }}) and run:

```bash
python3 aws_sts_session_tags_lab.py
```

The fictional workshop requires one `Project=atlas` tag from a trusted source. Its second check compares that attribute with the resource project. The inputs already use a canonical key. This model tests a small decision workflow. AWS policy evaluation, AWS APIs and live CloudTrail were reviewed through documentation.

| Controls | Expected interpretation |
| --- | --- |
| Correct direct and inherited tags | Issuance observed, resource condition matches |
| Untrusted source, wrong value, missing key or extra key | Workshop issuance checks fail |
| Incoming and inherited keys collide | Conflict before downstream evaluation |
| Resource project differs | Issuance observed, resource condition does not match |
| Issuance record missing | Issuance unconfirmed, later result unknown |

Expect `9 fictional cases passed`, verified on Python 3.12.16. If the script cannot start, check its filename and Python version. An assertion names the unexpected case. When using real records, distinguish absent attributes from absent telemetry before applying a finding.

## 6. Check your interpretation

1. **Does a matching session name link two operations?** Find a stronger issuer or credential join and compare account and time.
2. **The project condition matches. Was access granted?** Find the actual API outcome and account for other policies.
3. **A caller asked for a tag that was already inherited. Can you assume the new value replaced it?** AWS documents failure for the duplicate inherited key. Verify the issuance event.

**Completion criteria.** Explain all nine outcomes and reconstruct the source, effective tag and resource outcome for a hypothetical two-hop chain. Mark evidence gaps where the conclusion depends on uncollected records.

## Official references

Reviewed 2026-12-04 against the current AWS online documentation. The lab version and verified scope are listed above.

- [AWS IAM · Pass session tags in AWS STS](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_session-tags.html) and [STS AssumeRole API](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html).
- [AWS IAM · Condition operators](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html) and [global condition keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html).
- [AWS CloudTrail · userIdentity](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html) and [data event collection](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html).
