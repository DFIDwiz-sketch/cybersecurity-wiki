---
title: "Amazon S3 Object Ownership · Investigate Cross-Account Uploads and ACL Changes"
description: "Determine who owns an uploaded object, interpret ACL-related errors and CloudTrail evidence, and practise with thirteen fictional cases."
category: cloud
tags: [AWS, Amazon S3, Object Ownership, CloudTrail, Cloud Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-17"
translation_url: /ko/wiki/s3-object-ownership-evidence/
---

A partner can upload reports to your Amazon S3 bucket, but your team cannot read an older report. Another uploader receives HTTP 400 after an ownership change. Start by identifying the bucket owner, the writer and the object owner. Then check the access decision for the specific operation. This chapter covers **general purpose S3 buckets**.

## 1. Separate the accounts and controls

The **bucket owner** is the AWS account that owns the container. The **writer** is the account of the principal that makes the write request. The **object owner** is determined by the ownership setting and the write context. A role acts on behalf of an account, while the account owns the object. An **ACL** is a list of grants on the bucket or an object. A **canned ACL** is an S3-defined shorthand for a grant configuration. S3 Object Ownership is a bucket-level setting that selects how ownership and ACLs work.

| Mode in the console / API | Who owns a newly uploaded cross-account object? | Effect on ACLs |
| --- | --- | --- |
| Bucket owner enforced / `BucketOwnerEnforced` | Bucket account. It also owns the existing objects and their versions while this mode applies. | ACLs are excluded from authorization. An upload can omit the ACL or specify `bucket-owner-full-control`, subject to the other checks. |
| Bucket owner preferred / `BucketOwnerPreferred` | Bucket account when the writer uses `bucket-owner-full-control`. Otherwise the writer account. | ACLs remain enabled. Confirm whether the request and policy require the canned ACL. |
| Object writer / `ObjectWriter` | Writer account, even when a canned ACL grants access to the bucket account. | ACLs remain enabled. A grant and ownership are distinct facts. |

AWS's April 2023 rollout made Bucket owner enforced and Block Public Access defaults for new general purpose buckets. Existing buckets were outside that default change, and a bucket can be configured differently. Check the effective setting at the time of the event. [S3 Block Public Access]({{ '/wiki/s3-block-public-access-evidence/' | relative_url }}) applies separate controls for public grants. An ownership setting does not by itself allow a peer account, a role, or a public principal to read data.

<figure>
  <img src="{{ '/assets/diagrams/s3-object-ownership-evidence-en.svg' | relative_url }}" alt="A cross-account upload under Bucket owner enforced may omit its ACL or use the bucket-owner-full-control canned ACL. Policies and applicable controls decide access. For a successful write, the bucket account owns the object." width="360" height="330">
  <figcaption>On the accepted branch, the upload's ACL format, the authorization decision and the resulting owner answer different questions.</figcaption>
</figure>

## 2. Follow a normal cross-account write and read

In this fictional workflow, the partner role in account B sends `PutObject` for `incoming/summary.csv` to a bucket in account A.

1. Account A has configured Bucket owner enforced. Account B's client omits the ACL header. S3 can accept that request shape. The approved cross-account permission path must still cover `s3:PutObject` on the expected key and principal.
2. S3 records a successful write after its authorization and other required checks. Account A owns the new object. Record the version ID when versioning supplies one. Applying Bucket owner enforced to an existing bucket does not itself create new object versions.
3. Account B's subsequent `GetObject` is a separate request. A write-only grant does not authorize reads. Compare the identity and resource policies, applicable boundaries and explicit denies, relevant endpoint or organization policy, and KMS requirements if the object is encrypted with SSE-KMS. Follow the [S3 object read investigation]({{ '/wiki/s3-object-read-evidence/' | relative_url }}) for the data-transfer evidence.
4. In Bucket owner enforced, a supported `GetObjectAcl` response shows owner full control. This describes the ACL view under the current setting. It alone cannot tell you whether a specific role can read the data or who made the upload.

## 3. Distinguish migration errors, broken clients and risky changes

| Evidence | First interpretation | What confirms it |
| --- | --- | --- |
| HTTP 400 `AccessControlListNotSupported` on a `PutObject` or `PutObjectAcl` | In Bucket owner enforced, an unsupported ACL at upload or an attempt to change an ACL is rejected. Even a redundant `private` upload ACL can break a legacy client. | Identify the specific operation, mode at the time and header or ACL mutation. Review the SDK configuration and any bucket policy condition that expects an ACL header. |
| HTTP 400 `InvalidBucketAclWithObjectOwnership` on `PutBucketOwnershipControls` | The existing bucket ACL grants others access and blocks enabling Bucket owner enforced. | Review the bucket ACL and approved dependencies. Migrate legitimate grants to policy and bring the bucket ACL back to owner-only as part of the authorised change. |
| HTTP 403 `AccessDenied` on `GetObject` | A denied read has several possible causes. | Match the same principal, action, resource and version. Check policies, KMS and the actual request route before attributing it to ownership. |
| Read succeeds after ACLs are re-enabled | Pre-existing grants can become effective again on older objects. | Check the change timeline, owner and ACL per object/version, request evidence and approved baseline. Objects written while enforced retain bucket-account ownership after re-enabling. |

An actor with ownership-control privileges can change which grants are evaluated, disrupting feeds or making stored permissive grants relevant again. A successful control-plane call is evidence of a change, with impact depending on the persisted configuration and requests that followed. A legacy application, a deliberate migration and an unauthorised change can generate similar symptoms. Use the deployment record and principal evidence to tell them apart. Treat rollback as a change to evaluate against historical object grants.

## 4. Collect in three layers

| Layer | Collect | Inference limit |
| --- | --- | --- |
| Current configuration | OwnershipControls, bucket owner, Region, versioning, relevant policies and public-access settings. | Current state needs a separate history for incident-time attribution. |
| Configuration history | S3 CloudTrail management write records such as `PutBucketOwnershipControls`, including UTC time, request ID, caller identity, request parameters if present and outcome. Review ownership-control deletions and ACL and policy changes in the collected schema. | An attempted change with an error is distinct from an applied change. |
| Object operation | S3 object data events for the affected bucket/prefix and action, plus client response and S3 server access logs where collected. Preserve request ID, API, principal/account, bucket, key or version, error and observable `aclRequired`. | CloudTrail Event history does not include S3 data events. Selectors and retention must cover the time and operation. |

For an authorised AWS CLI v2 investigation, this read-only command requires `s3:GetBucketOwnershipControls` on the approved general purpose bucket. Substitute approved values for the shell variables. Record the UTC time, Region, command outcome and caller. A wrong expected-owner ID can also return 403. A legacy bucket or a deleted configuration can yield no setting, so distinguish absence from a denied or failed read. The query returns the configured rule, not a historical decision.

~~~sh
aws s3api get-bucket-ownership-controls \
  --bucket "$BUCKET" --expected-bucket-owner "$OWNER_ACCOUNT" \
  --region "$REGION" --profile "$PROFILE" \
  --query 'OwnershipControls.Rules[].ObjectOwnership' --output json
~~~

Where logging covered the request, AWS documents `aclRequired=Yes` for certain ACL-dependent operations. Interpret it by operation. For a demonstrated successful legacy cross-account `GetObject` it identifies an ACL dependency. A `PutObject` that sets a non-exempt ACL can also produce `Yes` because the request grants an ACL. For common requests without a positive signal, CloudTrail omits the field and S3 server access logs use a dash. One absent field cannot establish that a bucket has no ACL dependencies. A missing event calls for a separate [data-event coverage check]({{ '/wiki/cloudtrail-s3-selector-evidence/' | relative_url }}).

In a **synthetic** incident timeline, at `02:10Z` an approved ownership change succeeds. At `02:13Z` an older uploader logs `AccessControlListNotSupported` and investigators confirm its redundant ACL header. At `02:15Z` a different client uploads with no ACL and succeeds. These records support an incompatibility limited to the older client. Preserve the failed request and retry evidence, then correct the affected client's settings and retest its approved workflow. If a configuration change lacks approval, scope the affected buckets and permissions, preserve historical ACLs and assess actual reads before deciding on containment and rollback.

## 5. Practise offline with thirteen fictional cases

[Download the Python lab]({{ '/assets/labs/s3-object-ownership-evidence.py' | relative_url }}). Run it with Python 3.8+ in an approved local environment. It uses built-in test cases and the standard library. The success and coverage flags are given facts in each case. The program makes no network requests and uses no AWS credentials.

~~~sh
python3 s3-object-ownership-evidence.py
~~~

Before running, predict the outcome for cases 3, 7, 11 and 12. Case 3 expects an ACL-format rejection for an incompatible ACL under enforced mode. Case 7 leaves ownership with the writer despite granting the bucket owner full control. Case 11 distinguishes a write that grants an ACL from a read that needed one. Case 12 gives insufficient evidence because collection did not cover it. Case 13 has a record with no positive ACL signal. If a case differs, compare the mode, operation, header, observed result and coverage instead of substituting the current setting for the historical one.

The thirteen cases were executed with Python 3.12.16. The worksheet does not simulate AWS authorization, SDK error ordering, log delivery or KMS. The AWS CLI example and service behavior were reviewed against official documentation.

## 6. Check your understanding

1. **Does a successful upload make the partner the owner?** Under enforced mode, the bucket account owns the object. In an ACL-enabled mode, use the table and check the upload context.
2. **Can an uploader automatically read back an object?** A read has its own authorization decision. Identify the principal, exact object and permission path.
3. **Should we switch back to make a legacy client work?** First assess the historical ACLs that can become effective and which objects can return to former ownership. Confirm the incompatibility and test a policy or client correction.
4. **No S3 object data event was found. Did the partner do nothing?** Confirm selector, account, Region, operation coverage, delivery and retention. Compare client and server evidence where available.

Completion means classifying all thirteen lab cases and writing an incident note that records ownership mode at the time, result of the object operation and collection gaps separately.

## Official references

Reviewed 2026-12-17.

- [Amazon S3 Object Ownership](https://docs.aws.amazon.com/AmazonS3/latest/userguide/about-object-ownership.html) and [AWS April 2023 default rollout](https://aws.amazon.com/blogs/aws/heads-up-amazon-s3-security-changes-are-coming-in-april-of-2023/) · Current mode guidance and historical rollout.
- [Troubleshooting Object Ownership](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-ownership-error-responses.html) and [prerequisites for disabling ACLs](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-ownership-migrating-acls-prerequisites.html) · Current error and migration cases.
- [S3 ACL overview](https://docs.aws.amazon.com/AmazonS3/latest/userguide/acl-overview.html) and [S3 CloudTrail events](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html) · Current ACL signals and management/data event coverage.
- [GetBucketOwnershipControls API](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketOwnershipControls.html) and [AWS CLI v2 command reference](https://docs.aws.amazon.com/cli/latest/reference/s3api/get-bucket-ownership-controls.html) · Read requirements and expected-owner checks.
