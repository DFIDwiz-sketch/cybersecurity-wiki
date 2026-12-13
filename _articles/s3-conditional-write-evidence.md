---
title: "S3 Conditional Writes · Reconstruct Which Update Committed"
description: "Separate authorization, write preconditions and object state. Trace competing S3 writers with ETags, request IDs and version history."
category: cloud
tags: [AWS, Amazon S3, CloudTrail, HTTP, Blue Team, DFIR]
level: Beginner
updated: "2026-12-05"
translation_url: /ko/wiki/s3-conditional-write-evidence/
---

Two release workers update the same object. An alert says one failed with a precondition error. To explain which manifest became current, connect the condition each worker sent, the final result it received, and the version that S3 recorded.

[Previous · S3 object version history]({{ '/wiki/s3-version-recovery-evidence/' | relative_url }}) · [Next · CloudTrail S3 data-event coverage]({{ '/wiki/cloudtrail-s3-selector-evidence/' | relative_url }})

## 1. What the condition protects

An S3 **key** names an object in a bucket. With versioning enabled, earlier versions can remain under the same key. A **delete marker** can be the current version, making an ordinary lookup behave as if the object is absent. A **version ID** identifies a recorded version. An **ETag** is the value S3 returns for content validation. It can remain unchanged when only metadata changes. Preserve the server-returned ETag in the client format the API expects. An ETag need not be an MD5 digest, for example for multipart objects or certain encryption settings. Use a separately recorded checksum or signature when the investigation calls for integrity or provenance evidence.

A **write precondition** asks S3 to commit only if a condition about the current key is satisfied. This protects the interval between reading and writing. A successful `HeadObject` followed by an unconditional `PutObject` leaves a gap in which another client can update the object. Putting the condition on the write lets S3 check it at commit time. This chapter covers `PutObject` and `CompleteMultipartUpload` in **general purpose buckets**. Copy, directory buckets and conditional deletion have operation-specific rules.

| Header | Question checked at write time | Normal success and failure |
| --- | --- | --- |
| `If-None-Match: *` | Is there no current live object at this key? | An authorized create can succeed for an absent key or a current delete marker. A current live object yields `412 Precondition Failed`. Older versions can still exist. |
| `If-Match: "<ETag>"` | Does the current live object's ETag equal the one sent with the write? | A matching write can succeed. A different ETag yields `412`. No current live object, including a current delete marker, yields `404` under the documented conditional-write behavior. |
| No condition | Is the operation allowed under the applicable access controls? | If allowed, it may replace the current object or create a new current version. A policy that requires the absent header can deny it. |

AWS announced conditional creation in August 2024, then ETag-based updates and bucket-policy enforcement for general purpose buckets in November 2024. The current AWS guide says conditional writes require HTTPS or Signature Version 4. Its permission prerequisites include `s3:PutObject` for conditional creation and both `s3:PutObject` and `s3:GetObject` for ETag-matching writes. Bucket and identity policy, encryption policy and other controls can still affect the result. A condition can pass while access is denied, and a principal with write permission can still fail the precondition.

## 2. Trace a normal update and a stale update

**Fictional example.** Two release workers read ETag A for `release/manifest.json`. A, C and D below are teaching labels for ETag values. At 10:01:02 UTC worker A sends an authorized `PutObject` with ETag A as the condition. S3 accepts it, returns ETag C, and records a new version if versioning is enabled. At 10:01:03 UTC worker B sends a different payload (which the model labels D) with the same old condition. S3 rejects worker B with `412`. Preserve the two request IDs, the first worker's returned version ID if present, and any later writes before naming the version that a downstream reader saw.

<figure>
  <img src="{{ '/assets/diagrams/s3-conditional-write-evidence.svg' | relative_url }}" width="350" height="278" alt="Both writers read ETag A. Writer A commits ETag C. Writer B submits the stale ETag A, gets 412 and leaves C current.">
  <figcaption>S3 evaluates each conditional write against the current object when committing the write.</figcaption>
</figure>

An unfinished multipart upload stores uploaded parts but does not make them the current object. The condition belongs on `CompleteMultipartUpload`. Another operation can finish first. Read the **final** SDK outcome or parse the complete REST response body, because multipart completion can begin with HTTP `200` and later return an error in the body.

## 3. Interpret failures before retrying

| Observed outcome | Plausible interpretation | Safe investigation or recovery |
| --- | --- | --- |
| `412 Precondition Failed` | Existing key under create-only semantics, or an ETag mismatch. Duplicate delivery and an ordinary writer race are possible. | Re-read current state. If a merge is needed, compute it against the new state and deliberately submit a new conditional request. |
| `409 ConditionalRequestConflict` | An operation conflicted during the write. A concurrent delete is a documented example. | Check the adjacent operations and refetch state where appropriate. AWS distinguishes retrying a conditional `PutObject` from restarting a multipart upload, including re-uploading parts, after a `409` at completion. |
| `404 Not Found` with `If-Match` | No current live object, including a current delete marker or a concurrent deletion. | Check exact key, version timeline and approved deletion context before attempting restoration or a create. |
| `403 AccessDenied` | Applicable access controls denied the request. A missing required header is one possible policy cause. | Compare the caller and policy at the time and verify the header in approved client telemetry. A `403` alone does not prove the header was missing. |
| Timeout or initial multipart `200` | The available record may not show the final service result. | Collect the final SDK result and correlate request IDs and version state before deciding whether another write is warranted. |

Conditional writes protect a state transition. A compromised but authorized writer can still submit a valid conditional change. Writers with unconditional permissions can also change the object where the bucket policy allows it. For important prefixes, review who can write and which preconditions apply. AWS documents the bucket policy keys `s3:if-match` and `s3:if-none-match`. The multipart initiation and part APIs do not take these headers, so AWS's policy guidance distinguishes object creation with `s3:ObjectCreationOperation`. Test approved producer paths, including multipart and destination-copy compatibility, before a policy rollout. Use versioning or Object Lock where the requirement is recovery or protection of a retained version.

## 4. Collect and correlate evidence

1. **Producer.** Record UTC time, worker or job ID, selected condition, HTTP status and final SDK or service error, S3 request ID (`x-amz-request-id`), and returned ETag/version ID where present. Capture the specific precondition fields through approved structured instrumentation. Avoid credentials, authorization headers, signed URLs and payloads in logs.
2. **AWS audit.** Search the configured CloudTrail trail or event data store for supported S3 object **write data events** that cover the bucket and prefix. Typical event names include `PutObject`, `CompleteMultipartUpload` and `DeleteObject`. Compare `eventTime`, `userIdentity`, `requestID`, `eventName`, bucket/key from available fields, and service error fields when present. Review selector history at the time of the incident. Default Event history does not contain object data events. Verify collection coverage before interpreting silence. Do not assume CloudTrail preserved the raw conditional headers. Where S3 server access logging was enabled, its request ID, operation, status and error are a separate corroborating record. Delivery is best effort.
3. **Object state.** Compare exact account, bucket, key and UTC timeline. In a versioned bucket, match the returned version ID to version history, including any intervening delete marker. A present-day ETag or version ID proves only the state observed at collection time unless you can tie it to the earlier request. Review relevant policy and approved deployment changes alongside the history.

The commands below inspect state only. Run them with an approved AWS CLI profile in a general purpose bucket you are authorized to inspect. Replace both example values. `HeadObject` on the current object requires appropriate `s3:GetObject` access. `ListObjectVersions` requires `s3:ListBucketVersions` on the bucket, and the prefix can return additional keys, so compare the exact key. For an absent key, the HEAD response can differ depending on the caller's `s3:ListBucket` permission.

```bash
aws s3api head-object --bucket YOUR-APPROVED-BUCKET --key release/manifest.json
aws s3api list-object-versions --bucket YOUR-APPROVED-BUCKET --prefix release/manifest.json
```

Start detection with sustained precondition failures per writer and key or a successful change from a principal outside the expected release inventory. Look for corroboration in deployments, policy changes, object versions and delete activity. A spike after a retry-policy rollout is an operational lead. An unexpected successful change on a protected prefix deserves prompt preservation of logs and affected versions, isolation of the offending writer where warranted, and review of the approved restore candidate with the service owner. Status codes alone do not establish intent.

## 5. Offline lab · Two local writers

Download <a href="{{ '/assets/labs/s3-conditional-write-evidence/compare-conditional-writes.py' | relative_url }}" download>compare-conditional-writes.py</a> into a directory you control. Run it with Python 3.9 or later and SQLite 3.24 or later (the SQLite library linked to Python). It uses two connections to a temporary database and schedules the operations explicitly. A single SQL statement applies each modeled condition. There are no AWS requests, IAM checks, network retries, multipart uploads or stored version history. A null ETag in a preloaded row represents a marker for this exercise.

```bash
python3 compare-conditional-writes.py
```

| Check | Expected result |
| --- | --- |
| First create, then repeated create | `200` creates A, `412` leaves A. |
| Two reads before either competing update | Both see A. |
| First matching update, then stale update | `200` changes A to C, `412` leaves C current. |
| Match against a current marker, then create | `404` leaves the key logically absent, `200` creates F. |
| Match against a never-created key | `404`, with no current value. |

Expect `8 checks passed`. For a missing module or SQL syntax error, check `python3 -c "import sqlite3; print(sqlite3.sqlite_version)"`. For a result mismatch, start with the condition's old value and the database value at execution time, then check whether a failed write preserved state. All eight checks ran with Python 3.12.16 and SQLite 3.53.1. AWS API, logging and policy behavior were reviewed from published documentation. The AWS commands and a live S3 bucket were outside the execution test.

## 6. Questions and completion

1. **Both workers were authorized. Why did one receive `412`?** A valid identity and write permission did not satisfy the object's state condition. The current ETag changed before the second update.
2. **A create succeeded under `If-None-Match: *`. Was the key never used?** A delete marker can be current while older versions remain. Inspect version history and the exact key.
3. **The multipart HTTP header says `200`. Did a new version become current?** Verify the final SDK result or parse the entire body, then correlate returned metadata and recorded versions.
4. **CloudTrail has no matching write. Can you close the case?** First verify data-event coverage, collection time and delivery, the correct AWS scope and request ID, and the independent producer or server recording.

**Completion.** Reproduce the eight checks. Explain which value remains after the stale write. Record the expected header, final outcome, and object evidence separately in a short investigation note. Identify one remaining uncertainty that the available data cannot resolve.

## Official references

Reviewed 2026-12-05. AWS product and CLI references describe the documentation available on this date.

- August 2024 initial release and November 2024 ETag update. [Conditional creation](https://aws.amazon.com/about-aws/whats-new/2024/08/amazon-s3-conditional-writes/) · [ETag update announcement](https://aws.amazon.com/about-aws/whats-new/2024/11/amazon-s3-functionality-conditional-writes/)
- Current operation behavior, policy conditions, multipart response, and checksum limits. [Conditional writes](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html) · [Enforcement](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes-enforce.html) · [Multipart completion](https://docs.aws.amazon.com/AmazonS3/latest/API/API_CompleteMultipartUpload.html) · [ETag and checksums](https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html)
- Collection requirements and log fields. [S3 CloudTrail events](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html) · [CloudTrail record format](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html) · [S3 access log format](https://docs.aws.amazon.com/AmazonS3/latest/userguide/LogFormat.html) · [Access log delivery](https://docs.aws.amazon.com/AmazonS3/latest/userguide/ServerLogs.html)
- Read-only CLI operations for metadata and version history. [head-object](https://docs.aws.amazon.com/cli/latest/reference/s3api/head-object.html) · [list-object-versions](https://docs.aws.amazon.com/cli/latest/reference/s3api/list-object-versions.html)

## Verify the exact object version

[Amazon S3 object checksum evidence]({{ '/wiki/s3-object-checksum-evidence/' | relative_url }}) distinguishes ETags from full-object and composite checksums and explains how to verify downloaded bytes.
