---
title: "Amazon S3 Replication · Verify the Exact Recovery Version"
description: "Follow S3 replication status, rule-level failure evidence and per-destination metadata before selecting a recovery candidate."
category: cloud
tags: [AWS, Amazon S3, Cloud Security, DFIR, Blue Team, Backups]
level: Intermediate
updated: "2026-12-16"
translation_url: /ko/wiki/s3-replication-evidence/
---

A source object shows `COMPLETED`, but a recovery operator opens the destination and finds a different version. Which observation is relevant? Track the exact version through **rule eligibility, replication status, destination evidence and recovery verification**. The previous lesson explains [S3 deletion and recovery evidence]({{ '/wiki/s3-version-recovery-evidence/' | relative_url }}).

## 1. Identify the exact object version

A **bucket** contains objects addressed by **key**. With S3 Versioning, a single key can have several versions. Record the bucket owner, bucket, key and version ID together. S3 Replication asynchronously copies eligible versions between general-purpose buckets with versioning enabled. A rule can select a prefix or tags and name a destination. The replication role needs access on the source and destination, with appropriate KMS access when needed. AWS documents that replication retains version IDs. An independent `CopyObject` into a versioned bucket creates a new destination version.

**Live replication** handles eligible new writes. **Batch Replication** handles applicable existing or failed versions on demand and has its own completion reports. A destination added today does not establish that yesterday's versions are there. Record historical rule scope, because the current configuration may have changed since the write.

<figure>
  <img src="{{ '/assets/diagrams/s3-replication-evidence-en.svg' | relative_url }}" alt="Select one source object version, establish the replication rules and status, observe the same version in each expected destination, and validate recovery separately with approved access.">
  <figcaption>Replication status, destination presence and restore readiness are separate observations.</figcaption>
</figure>

| Observation | What it establishes | What to check next |
| --- | --- | --- |
| Source `PENDING` | Replication has yet to finish for the eligible version | Rule backlog and elapsed time. Temporary outages can leave work pending. |
| Source `FAILED` | At least one applicable destination failed | Find the rule and destination in matching failure evidence. Other destinations may have a replica. |
| Source `COMPLETED` | S3 reports replication success to all applicable destinations for that version | Check that each expected destination belongs to the relevant rule history and still has the version. |
| Destination `REPLICA` | The observed object version is a replica | Confirm exact version and owner. Verify any authorized restore claim separately. |
| Missing field or denied HEAD | Status evidence is unavailable or the version was not eligible | Inspect the captured response, rule filters, version and collection permissions. |

If replica modification sync is enabled, a destination can report `PENDING` or `FAILED` for metadata replication rather than `REPLICA`. The destination response and the source response therefore need separate interpretation.

## 2. Follow the same version across two destinations

This fictional timeline follows `report.bin` version V2. At 10:00 UTC a valid upload meets rules for the east and west buckets. At 10:01 the source HEAD shows `PENDING` and the east bucket already has V2. Meanwhile, west still shows V1 when queried without a version ID. At 10:04 the source reports `COMPLETED`. Both expected owners return successful HEAD responses for **V2**, with `REPLICA` in each. A recovery operator can now select an exact candidate, then confirm read permissions and, if recovery is authorized, verify bytes against a trusted checksum or application checkpoint in a controlled location.

If the next day's HEAD returns 403, preserve that result. Permission, a mismatched expected owner and missing-version visibility can all affect the response. Review [S3 object reads]({{ '/wiki/s3-object-read-evidence/' | relative_url }}) for how HEAD and GET differ. A record of earlier completion does not supply current reads, retention or application consistency.

## 3. Investigate failures and protect recovery evidence

- **Start with configuration and scope.** Preserve the source and destination owners, Regions, exact version and UTC time. Compare the rule ID, filters, priorities, destinations, role ARN and encryption settings with change audit and approvals. A changed prefix, tag, role trust policy or KMS key state can interrupt recovery coverage. Intent requires more than a status value. Preserve AWS CloudTrail management events for rule changes and check [S3 data-event selector coverage]({{ '/wiki/cloudtrail-s3-selector-evidence/' | relative_url }}) before relying on the absence of object events.
- **Use rule telemetry to locate a failure.** AWS provides per-rule CloudWatch metrics for pending bytes, pending operations, failed operations and latency. These are aggregate observations. When replication metrics and the relevant S3 Event Notification are configured and delivered, `s3:Replication:OperationFailedReplication` can identify the failed object. In the event payload `eventName` lacks the `s3:` prefix. Compare the source bucket, decoded object key and version with `replicationEventData.replicationRuleId`, destination bucket and `failureReason`. A code such as `DstKmsKeyInvalidState` directs investigation to the destination key state. Threshold notifications require S3 Replication Time Control (RTC). Missing events can reflect collection gaps.
- **Treat deletion and lifecycle as separate evidence.** For modern filtered rules, user delete markers are not replicated by default and can be enabled on eligible non-tag-based rules. Lifecycle-generated markers are not replicated. An explicit source version deletion does not propagate that deletion to destination versions. Destination lifecycle and direct actions can still affect the replica. Check retention, Object Lock and restore access in the recovery account.
- **Respond in order.** Preserve rule snapshots and version evidence. Investigate and reverse unauthorized changes through the approved incident process. Confirm policy and KMS changes with the relevant owners. AWS documents Batch Replication as a path for eligible failed source versions after the problem is addressed. Inspect its completion results and recheck destinations by version. Protect the selected recovery version and use an approved restore procedure.

### Read-only checks in an approved AWS account

Run AWS CLI v2 with approved credentials. Set the variables below to the approved bucket names, owner account IDs, exact object key and version. Run in the appropriate bucket Regions. The first operation requires `s3:GetReplicationConfiguration`. Exact-version metadata reads need the relevant version-read access at both buckets. Preserve the output and errors with time and caller context. Avoid debug logging of request material.

```sh
aws s3api get-bucket-replication --bucket "$SOURCE_BUCKET" \
  --expected-bucket-owner "$SOURCE_OWNER"
aws s3api head-object --bucket "$SOURCE_BUCKET" --key "$OBJECT_KEY" \
  --version-id "$VERSION_ID" --expected-bucket-owner "$SOURCE_OWNER"
aws s3api head-object --bucket "$DEST_BUCKET" --key "$OBJECT_KEY" \
  --version-id "$VERSION_ID" --expected-bucket-owner "$DEST_OWNER"
```

Repeat the final check for every expected destination. A successful HEAD supplies metadata rather than object bytes. A denied or missing result should be recorded as observed, with authorization and version history checked separately. The CLI and product procedures in this chapter were reviewed in AWS documentation.

## 4. Offline defense validation

[Download the Python exercise]({{ '/assets/labs/s3-replication-review.py' | relative_url }}). Run it in an authorized test environment with Python 3. It reviews fictional observations for two expected destinations and requires the full owner, bucket, key and version tuple. No AWS calls, logs, object bytes or credentials are involved.

```sh
python3 s3-replication-review.py
```

| Case | Fictional observation | Expected conclusion |
| --- | --- | --- |
| R01 | `COMPLETED`, exact `REPLICA` at both destinations | Replica metadata confirmed at both |
| R02 | `PENDING`, one replica observed | Replication still pending |
| R03 | `FAILED`, one replica observed | Inspect failing rule or destination |
| R04 | East bucket observation is for V1 | Requested V2 unobserved there |
| R05 | East V2 HEAD denied | Replica unconfirmed |
| R06 | Source status absent | Source status unknown |
| R07 | East record belongs to a different owner | Requested scope unobserved |
| R08 | Destination V2 metadata shows `PENDING` | Replica confirmation for this check is incomplete |

Expect eight case lines and `Passed 8 fictional observations.` If R04 or R07 is accepted, inspect the version and owner comparisons. R08 illustrates the reviewer's narrow confirmation rule. Investigate replica modification sync before making a claim about object bytes. The exercise ran under CPython 3.12.16. Test copies with the version or owner comparison removed both failed as expected. No live bucket operation was run for publication.

## 5. Questions and completion

1. **One replica exists and the source is `FAILED`. Can both be true?** Yes. The source status can reflect another failed destination. Correlate the exact version and the failing rule.
2. **The latest destination result is successful. Can you restore V2?** Identify exact V2 under the expected owner and confirm authorized byte access and integrity before making a recovery claim.
3. **Should a source delete marker always appear at the destination?** Check the rule format, settings and how the marker was created. Destination version presence must be established separately.
4. **Do missing CloudTrail object events establish that no operation occurred?** First establish selector scope, delivery and time coverage.

Finish by explaining R03, R05 and R07 with the evidence you have, the conclusion it supports and the next evidence you would collect.

[Previous · S3 version recovery]({{ '/wiki/s3-version-recovery-evidence/' | relative_url }}) · [Next · S3 object checksums]({{ '/wiki/s3-object-checksum-evidence/' | relative_url }}) · [Related · CloudTrail S3 selectors]({{ '/wiki/cloudtrail-s3-selector-evidence/' | relative_url }})

## Official references

Reviewed December 16, 2026. These AWS service documents are maintained online. The CLI reference displayed version 2.44.0 at review.

- AWS S3 User Guide, live versus Batch Replication, requirements, version identity and deletion behavior. [Replication overview](https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication.html) · [Requirements](https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-requirements.html) · [Replication scope](https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-what-is-isnot-replicated.html) · [Batch Replication](https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-batch-replication-batch.html)
- AWS S3 User Guide and event examples, object state, metrics and delivery requirements. [Replication status](https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-status.html) · [Metrics](https://docs.aws.amazon.com/AmazonS3/latest/userguide/repl-metrics.html) · [Replication failure events](https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-metrics-events.html)
- AWS CLI v2, read-only requests and expected-owner option. [head-object](https://docs.aws.amazon.com/cli/latest/reference/s3api/head-object.html) · [get-bucket-replication](https://docs.aws.amazon.com/cli/latest/reference/s3api/get-bucket-replication.html)
