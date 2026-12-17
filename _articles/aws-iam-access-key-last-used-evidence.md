---
title: "AWS IAM Access Key Last Used · Trace Direct Calls and STS Sessions"
description: "Read credential report timing, identify a long-term key and follow its CloudTrail and STS evidence with twelve offline controls."
category: cloud
tags: [AWS, IAM, CloudTrail, STS, Blue Team, DFIR]
level: Beginner
updated: "2026-12-17"
translation_url: /ko/wiki/aws-iam-access-key-last-used-evidence/
---

**Learning path** · [IAM role and session basics]({{ '/wiki/aws-iam-role-evidence/' | relative_url }}) → Access key last-use evidence → [STS source identity]({{ '/wiki/aws-sts-source-identity-evidence/' | relative_url }}) and [S3 data event selectors]({{ '/wiki/cloudtrail-s3-selector-evidence/' | relative_url }}).

A service owner says a long-term access key has been retired. IAM still lists it as active and the credential report contains an older last-used value. Start by identifying the exact key and the generation time of the report. Then use CloudTrail to find individual calls and check whether those calls issued temporary credentials that appear under a different key ID.

## What the evidence records

A long-term **IAM access key** consists of an access key ID and a secret access key. The ID identifies the credential and the secret signs AWS requests. Protect the secret and avoid collecting it in an investigation. **AWS STS** can issue temporary credentials with their own key ID, secret, session token and expiration. An API call signed with that temporary credential appears under its temporary key ID when CloudTrail supplies the field. A console password, its last sign-in value and a programmatic access key represent different evidence.

| Source | What it shows | What to check next |
| --- | --- | --- |
| IAM `ListAccessKeys` | Key IDs, status and creation metadata for the selected IAM user | Identify the account and user explicitly. An active key can be unused or still required |
| Credential report | Account-wide CSV with numbered slots and last-used date, service and Region | Record `GeneratedTime` separately from download time. Slot numbers are not access key IDs |
| `GetAccessKeyLastUsed` | IAM's summary for one key ID, with `LastUsedDate`, `ServiceName` and `Region` where applicable | Use individual events to establish the operation, resource and outcome |
| CloudTrail | Observed API activity in the collected accounts, Regions, event categories and time range | Examine raw `userIdentity` and event fields. Some records omit the key ID or leave it empty |

The report can reuse a snapshot generated within four hours. AWS documents that, when a key is used repeatedly within a 15-minute span, the report's last-use fields record the first use in that span. Do not treat the report as a per-request timestamp or use its service and Region to rule out other requests. An empty or `N/A` value can reflect no key, a key with no tracked use or the start of historical tracking on 22 April 2015. For report Region fields, service-specific behavior can also produce `N/A` even when a use date is present. The key-specific API documents a nullable `LastUsedDate`; clients may omit that field. A failed inventory request is a collection error, distinct from a successfully retrieved empty field.

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/aws-iam-access-key-last-used-evidence.en.svg' | relative_url }}" width="360" height="418" style="max-width:100%;height:auto" alt="Identify the IAM account and key ID and note the summary time. Find direct CloudTrail calls. For a successful STS issuance, connect the original signing key to the issued key, then inspect session calls and logging scope.">
  <figcaption>Use the last-used summary to choose where to look. Use request and issuance records for the call-by-call timeline.</figcaption>
</figure>

## Follow a normal batch job

1. In synthetic account data, an IAM user called `batch-reader` owns long-term key `TRAIN-OLD`. A credential report generated at 09:30 UTC lists 09:01 as last used. The report is retrieved at 10:00. The inventory and the key-specific lookup identify which exact key to investigate.
2. CloudTrail records `DescribeInstances` at 09:01 with `userIdentity.accessKeyId=TRAIN-OLD`. At 09:02 a successful `AssumeRole` request uses the same signing ID. In the raw issuance record, inspect `responseElements.credentials.accessKeyId` and expiration when present. In this example it issued `TRAIN-TEMP` for a reporting role. Ordinary read-only calls may have null response elements. AWS documents that `AssumeRole` is an exception where credential response information is logged with the secret access key removed. Limit copies of raw STS responses to the investigation scope.
3. At 09:07 the retained S3 data event for `GetObject` lists `TRAIN-TEMP` and the assumed role. Match the issued key exactly and check event time, account, role and issuance context. CloudTrail Event history shows the relevant management calls when queried in the correct Region, but object-level data events require configured collection. The report value at 09:01 leaves room for these later calls.
4. The approval ticket and workload execution log associate the calls with a scheduled job. A later report can summarize a different recent service. Keep the original report and event timeline to preserve what was known at each point.

For cross-account activity, retain the caller account, recipient account and role account separately. Collect from the relevant sides and deduplicate copies where the event metadata supports that conclusion. Session names can repeat. If the issued key is missing, label any match based on role session ARN, source identity or time as provisional until you have stronger evidence.

## Collect, detect and respond

1. **Inventory the credential.** Record the account, IAM user, key ID, status, creation time, report generation time and the time of the key-specific read. Scope service-specific credentials separately because the IAM report has a defined set of credential types. Map the known owner, approved jobs, expected cadence and Region. Compare scheduled workloads across an interval that includes infrequent jobs such as month-end processing.
2. **Build a coverage map.** CloudTrail Event history offers recent management events for one account and Region at a time, for up to 90 days. Check the event Region, including the correct Region for global or regional endpoints where relevant. For older events or resource data events, verify archived trails or event data stores, selector coverage, delivery and retention during the incident. Preserve `eventID`, `eventTime`, `eventSource`, `eventName`, `awsRegion`, `recipientAccountId`, identity, resource metadata and `errorCode` where present. Read service-specific outcomes. A denial and a successful operation have different impact.
3. **Investigate unexpected activity.** Compare exact key matches with schedules, source network context and deployments. A leaked key could be used for direct requests or for approved-by-policy STS issuance outside the owner's intended workflow. A different source IP or user agent can also reflect a runner change or proxy. Corroborate with workload identity, logs and change approvals. An STS success proves issuance. Look for calls made with the issued ID before concluding the role was used.
4. **Contain each credential path.** With the resource owner, preserve logs and disable or rotate a confirmed exposed long-term key through the incident process. Investigate previously issued temporary sessions separately and apply the AWS-supported access restriction for the session type when warranted. An older role session may require role-side containment even after the original key is inactive. Verify the resulting access decisions and workload health. Prefer temporary role or federated credentials for supported workloads.

### Optional read-only inspection

On an approved AWS account, use an authorized AWS CLI v2 investigation profile with `iam:GetAccessKeyLastUsed`. Substitute only the key ID from your authorized inventory. The placeholder below is deliberately nonfunctional. Collect inventory with `iam:ListAccessKeys` for the named IAM user if needed. For CloudTrail management records, the `LookupEvents` API supports an `AccessKeyId` filter and pagination and requires `cloudtrail:LookupEvents`. Query each authorized Region and bounded UTC time range. Perform data-event searches in the source configured for that resource.

```bash
aws iam get-access-key-last-used \
  --profile approved-investigation \
  --access-key-id KEY_ID_FROM_APPROVED_INVENTORY
```

If the call fails, check profile account, permissions, selected key ID and the response before interpreting a missing value. Never provide the key's signing secret. The example command was reviewed against the AWS CLI documentation.

## Offline exercise · twelve evidence patterns

Download [the Python exercise]({{ '/assets/labs/aws-iam-access-key-last-used-evidence.py' | relative_url }}) and run it with Python 3.10 or later in an authorized training environment. It compares deliberately simplified records for one fictional account. Its coverage flags stand for checks already performed by an investigator. In the fixtures, summarized time markers only distinguish available and missing summaries, and a record without an error represents a successful call. The script neither queries AWS nor infers service-specific outcomes or selector coverage from raw JSON.

```bash
python3 aws-iam-access-key-last-used-evidence.py
```

Predict the result for a direct denial, a successful STS issuance with no subsequent use, a temporary key without an issuance record, and a missing data-event selector. Confirm the final line is `12/12 matched`. A `no-use-observed` label applies to the selected long-term key and its linked sessions in the supplied fixtures. It leaves unattributed activity unresolved. If a changed case produces a surprising result, check account scope, event error, issued key ID, expiration and which coverage flag is false. The twelve cases ran in Python 3.12.16. The actual AWS CLI, IAM, STS and CloudTrail environment were reviewed from documentation only.

## Check your understanding

1. **The report was downloaded at 10:00. Can you assume a 09:48 call would be reflected?** Check `GeneratedTime`. The downloaded report could reuse an earlier snapshot, and the report groups repeated use within a span.
2. **What does a recorded denial using the long-term key establish?** It is a matching attempt whose service returned a denial. Verify resource and error context separately from successful use.
3. **Why does the original key filter miss later role calls?** Those calls are signed with the issued key. Match the issuance record to the session and look in the accounts and Regions where the session acted.
4. **Does a blank IAM summary or empty Event history prove the key is safe to remove?** First verify inventory, observation period, collection, service requirements and ownership. Revisit known infrequent jobs before changing the credential.

**Completion criteria** · Explain each evidence source, reproduce the twelve labels, and build a timeline that distinguishes direct key use, issued session activity and a documented coverage gap.

## Official references

Reviewed 17 December 2026. AWS documentation describes current service behavior. The 2015 date is the historical start of last-use tracking.

- AWS IAM User Guide, [Generate credential reports](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_getting-report.html) and [GetCredentialReport](https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetCredentialReport.html). Snapshot timing and CSV fields.
- AWS IAM API, [ListAccessKeys](https://docs.aws.amazon.com/IAM/latest/APIReference/API_ListAccessKeys.html) and [AccessKeyLastUsed](https://docs.aws.amazon.com/IAM/latest/APIReference/API_AccessKeyLastUsed.html). CLI v2 [get-access-key-last-used](https://docs.aws.amazon.com/cli/latest/reference/iam/get-access-key-last-used.html).
- AWS CloudTrail, [Event history](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html), [LookupEvents](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html) and [userIdentity](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html). Search limits and event keys.
- AWS IAM User Guide, [Logging IAM and STS calls with CloudTrail](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html), [temporary credential access controls](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_disable-perms.html) and [AWS security credentials](https://docs.aws.amazon.com/IAM/latest/UserGuide/security-creds.html).
