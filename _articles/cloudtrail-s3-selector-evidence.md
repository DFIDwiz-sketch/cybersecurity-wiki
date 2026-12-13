---
title: "CloudTrail S3 Data Event Selectors · Investigate Missing Object Reads"
description: "Determine whether an S3 request was in a trail's collection scope, then distinguish selector gaps from delivery and search gaps."
category: cloud
tags: [AWS, Amazon S3, CloudTrail, Cloud Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-04"
translation_url: /ko/wiki/cloudtrail-s3-selector-evidence/
---

**Learning goal.** Given a missing Amazon S3 object-read record, explain where to search, what the trail was configured to collect at the time, and what evidence would distinguish a scope gap from a delivery or search gap. For the next step after finding the record, see [S3 object reads and bytes sent]({{ '/wiki/s3-object-read-evidence/' | relative_url }}).

## 1. Know which collection you are searching

A **management event** records an operation on cloud configuration or administration, such as changing a bucket policy. A **data event** records an operation involving the resource's data, such as an eligible S3 `GetObject` request. A **trail** is a collection configuration that delivers selected CloudTrail records to a destination. An **event selector** is a rule that defines what belongs in that trail's collection.

| Where you looked | What to expect | What an empty result leaves open |
| --- | --- | --- |
| CloudTrail Event history | Management events from the selected account and Region for the past 90 days | Data events, other accounts or Regions, and older activity |
| Trail's S3 log destination | Files containing events selected for an active trail, subject to delivery and retention | Selector mismatch, logging stopped, delivery trouble, or missing archived files |
| CloudTrail Lake or a downstream SIEM | Events within that store's own collection, import and retention | A store or ingestion gap, field or time mismatch, or insufficient query scope |

Event history is independent of trail and event data store settings. `LookupEvents` is the API for recent management-event lookup and does not retrieve S3 data events. Trails and event data stores do not collect data events by default. This chapter focuses on trails covering general purpose S3 buckets. Verify the service's documentation for other S3 resource types.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/cloudtrail-s3-selector-evidence-en.svg' | relative_url }}" alt="A supported event is evaluated against trail criteria. CloudTrail delivers logs, then the analyst checks ingestion and search.">
  <figcaption>Trace each stage separately. A matching selector is evidence about intended collection scope, while a delivered source record is evidence of collection.</figcaption>
</figure>

## 2. Walk through an approved read

Suppose an application reads `reports/weekly.csv` from the fictional bucket `example-audit-lab`. The application records a request time, an object key and a request ID. The security team expects a copy of the S3 data event in a trail that covers this account and Region and was logging at the time.

The trail contains two **advanced selectors**. One retains management events. The second is scoped to report reads. The following table describes the second selector's fields and conditions. An **ARN** is an Amazon Resource Name. The object ARN includes the bucket and key. The slash after `reports` is part of the prefix and prevents a similarly named prefix such as `reports-old/` from matching it.

| Field | Operator and value | Purpose |
| --- | --- | --- |
| `eventCategory` | Equals `Data` | Select the data-plane category |
| `resources.type` | Equals `AWS::S3::Object` | Select the general purpose S3 object resource type |
| `eventName` | Equals `GetObject` | Include the chosen API action |
| `readOnly` | Equals `true` | Include read operations. The API configuration accepts the string `"true"` |
| `resources.ARN` | StartsWith `arn:aws:s3:::example-audit-lab/reports/` | Restrict the scope to this bucket and key prefix |

For these positive clauses, the fields in a selector must all match. An event can qualify through any of the trail's selectors. For instance, a management event can match the first selector even though it fails this table's category condition. `StartsWith` is a literal prefix comparison. The configuration does not interpret `*` as a wildcard. A trail uses either basic or advanced selectors. During an authorized migration, retain the required management and other data coverage because switching selector modes replaces the old configuration.

If a data event is recorded, preserve its `eventTime`, `awsRegion`, `recipientAccountId`, `eventID`, `requestID`, `userIdentity`, resource identifiers and any `errorCode`. Match the application request by available identifiers and corroborate its time and resource. A matching selector cannot report whether the request succeeded. The event's outcome fields and other records matter, especially when assessing what data was returned.

## 3. Investigate a collection gap

1. **Fix the account, Region and time first.** Record the requesting identity, bucket owner, object key, UTC interval and request ID when available. Use the Region and account associated with the relevant evidence. Cross-account operations can be visible to the caller and resource owner under their own matching configurations. One side's log is an incomplete view of the other.
2. **Reconstruct the configuration at the event time.** Obtain historical trail scope, selector settings and logging status from known snapshots, audit records and approved change records. Treat a present-day configuration as a new observation. Compare resource type, ARN prefix and event name, and confirm that another selector or trail did not cover the gap.
3. **Inspect the source delivery.** Check the intended S3 destination, account and Region partition, relevant delivery times, and retention. In the CloudTrail log filename, the timestamp refers to delivery. Use `eventTime` within the JSON to place the activity. A selector match alone leaves the log's actual arrival open. For already delivered logs, see [CloudTrail log integrity]({{ '/wiki/cloudtrail-log-integrity/' | relative_url }}).
4. **Compare the SIEM with the original.** Look for a known neighboring event from the same collection path and check its raw record, ingestion time, time mapping and parser fields. Search on the event identifier when you have one. If the source has a record and the SIEM lacks it, focus on forwarding, parsing, indexing and retention.
5. **Escalate a confirmed coverage change.** Compare change events such as `PutEventSelectors`, `UpdateTrail` and `StopLogging` with the authorized operator, resource and change window. Keep an approved configuration baseline and alert on scope drift, logging interruption or delivery errors through an independent management-event monitoring route. Planned cost or coverage changes are common. A gap can also be produced by unauthorized configuration changes. Preserve the affected interval, the available change records and configuration evidence before restoration through the incident process.

**Product timing.** As of the review date, AWS documents December 21, 2026 as the planned start for delivery of new S3 Lifecycle and S3 authentication failure data event types to trails already logging S3 data events. Treat that as a future change at the review date. The lesson's `GetObject` match test is separate from that rollout. Review the provider's scope and billing details against the actual event date. [AWS data event guidance](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html)

### Read-only checks in an authorized account

Use AWS CLI v2 with an approved identity that can call `cloudtrail:GetEventSelectors` and `cloudtrail:GetTrailStatus` on the trail. Replace the illustrative trail ARN and use the actual home Region for selector inspection. Status is Region-specific. Where relevant, query the affected Region as well using the ARN and record which Region each response describes.

```bash
trail='arn:aws:cloudtrail:us-east-2:123456789012:trail/ExampleAuditTrail'
aws cloudtrail get-event-selectors --trail-name "$trail" --region us-east-2
aws cloudtrail get-trail-status --name "$trail" --region us-east-2
```

Inspect `EventSelectors` or `AdvancedEventSelectors` in the first response. In the second, inspect `IsLogging`, timestamps and `LatestDeliveryError` when returned. Compare the timestamps with the investigation interval. A successful command or healthy status now cannot establish continuity in the past. If you get a permissions, ARN or Region error, verify the authorized profile, full trail ARN and Region before using either response as evidence.

## 4. Offline lab · eight selector decisions

In a directory you control, save <a download href="{{ '/assets/labs/cloudtrail-s3-selector-evidence/selector-cases.json' | relative_url }}">selector-cases.json</a> and <a download href="{{ '/assets/labs/cloudtrail-s3-selector-evidence/review-selectors.py' | relative_url }}">review-selectors.py</a> next to each other. The JSON has fictional selector settings and flattened event fragments with a single relevant resource type and ARN per case. The examples were authored for this exercise. The Python 3 program uses no credentials and makes no network requests.

```bash
python3 review-selectors.py
```

| Case | Expected | Reason |
| --- | --- | --- |
| `read-in-scope` | `in-scope` | All read selector conditions match |
| `reported-denial` | `in-scope` | The supplied record fragment matches the fields. Whether a service emits a given denied operation depends on the service and context |
| `same-bucket-other-prefix` | `outside-scope` | The key prefix differs |
| `similar-prefix` | `outside-scope` | `reports-old/` differs at the boundary after `reports` |
| `write-in-prefix` | `outside-scope` | The API and read flag differ |
| `management-event` | `in-scope` | The separate management selector matches |
| `missing-arn` | `insufficient-fields` | The fragment lacks the resource ARN required to evaluate the prefix |
| `other-bucket` | `outside-scope` | The bucket in the ARN differs |

On a copy of the fixture, remove the trailing slash from the selector prefix and rerun. `similar-prefix` should become `in-scope`. Restore the slash to restore the baseline. If a file is missing, check the filenames and whether they sit in the same directory. If a result differs, compare the ARN, operation and category with the exact fixture.

**Verification scope.** Python 3.12 was used to execute the fictional baseline and prefix regression. This exercise implements only positive Equals and StartsWith conditions on normalized fixtures. The uncertainty label reflects incomplete fixture input. AWS behavior and the CLI examples were reviewed against documentation. No AWS account or delivery pipeline was exercised.

## 5. Check your understanding

1. **Event history has no GetObject. Where should you look?** Check the historical data selector settings and the trail's destination or a data event store with the relevant coverage.
2. **The current selector matches. Does that establish that the request was logged last week?** Check the selector and logging status at the time, then look for source delivery and retention evidence.
3. **A matched record shows AccessDenied. Was the object transferred?** The record reports a denial for that request. Investigate other request IDs and transfer evidence before drawing a broader conclusion.

**Completion criteria.** Reproduce the eight results and the boundary regression. Write a short case note identifying where you searched, the selector scope supported for the incident interval, delivery evidence, and remaining unknowns.

## Official references

Reviewed 2026-12-04 against the AWS CloudTrail documentation available on that date.

- Event history's Region, event category and retention scope. [Working with event history](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html)
- Supported S3 data events and the announced December 2026 change. [Logging data events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html)
- Selector fields, operators and trail replacement behavior. [AdvancedFieldSelector](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_AdvancedFieldSelector.html) · [PutEventSelectors](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_PutEventSelectors.html)
- Read-only configuration and delivery checks. [Managing trails with the AWS CLI](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-additional-cli-commands.html) · [GetTrailStatus](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_GetTrailStatus.html) · [Log file examples](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-examples.html)

[Trace which writer committed an S3 conditional update]({{ '/wiki/s3-conditional-write-evidence/' | relative_url }})

[Reconcile late and corrected CloudTrail records]({{ '/wiki/cloudtrail-addendum-evidence/' | relative_url }}) to update an investigation timeline from raw records and delivery timestamps.
