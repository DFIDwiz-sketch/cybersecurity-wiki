---
title: "CloudTrail Addenda · Reconcile Late and Corrected Audit Records"
description: "Distinguish delayed delivery, corrected fields, and duplicate records, then revise an incident timeline without losing its original evidence."
category: cloud
tags: [AWS, CloudTrail, Cloud Security, Audit Logs, Blue Team, DFIR]
level: Beginner
updated: "2026-12-14"
translation_url: /ko/wiki/cloudtrail-addendum-evidence/
---

A CloudTrail trail can deliver a record after your alert window closes. It can also provide new information about a record you already reviewed. In both cases, the original report is part of the investigation. Preserve what the team knew when it made its decision, then show which evidence changed that decision.

Start with [CloudTrail log integrity]({{ '/wiki/cloudtrail-log-integrity/' | relative_url }}) for evidence preservation and [S3 data event selectors]({{ '/wiki/cloudtrail-s3-selector-evidence/' | relative_url }}) for coverage. This chapter uses management events delivered by a trail to Amazon S3. Other destinations can have different envelopes, fields, and retention.

## Read the record and its clocks

An **addendum** is an optional CloudTrail record element. AWS documents it from event schema version `1.08`. Its `reason` describes a delivery condition or a correction. `eventID` identifies a CloudTrail record. `requestID` identifies a service request when the service supplies it. `recipientAccountId` identifies the account receiving this view of the event. It can differ from the account in `userIdentity`. Keep the delivered account, Region, and service as provenance when you compare records.

| Evidence | What it tells you | What to do |
| --- | --- | --- |
| `DELIVERY_DELAY` | AWS reports a delivery delay. | Check the original event-time interval again and measure arrival lag from the available clocks. |
| `UPDATED_DATA` | An earlier record contained a missing or incorrect field. | Look for `originalEventID`, `originalRequestID` and `updatedFields`. Review the indicated fields alongside the archived original. |
| `SERVICE_OUTAGE` | A service experienced an outage that prevented logging to CloudTrail. AWS describes this reason as rare. | Record the visibility gap and compare independent sources. Use other evidence to establish scope and duration. |
| Same `eventID` and equivalent JSON within the same collection scope | The same record was seen more than once. AWS says most duplicates share the same event ID. | Count the equivalent copy once in a derived view. Keep every source pointer. |
| Same `sharedEventID` in different recipient accounts | Different account views relate to the same AWS action. | Link the views and preserve each one with its own event ID and recipient. |

AWS documents the three correction keys for `UPDATED_DATA`. A normalized record may lack them. Read the raw payload before concluding the relation is unavailable. Avoid assuming that a particular field path syntax, correction arrival order, or whole-record replacement rule applies across all producers and ingestion paths.

For an API operation, `eventTime` is AWS's UTC timestamp for completion of the request. The UTC time in a trail's S3 log filename represents file delivery at minute precision. Your collector can provide an independent first-seen or ingestion timestamp. These clocks answer different questions. An event can complete at 09:02 UTC, arrive in a file labeled 09:15 UTC, and enter the searchable index at 09:26 UTC. File delivery occurred around 13 minutes after the event at the filename's resolution. The additional time to search visibility includes your ingestion path. Use both timestamps plus collector health when investigating lag. A timestamp in a filename does not establish order inside the file.

<figure>
  <img src="{{ '/assets/diagrams/cloudtrail-addendum-en.svg' | relative_url }}" width="640" height="400" alt="Preserve the raw CloudTrail record and all three clocks. Route corrections through an explicit original-event check, and route delays or outages through a coverage check. Attach the result to a versioned timeline.">
  <figcaption>Record reconciliation and delivery investigation produce separate findings in the same timeline.</figcaption>
</figure>

## Follow an ordinary correction

The following values are synthetic identifiers and timestamps. They are a worked example, independent of AWS service field availability.

1. At 09:02 UTC, a deployment service calls `UpdateTrail`. By 09:18, your team has collected original record `evt-101` with no `sourceIPAddress`. The deployment ticket accounts for the actor and claimed change. The network origin remains unknown.
2. At 09:32, the collector receives `evt-145` with `addendum.reason = UPDATED_DATA`, `originalEventID = evt-101`, and `updatedFields` identifying `sourceIPAddress`. The archived records have the same recipient, Region, and service. The original request ID also agrees where present. The correction provides `192.0.2.44`, a documentation address here.
3. The analyst updates the case with the new field, the evidence reference, and the times at which the field became available and the case was revised. The analyst keeps the first conclusion and rechecks the corresponding deployment record and approved egress range. The IP alone establishes neither the person using the session nor authorization. A delayed arrival of `evt-145` does not by itself establish a second API call.

If another correction points to `evt-101` and offers a different address, preserve both candidates and escalate for review. The second delivery could have followed a replay or a separate ingestion route. Arrival order alone cannot resolve the disagreement.

## Collect, detect, and respond

Loss can occur in more than one place. A trail selector can exclude a call, a service can experience a logging gap, a delivery or ingest pipeline can fall behind, and a parser can drop nested fields. Someone with access to the logging or collection configuration may reduce visibility. Check change-control and configuration evidence before attributing a gap to an actor. Likewise, a genuine correction in an AWS-delivered file and modification of a stored log object raise different questions. If log file integrity validation was enabled for the time of interest, verify the delivered object against its signed digest chain and record the result alongside coverage gaps.

1. **Preserve the inputs.** Record bucket, object key and version ID if enabled, AWS account and Region, source record location, collection time in UTC, and a hash of the retained object. Preserve `eventTime`, `eventID`, `requestID`, `recipientAccountId`, `eventSource`, `awsRegion` and the complete `addendum` object in your analysis. Keep ingest timestamps and parser configuration on the collector side. Restrict access to raw records and keep only relevant fields in broadly shared reports.
2. **Check collection and arrival.** Identify the trail, event category and applicable selectors at the time of the activity. If you control the collector, compare observed availability with the usual delivery and ingestion latency for that source and Region. Search by `eventTime` for activity and by delivery or ingestion time for late arrivals. Use a lookback based on measured latency and documented requirements, and schedule case review when substantially late evidence affects a decision. Confirm a controlled, authorized baseline event reached S3 and the search index before treating silence as meaningful.
3. **Resolve corrections in a derived view.** Match `originalEventID` to the prior record and check source scope, service, and request ID when both values exist. Give missing originals a pending review state and revisit them when new files arrive. Send scope mismatches, same-ID payload conflicts, and competing corrections to a review queue. Keep both source records and record changes to the derived case view with the reason, timestamp, and reviewer.
4. **Reassess the incident.** Compare configuration history, deployment records, or workload telemetry for the affected period. Treat them as partial views with their own collection conditions. If an unexpected logging change is independently corroborated, preserve its configuration and related access evidence, coordinate restoration of collection, and record the period and actions that remain unverified.

An alert that fired from the original record can still be valid based on what was visible then. Keep its initial evidence and link the revised disposition. Before measuring alert rates, test that an equivalent replay counts once, a same-ID conflict creates a review item, and a late correction can revise an older case without inflating its activity count. No fixed latency threshold applies to every trail.

## Run an offline review

Use Python 3.9 or newer in your own or explicitly approved environment. The exercise uses only standard-library code and built-in fictitious cases. It reads no CloudTrail files and makes no network requests. The lab tests reconciliation logic. AWS delivery, outage behavior, AWS field serialization, and SIEM ingestion are covered by documentation review only.

[Download the Python lab]({{ '/assets/labs/cloudtrail-addendum-review.py' | relative_url }}).

```bash
python3 cloudtrail-addendum-review.py
```

Expect 12 `PASS` lines and `12 synthetic cases passed.` The exercise covers an unchanged original, canonical JSON replay and replayed correction, a candidate correction even when seen before the original, missing linkage, missing original, recipient or request mismatch, competing amendments, same-ID conflict, delay, and outage. The fixtures use a list for `updatedFields` as a teaching representation. The exercise checks explicit linkage, preserves both versions, and proposes review states. It models one reconciliation pass over the available records. Use an append-only evidence store with provenance and a separately versioned derived view in operational workflows.

If Python cannot find the file, run it from your download directory and check the filename. A `FAIL` line means a classification or preservation check differed from the expected fixture. Read the case name and compare record ID, recipient, service, Region, and request ID before changing the rules. Change one fixture's request ID on a working copy and confirm the mismatch is sent for review. This exercise needs no AWS credentials.

## Check your understanding

1. **At 10:00 an analyst searches `eventTime` up to 09:55. A file arriving at 10:10 includes a 09:45 event. Which time does the timeline use?** Place the call at 09:45, log the later file and collector timestamps as evidence availability, then reassess the original query's conclusion.
2. **Two recipient accounts show the same `sharedEventID`. Is there a duplicate to remove?** Keep both views. Use `eventID`, the recipient and the actual record content for equivalent-copy handling.
3. **A correction references a record absent from the index. What can you say?** You have an explicit reference and an unverified original. Search the raw archive and reconcile collection scope, retention, and ingest lag. Keep any proposed field change pending.
4. **Does `SERVICE_OUTAGE` establish that a particular request occurred?** The reason identifies a logging problem. Establish a specific request using available records and independent evidence, and document any remaining uncertainty.

You are done when you can explain the three clocks and the three reasons, reproduce the 12 fixture results, and show a versioned case note linking the baseline and correction or documenting why their relation remains unresolved.

## Official references

Reviewed 2026-12-14. Scope covers AWS's current record reference (including `addendum` since schema `1.08`) and current trail delivery documentation.

- Optional fields, original identifiers, event timestamp, and multi-account views. [AWS CloudTrail record contents](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html)
- Timestamp in S3 log object names and delivery format. [AWS CloudTrail log file examples](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-examples.html)
- Trail S3 paths and duplicate deliveries. [AWS CloudTrail log file retrieval](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/get-and-view-cloudtrail-log-files.html)
- File validation and its relationship to delivered evidence. [AWS CloudTrail log file integrity validation](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html)
