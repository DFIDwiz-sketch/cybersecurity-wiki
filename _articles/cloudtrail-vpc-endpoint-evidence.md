---
title: "CloudTrail VPC Endpoint Evidence · Interpret VpceAccessDenied"
description: "Distinguish endpoint policy denials from network flow decisions and service errors, then validate nine synthetic CloudTrail cases."
category: cloud
tags: [AWS, VPC, CloudTrail, VPC Endpoints, Cloud Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-03"
translation_url: /ko/wiki/cloudtrail-vpc-endpoint-evidence/
---

A workload's network flow is marked `ACCEPT`. In the same incident window, CloudTrail shows `VpceAccessDenied` for a KMS API call. Both can be true. A network flow describes traffic at a particular observation point. An endpoint-policy decision concerns an API request through that endpoint.

## 1. Identify the layers

A **VPC endpoint** is a path from a virtual private cloud to a supported service. An **endpoint policy** is a resource-based policy attached to an endpoint that supports it. This policy controls which requests can use the endpoint. Identity and service-resource policies still apply. An apparently permitted endpoint path gives no blanket access to keys, buckets or other resources.

A CloudTrail **network activity event** is an AWS API audit record from the endpoint owner's perspective for a supported, explicitly enabled event source. CloudTrail uses `eventCategory: NetworkActivity` for these records. The log describes an API event at the endpoint boundary, so it answers different questions from a flow record or an investigation of the target resource.

| Evidence | Question it answers | What to check next |
| --- | --- | --- |
| VPC Flow Logs | Was traffic observed and how was it classified at the selected observation point? | Direction, interface or resource scope, time window and flow coverage |
| CloudTrail `NetworkActivity` | Which recorded API call used the endpoint and did it report an endpoint-policy denial? | Endpoint ownership, caller context, service, action and error |
| Service management or data events, plus application evidence | What service operation or application outcome is visible? | Service-specific audit coverage and the resource owner's evidence |

<figure>
  <img src="{{ '/assets/diagrams/cloudtrail-vpc-endpoint-en.svg' | relative_url }}" alt="A workload sends an API request through a VPC endpoint. The endpoint policy can deny the request, or the request can continue to the service for authorization and processing.">
  <figcaption>A network flow is observed along the path. Endpoint policy and the service outcome are separate decisions.</figcaption>
</figure>

## 2. Compare two records from the endpoint owner's view

In a fictional shared-services VPC, account `111122223333` owns the KMS endpoint. A scheduled inventory job requests `ListKeys` through it. It uses a role in the same account and the application records a successful inventory run. A second request from an account absent from the team's inventory produces a different record. The simplified fields below are synthetic. AWS provides separate positive and negative `ListKeys` examples in its event documentation.

| Field | Scheduled request | Request denied by endpoint |
| --- | --- | --- |
| `eventCategory` | `NetworkActivity` | `NetworkActivity` |
| `eventSource` / `eventName` | `kms.amazonaws.com` / `ListKeys` | Same |
| `vpcEndpointId` | `vpce-0123456789abcdef0` | Same |
| `vpcEndpointAccountId` / `recipientAccountId` | `111122223333` / `111122223333` | Same |
| `userIdentity.accountId` | `111122223333` | `444455556666` |
| `errorCode` | Absent in this record | `VpceAccessDenied` |

`vpcEndpointAccountId` identifies the endpoint owner. `recipientAccountId` identifies the account to which the event was delivered. `userIdentity.accountId`, when usable, describes the account associated with the recorded caller identity. None of these fields substitutes for the target resource's owner or the human behind a role. In the denied example, record an endpoint-policy denial for this request and verify the unfamiliar account against the inventory at the time. A known sibling account can legitimately use shared services. An unmatched account warrants investigation and may reflect stale inventory, a partner integration, or credential misuse.

A generic `AccessDenied` does not identify the same enforcement point. A missing error code describes the observed record. In particular, a `ListKeys` event cannot establish that a workload decrypted anything. For a cryptographic API investigation, continue with [AWS KMS key-use evidence]({{ '/wiki/aws-kms-evidence/' | relative_url }}).

## 3. Confirm that the endpoint owner was collecting

1. Map the endpoint ID and Region to the endpoint owner's historical inventory. Check service name, policy revision, the owner and approved caller populations. Keep the account inventory and policy version that were valid at event time.
2. Verify that the endpoint owner was collecting the supported event source in the relevant Region and time window. Network activity is opt-in for trails and event data stores. Advanced selectors require `eventCategory = NetworkActivity` and `eventSource`. Check additional predicates such as `eventName`, `vpcEndpointId`, or the denial-only `errorCode = VpceAccessDenied`. Such a denial-only source provides no successful-call baseline. AWS added `userIdentity.arn` selection for trails in July 2026. The current guide excludes that network-activity selector from event data stores.
3. Check delivery, retention, ingestion and parser mapping. The default CloudTrail Event history shows regional management events and cannot stand in for a network-activity source. Check the delivered trail records or an established event data store configured to capture this category. Provision coverage through change control. Verify other management/data selectors remain represented, especially when migrating from basic to advanced selectors. AWS notes that network activity collection can incur charges.

For an approved read-only trail inspection, use AWS CLI v2 with `cloudtrail:GetEventSelectors` for the trail and use its home Region. Replace the example values with the authorized trail ARN, profile and Region. The command shows current selectors. Match them to historical change records before relying on them for an earlier incident. Syntax and permissions were reviewed in AWS documentation.

```sh
aws cloudtrail get-event-selectors \
  --trail-name 'arn:aws:cloudtrail:us-east-1:111122223333:trail/ExampleTrail' \
  --region us-east-1 --profile audit-readonly --no-cli-pager
```

## 4. Triage the detection and preserve evidence

Start with `eventCategory = NetworkActivity` and exact `errorCode = VpceAccessDenied` on ingested raw CloudTrail fields. Group by endpoint owner, endpoint ID, Region, source and action. Compare caller accounts and role issuers against an inventory scoped to that endpoint, and separate missing or unrecognized identities from confirmed external ones. Check deployment windows for expected policy rollouts. Prioritize unexpected caller/service pairs and bursts relative to ordinary endpoint traffic. The query depends on intact category, outcome and identity fields, coverage at the endpoint owner, and an up-to-date baseline.

Preserve original JSON, source object or store reference, UTC event/ingest times, `eventID`, `requestID` when present, endpoint ID, recipient, caller context and policy revision. Where a trusted service exposes the same request ID, compare it with service, Region, action and time. When multiple account views expose the same `sharedEventID`, preserve the individual records and link the views. An absent join field leaves a gap. A nearby flow can support a path or time-window hypothesis and may cover several requests. Avoid treating a flow as the exact API request.

Escalate unexpected successful activity separately from policy denials. Verify ownership, any recent approved change, session issuance and service-side effects before choosing containment. If credential misuse is confirmed or reasonably suspected, coordinate session containment through your response process and verify resource-side effects with the resource owner. One denial establishes a blocked attempt on this path. It cannot account for subsequent requests or data accessed through other paths.

## 5. Run an offline defense check

Download [cloudtrail_vpce_lab.py]({{ '/assets/labs/cloudtrail_vpce_lab.py' | relative_url }}). Run it with Python 3 on a host you own or are authorized to use. The nine cases are embedded synthetic records covering error classification, ownership, inventory and missing fields. No AWS SDK, credentials or calls are needed. Predict the result for each case before running it.

```sh
python3 cloudtrail_vpce_lab.py
```

| Controls | Expected reasoning |
| --- | --- |
| N01–N02 | Same account and known sibling are separate caller contexts, with no error recorded. |
| N03–N04 | The same unmatched caller can appear with an endpoint denial or without a recorded error. |
| N05 | An endpoint denial is identifiable even when caller account is unknown. |
| N06–N07 | A management event and a generic error answer different questions from an endpoint-policy denial. These are synthetic parser controls. |
| N08–N09 | Missing endpoint data or conflicting recipient context needs follow-up even when the denial is recorded. |

Expect `9 controls passed.` Check `python3 --version` if execution fails. If a modified fixture fails, compare error classification and caller/endpoint context as two independent results. The published Python test was executed with Python 3.12.16. CloudTrail delivery, live AWS policy evaluation and the AWS CLI were reviewed in documentation and were outside the executed lab.

## 6. Check your understanding

1. **Can a related flow say ACCEPT while the API event says VpceAccessDenied?** Yes. Compare the network observation, endpoint-policy decision and service outcome separately.
2. **Does zero match in Event history show there were no endpoint denials?** No. Verify coverage on the endpoint owner's network activity source with the correct event source, Region, selection and delivery.
3. **Does a caller account different from the endpoint owner prove credential theft?** No. Check the expected shared-service relationships, role/session evidence and the service outcome.

You have completed the chapter when you can predict the nine controls, identify the three account fields without conflating them, and give one corroborating source plus one unresolved question for an endpoint-denial alert.

## Official references

Reviewed 2026-12-03. The 2025 launch is historical context. Use the current guide for service coverage and selector support.

- AWS, February 2025. [Network activity events general availability](https://aws.amazon.com/about-aws/whats-new/2025/02/aws-cloudtrail-network-activity-events-vpc-endpoints-generally-available/).
- AWS, July 2026. [Identity-based filtering announcement](https://aws.amazon.com/about-aws/whats-new/2026/07/aws-cloudtrail-filter-useridentity-advance-selectors/).
- AWS current guides. [Network activity collection](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-network-events-with-cloudtrail.html), [event examples](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-events.html), [event fields](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html), [Event history scope](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html), [endpoint policy](https://docs.aws.amazon.com/vpc/latest/privatelink/vpc-endpoints-access.html) and [AWS CLI v2 selector inspection](https://docs.aws.amazon.com/cli/latest/reference/cloudtrail/get-event-selectors.html).

Previous · [VPC Flow Logs evidence]({{ '/wiki/vpc-flow-log-evidence/' | relative_url }})  
Next · [Verify CloudTrail delivery and integrity]({{ '/wiki/cloudtrail-log-integrity/' | relative_url }})
