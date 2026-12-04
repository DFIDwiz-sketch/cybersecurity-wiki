---
title: "Sigma Correlation · Count Events and Distinct Accounts"
description: "Compare event_count and value_count for sign-in evidence, and test grouping, duplicates and time boundaries offline."
category: blue-team
tags: [Sigma, Detection Engineering, SIEM, Authentication, Blue Team, DFIR]
level: Beginner
updated: "2026-12-03"
translation_url: /ko/wiki/sigma-correlation-count-evidence/
---

Three sign-in denials from one network address can mean that one person mistyped a password repeatedly or that several accounts were involved. A count of records answers the first question about volume. A count of distinct account identifiers answers the second question about breadth. Start with the unit you want to measure.

## 1. From a base rule to a correlation

**Sigma** is a rule format. A **base rule** selects matching records from a declared log source. A **correlation rule** references one or more rules and defines an aggregate or relationship. In this exercise a single base rule selects normalized denial outcomes from a fictional identity gateway. A **group** is the set of eligible records that share a key, here the exact pair `TenantId` and `SourceAddress`. A **time window** limits how much history contributes to a match. A **principal ID** is the gateway's stable identifier for the account associated with an event.

| Correlation type | What it counts within each group | Three denial records for the same principal |
| --- | --- | --- |
| `event_count` | Matching events produced by the referenced selection | 3 |
| `value_count` | Different values of the field specified by `condition.field` | 1 when counting `PrincipalId` |

Both examples use a five-minute timespan and `gte: 3`. The threshold is deliberately small for an offline exercise. Develop production thresholds from known traffic and your detection goal. Sigma describes the rule intent. Field normalization, collection, deduplication, scheduling and backend support determine the deployed query's actual behavior.

<figure>
  <img src="{{ '/assets/diagrams/sigma-correlation-count-en.svg' | relative_url }}" alt="After grouping three denied sign-ins by tenant and source, the event count is three in each example. One example has one distinct principal and the other has three.">
  <figcaption>The same event count can describe two different account distributions within one group and time window.</figcaption>
</figure>

## 2. Walk a normal example and its alternate outcome

An approved kiosk logs three denied sign-ins for the same employee over 20 seconds while their app retries. With identical group fields and three independent audit event IDs, `event_count` reaches 3 and `value_count` stays at 1. If the same group has denials for three different accounts in a short interval, both counts reach 3. This could indicate attempted credential abuse, a scheduled test, or a shared gateway during an identity outage. Confirm source attribution and the account outcomes before choosing a response.

A single event collected twice contributes only one event if the pipeline reliably removes replicas; two real attempts with different IDs still count twice. Avoid deduplicating by time and principal alone. Different tenants can reuse account IDs and addresses. Group by both fields and compare address sharing, proxies and approved egress. Use the source field documented by the gateway and preserve its provenance. Client-supplied forwarding data and NAT addresses can have different meanings.

## 3. Collect the inputs and validate the translated rule

| Evidence | What to record | Why it matters |
| --- | --- | --- |
| Gateway source and normalized records | Gateway or tenant, source provenance, event ID, UTC event time and ingest time, outcome, stable principal ID | Explains field mapping, duplicates, missing values and delayed delivery. |
| Correlation execution | Rule version, backend version, generated query, grouping, time field, interval boundaries, threshold, schedule and query output | Shows how the SIEM evaluated the translated rule. |
| Investigation context | Approved test or change window, authentication and session outcomes, policy results and follow-up app audit | Separates an alert from an access or impact finding. |

Choose the population before comparing the counters. In the offline profile, a record must have every mapped grouping and principal field, and a stable duplicate key within its tenant and the single fixture stream. Both metrics use that same population. Set aside missing mapped values with a count, and verify what the production backend does with nulls. If your event-volume metric is intended to count unknown principals too, document the populations separately. Monitor indexing delays and missing field rates rather than treating a lower count as reduced activity.

The fixture uses a rolling window on event time: an event at time `t` includes other eligible events in `(t − 300s, t]`. Static bins can split a short burst at a boundary. Equal timestamps and late records also depend on the backend. Verify field mapping, exact time boundaries, lag allowance, and whether distinct counts are exact or approximate. Compare the same fixtures against the converted rule in an authorized test index before enabling operational alerts. A schema-valid rule is only one validation step.

For triage, compare the source with inventory and recent changes. Correlate repeated denials with trusted authentication success and authorization records if present. Preserve the original match and contributing records. An alert can prioritize investigation, while containment and impact claims require independent evidence. Use [detection validation]({{ '/wiki/detection-validation/' | relative_url }}) for the end-to-end alert path and [incident timelines]({{ '/wiki/incident-timeline-evidence/' | relative_url }}) for clock and ingest uncertainty.

## 4. Run eight offline controls

Download the [Sigma example rules]({{ '/assets/labs/mr_lab_gateway_counts.yml' | relative_url }}) and [sigma_count_lab.py]({{ '/assets/labs/sigma_count_lab.py' | relative_url }}). The YAML has three documents: a synthetic base rule with a custom log source and two correlation rules that reference its UUID. The fictional source names and fields require your own mapping before use with any backend. The Python script is an independent reference exercise with built-in synthetic records. Run it on an authorized host with Python 3.10 or newer. It sends no network traffic and needs no SIEM credentials.

```sh
python3 sigma_count_lab.py
```

| Cases | Expected peaks and what changes |
| --- | --- |
| C01–C02 | One repeated principal gives 3 events and 1 value. Three principals, even across a static bin boundary, give 3 and 3 with the rolling window. |
| C03–C04 | Duplicate input or another tenant leaves 2 events and 2 values in the group with the highest observed counts. Neither reaches 3. |
| C05–C06 | Exactly 300 seconds falls outside the earlier edge of the lab window. Reordered arrival does not change a result sorted offline by event time. |
| C07–C08 | Missing mapped principal and a success record are excluded for different reasons, leaving 2 and 2 in both cases. |

Expect `8 controls passed.` If a modified fixture fails, inspect the event IDs, normalized key, time order and excluded counts. The Python lab was executed with Python 3.12.16. The YAML documents were checked against SigmaHQ's detection and correlation JSON schemas and their base-rule references verified. No Sigma backend conversion, live data ingest or SIEM evaluation was executed. The Python lab models this example's window and data handling, rather than running the YAML directly.

## 5. Check your understanding

1. **What does a high volume but low distinct count establish?** It establishes repeated matching activity concentrated on fewer recorded principals within the group. Determine the cause from trusted context.
2. **What happens if a service combines two tenants by source address alone?** Independent denials may be counted together. Preserve tenant scope and validate the join fields.
3. **Why can the SIEM miss the fixture that crosses a static bin boundary?** Each bin may be below the threshold even though the rolling five-minute window meets it. Compare the translated query semantics with the intended window.

Finish when you can predict the eight cases, name the required fields, and explain why a successful schema check, an offline reference match and an operating SIEM alert are three separate results.

## Official references

Reviewed 2026-12-03. SigmaHQ's published correlation specification is version 2.1.0, released 2025-08-02. Verify support against your converter, pipeline and backend versions.

- [SigmaHQ correlation rules specification](https://sigmahq.io/sigma-specification/specification/sigma-correlation-rules-specification.html) · [SigmaHQ base rules specification](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html).
- [SigmaHQ JSON schemas used for validation](https://github.com/SigmaHQ/sigma-specification/tree/ba9251aa834b11a70dbf80836b453dba99c5159e/json-schema).

Previous · [Detection validation]({{ '/wiki/detection-validation/' | relative_url }})  
Next · [Incident timelines and clock uncertainty]({{ '/wiki/incident-timeline-evidence/' | relative_url }})

## Validate event order next

[Investigate Sigma temporal correlation]({{ '/wiki/sigma-temporal-order-evidence/' | relative_url }}) to compare stage ordering, group keys and time boundaries.
