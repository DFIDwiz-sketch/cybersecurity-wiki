---
title: "Sigma Temporal Correlation · Prove Event Order Before Alerting"
description: "Compare unordered and ordered correlation, test time and grouping boundaries, and verify approval, change and health-check evidence."
category: blue-team
tags: [Sigma, Detection Engineering, SIEM, Log Collection, Blue Team, DFIR]
level: Beginner
updated: "2026-12-04"
translation_url: /ko/wiki/sigma-temporal-order-evidence/
---

**Learning goal.** Determine whether three records provide evidence of an approved maintenance sequence. Build and test the time, ordering and grouping assumptions before translating a correlation to your SIEM. For thresholds and distinct counts, start with [Sigma correlation counts]({{ '/wiki/sigma-correlation-count-evidence/' | relative_url }}).

## 1. Decide what the relationship means

A **base rule** identifies one kind of event. A **correlation** combines those matches to answer a question about how they relate. **Group-by** defines which events can belong to the same group. **Timespan** limits the time between the first and last events of a matching combination. If a team changes a service, it may want evidence that approval preceded application and that a health check passed afterward. Three events from the same device can belong to different changes, so preserve a stable change-run ID too.

| Type | Question | Example |
| --- | --- | --- |
| `event_count` | How many events matched? | At least three recorded actions in five minutes |
| `temporal` | Did every referenced stage occur in the interval? | Approval, apply and healthy all appear in the same group |
| `temporal_ordered` | Did those stages occur in the specified order within the interval? | Approval, then apply, then healthy in that group |

Sigma specifies that the rule list order matters for ordered correlation. The toy exercise below uses strictly increasing event timestamps. If two events have the same timestamp in production, identify whether the backend applies a tie rule and whether the underlying source has trustworthy sequence information. A synthetic tie policy is a test assumption.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/sigma-temporal-order-evidence-en.svg' | relative_url }}" alt="Approval, change applied and health check passed are recorded in order within five minutes for the same asset and change-run ID.">
  <figcaption>The illustrated match requires both grouping fields to agree and the three event times to follow the expected order.</figcaption>
</figure>

## 2. Follow a normal approved deployment

A fictional service update for asset `node-01`, change run `run-a`, is approved at 10:00:10 UTC, applied at 10:00:50 and reported healthy at 10:01:30. Approval comes from the change system, apply from the deployment service, and health from a separate check running against that instance. The span is 80 seconds. Both proximity and ordered proximity match.

An alternative run produces all three markers in reverse order. Proximity still matches. The ordered rule fails and an analyst checks for source timestamp mistakes, a health record tied to an earlier deployment, or an apply action performed before approval. Evaluate the change system and independently collected evidence before assigning intent. An approved-looking record written by an untrusted source or copied from another change is weak evidence.

This illustrative **correlation section** assumes three named base rules, `maintenance_approved`, `maintenance_applied` and `maintenance_healthy`, and a consistent normalized schema. It shows the intended relationship. Supply your own base rules, log sources and field mapping before conversion.

```yaml
correlation:
  type: temporal_ordered
  rules:
    - maintenance_approved
    - maintenance_applied
    - maintenance_healthy
  group-by:
    - AssetId
    - ChangeRunId
  timespan: 5m
```

## 3. Preserve and interpret the inputs

1. **Validate each base rule separately.** Keep source identity, event ID, raw timestamp, normalized event time and the ingestion time. Confirm that apply signals successful application and that healthy is a check of the changed instance. A pipeline can turn different stages into the same normalized event by misparsing them.
2. **Check the join keys.** Compare stable asset and run identifiers across all sources, including the expected namespace or tenant. If the audit system omits the target or the health check omits the run ID, mark the sequence as unconfirmed until you have a supported mapping. A broad join such as hostname alone can combine independent runs. Copies or retries can multiply result rows. Preserve source event identifiers and verify how the backend or alert layer handles repeat matches.
3. **Compare event order with arrival.** A forwarder delay can deliver the apply record after health, even when the source timestamps describe the expected order. Capture clock offset estimates and timestamp precision if stages come from different systems. Preserve both views. See [event versus index time]({{ '/wiki/splunk-index-time-evidence/' | relative_url }}) for Splunk-specific interpretation.
4. **Test time cutoffs in the exact backend.** Test cross-bucket records, exactly-on-boundary spans, late arrivals, ties, missing keys and incomplete sequences. Check which clock the query uses, whether the window slides and whether scheduled searches revisit late records. A converter warning or a query that silently drops sorting can change the result. Record Sigma, converter, backend and processing-pipeline versions. Inspect generated queries and execute approved controls in the actual environment before relying on alert behavior.
5. **Use unmatched cases as investigation leads.** Compare maintenance coverage with the change inventory. If a known change lacks a matched sequence, determine which stages are missing and whether raw source records reached the backend. Ordered correlation here is a positive match rule. A non-match needs independent investigation to establish a gap, a bypass or an unauthorized change.

## 4. Offline lab · compare ten cases with SQLite

In a directory you control, save <a href="{{ '/assets/labs/sigma-temporal-order-evidence/maintenance-events.csv' | relative_url }}" download>maintenance-events.csv</a> and <a href="{{ '/assets/labs/sigma-temporal-order-evidence/review-sequence.py' | relative_url }}" download>review-sequence.py</a> next to each other. Use Python 3 with its standard `sqlite3` module. The CSV contains synthetic, already normalized records. Their integer times are relative seconds within each case. The script uses no network and makes no changes to a SIEM.

```bash
python3 review-sequence.py
```

The SQL self-joins three distinct stage values on case, asset and run. It checks the time between the earliest and latest candidate records using an inclusive 300-second bound. The ordered column additionally requires approval time < apply time < health time. Output is one row per case. The `arrival_s` value is included for visual comparison but excluded from this event-time query.

| Case | Temporal / ordered | Explanation |
| --- | --- | --- |
| `normal` | 1 / 1 | Same asset and run, in order |
| `reverse` | 1 / 0 | All stages present, wrong order |
| `cross-bucket` | 1 / 1 | 298, 301 and 304 cross a fixed five-minute boundary but span only six seconds |
| `boundary-300` | 1 / 1 | Exactly 300 seconds meets the lab's inclusive bound |
| `over-300` | 0 / 0 | 301 seconds exceeds the bound |
| `late-arrival` | 1 / 1 | Apply arrives last, but the event times give the tested order |
| `tied-time` | 1 / 0 | Equal event times fail this lab's strict ordering check |
| `mixed-run` | 0 / 0 | Apply belongs to another run |
| `missing-run` | 0 / 0 | The missing key becomes SQL NULL and cannot join |
| `incomplete` | 0 / 0 | The health stage is absent from the fixture |

If a file cannot be opened, check both filenames and locations. If a case differs, inspect the stage, grouping values and integer clocks. For a controlled variation, change only the `late-arrival` apply event time from 30 to 65. Temporal proximity should remain 1 and ordered should become 0. Restore the file to confirm the baseline.

**Verification scope.** The CSV and SQLite model were executed in Python 3.12 with all ten cases and the controlled variation. This is a reference exercise using supplied base-rule results. It does not compile Sigma YAML, model an alert schedule or certify a vendor's correlation support.

## 5. Check your understanding

1. **All three events are in five minutes, but the check occurred before apply. Does the ordered rule match?** The ordering condition fails. First confirm clock precision and whether the check belongs to the same run.
2. **The only grouping field is the asset. Why might a test pass incorrectly?** Overlapping changes on one device can be joined into a fictional sequence. Add a verified run identifier when it is available across the sources.
3. **No ordered match was emitted. Does that prove approval was bypassed?** Look at base matches, ingestion delay, join fields and backend behavior. The absence of a positive match does not establish the cause.

**Completion criteria.** Reproduce the table and the changed `late-arrival` case. Write a note identifying the source for each stage, both grouping fields, the time field and the actual window semantics. Then list the controls needed for the deployment backend. See [detection validation]({{ '/wiki/detection-validation/' | relative_url }}).

## Official references

Reviewed 2026-12-04.

- Sigma Correlation Rules Specification 2.1.0, published 2025-08-02. Compatibility, temporal proximity, grouping and ordered proximity. [Specification](https://sigmahq.io/sigma-specification/specification/sigma-correlation-rules-specification.html)
- SigmaHQ documentation available on the review date. Correlation type descriptions and backend examples. Support differs by backend and version. [Correlations](https://sigmahq.io/docs/meta/correlations.html)
- SQLite reference, reviewed on the date above. Multi-argument scalar `min` and `max` and aggregation functions used to interpret the query. [Core functions](https://www.sqlite.org/lang_corefunc.html) · [Aggregate functions](https://www.sqlite.org/lang_aggfunc.html)
