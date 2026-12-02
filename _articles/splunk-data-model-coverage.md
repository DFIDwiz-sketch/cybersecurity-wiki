---
title: "Splunk Data Model Coverage · Explain a Zero in tstats"
description: "Compare raw events, current data model results, and acceleration summaries to distinguish coverage gaps from a quiet interval."
category: blue-team
tags: [Splunk, Data Model Acceleration, CIM, Blue Team, Detection Engineering, SIEM]
level: Intermediate
updated: "2026-12-02"
translation_url: /ko/wiki/splunk-data-model-coverage/
---

A scheduled login detection returns zero. A known test login appears in the raw index for the same interval. The result may depend on how the search selects data. Inspect three stages using the same time and event population: searchable source records, events eligible for the data model, and the acceleration summaries that currently represent that model. For basic navigation, start with [Splunk security investigations]({{ '/wiki/splunk-basics/' | relative_url }}).

## 1. Know which data each search can see

A **data model** specifies datasets with rules that select events and expose fields. A **root dataset** is the top-level dataset selected in a `tstats FROM datamodel` query. Splunk's **Common Information Model (CIM)** gives different sources a shared vocabulary. A log can be present in an index while missing a tag, field mapping or other constraint required by a CIM dataset. **Data model acceleration** maintains separate index structures, called TSIDX summaries, so supported searches can aggregate faster. A configured summary range is a coverage target. Actual coverage depends on when summarization finished, what was retained or backfilled, and whether the summary reflects the current model definition.

| View | What it counts | What a zero supports |
|---|---|---|
| Raw search | Searchable records in approved indexes matching the source, filters and time range | No matching records returned by this particular raw search. Verify source generation and visibility separately. |
| `tstats summariesonly=false` | Results for the selected model and dataset, using current summaries and eligible unsummarized data as supported | No matches under the selected model and search conditions. Check the filters, event mapping and search completion. |
| `tstats summariesonly=true` | Matches available in usable acceleration summaries for the model | No matching summary records were returned. The interval may be quiet, unsummarized or only partly summarized. |
| Model constraint change | Older summary directories can represent the previous definition | Keep `allow_old_summaries=false` in the comparison. Enabling it may mix definitions and makes a clean before/after comparison harder. |

## 2. Compare one stable interval

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/splunk-data-model-coverage.svg' | relative_url }}" width="360" height="322" alt="A fixed test window has 23 searchable raw login events and 23 events in the current model search, but the summary-only search returns zero. Check summary coverage after verifying the queries select the same cohort.">
  <figcaption>Illustrative counts for one fixed interval and one approved test cohort. The raw and model counts agree, while the summary search has a gap.</figcaption>
</figure>

In a fictional lab, 23 synthetic login records exist in the approved `auth_lab` index during 09:10–09:15 UTC, and all 23 are intended to map to the CIM Authentication root. The model search with fallback also returns 23. The same model query run against summaries alone returns no row for the interval. All jobs finished with no reported partial results. With an aligned cohort, that difference is consistent with a summary gap. Inspect acceleration status and return to the same window once its summary is ready. If the fallback search had also returned zero, first check whether those records enter the model at all.

For a read-only comparison on Splunk Enterprise 10.6 with CIM installed, use an authorized test index and a root dataset you can query. Use one absolute time range on all three jobs, set the display timezone consistently, and select a completed five-minute interval. The fictional `lab:auth` source should contain only events expected to qualify for the model in that interval. Adapt the index and source type to the approved test setup. The raw search intentionally counts the expected cohort independently of CIM tags.

```spl
index=auth_lab sourcetype=lab:auth
| bin _time span=5m
| stats count AS raw_count BY _time
```

```spl
| tstats summariesonly=false allow_old_summaries=false count AS model_count
  FROM datamodel=Authentication.Authentication
  WHERE index=auth_lab BY _time span=5m
```

Run the second search again with `summariesonly=true` and name the count `summary_count`. If the index includes other authentication sources, restrict all three searches to the same population before comparing. For an empty time bin, distinguish a completed search returning no row from an incomplete job or a job error. A dashboard that fills gaps with zero can hide this distinction.

## 3. Find the missing stage and respond

1. **Prove a comparable baseline.** Preserve the original event ID or an approved synthetic marker, native event time and timezone, index, source type and ingestion time. Record the actual time bounds, model/root names, model definition or relevant constraints, app context, role, exact query and job result. Verify all expected search peers completed. Rerun over a stable window if ingestion or summary building changed the cohort between searches. If the last few minutes differ, check [event and index time]({{ '/wiki/incident-timeline-evidence/' | relative_url }}) before attributing the discrepancy to acceleration.
2. **If raw and model disagree, examine eligibility.** Confirm index scope and root/child constraints, CIM tags, field extractions or aliases, app visibility and role context. Use a known marker and verify the expected and observed values on its raw event. Additional filters or grouping on fields missing from some events can also change counts. The model fallback cannot turn unmapped records into eligible ones.
3. **If the current model and summary disagree, check the summary.** Compare the affected interval against summary and backfill ranges and check status, rebuild history and search errors with the model owner. Close to the newest interval, check summarization lag. After model edits, check when current-definition summaries became usable. Record whether counts converge on a stable replay. A summary gap alone does not prove that the input stopped or that anyone interfered with collection.
4. **Assess the detection's exposure.** A defective mapping can hide even accurately indexed activity from rules built on the model. If a high-priority detection used summary-only results during a gap, agree on a bounded, approved fallback or direct-index review. Compare stable event identities before reprocessing alerts from overlapping windows. Run this in the test context before changing production defaults. Wider fallback can cost more search time. Escalate suspected unauthorized configuration changes only after matching audit and change records. [Validate detection and delivery]({{ '/wiki/detection-validation/' | relative_url }})

## 4. Offline practice · Compare eight result sets

Download <a href="{{ '/assets/labs/splunk-data-model-coverage/coverage-counts.csv' | relative_url }}" download>coverage-counts.csv</a> in a system where you are authorized to run Python 3. The CSV contains fictional counts for one stable interval per row. All completed searches in each scenario were intended to use the same population. A blank is unknown and differs from a confirmed zero. This exercise flags the next evidence to check and does not emulate Splunk's query engine.

Save the code as `review_coverage.py` beside the CSV and run `python3 review_coverage.py coverage-counts.csv`.

```python
import csv
import sys


def compare(row):
    fields = ("raw_count", "model_count", "summary_count")
    if any(row[field] == "" for field in fields):
        return "incomplete-search-evidence"
    raw, model, summary = (int(row[field]) for field in fields)
    if min(raw, model, summary) < 0:
        raise ValueError("counts must be nonnegative")
    if summary > model or model > raw:
        return "recheck-comparison"
    if raw == 0:
        return "no-matches-in-scope"
    if model < raw and summary < model:
        return "check-model-and-summary"
    if model < raw:
        return "check-model-scope"
    if summary < model:
        return "check-summary-coverage"
    return "counts-agree"


with open(sys.argv[1], newline="", encoding="utf-8") as file:
    results = [(row["case"], compare(row)) for row in csv.DictReader(file)]
for case, result in results:
    print(case, result)
```

| Case | Expected label | Next evidence |
|---|---|---|
| covered | `counts-agree` | Verify individual marker identity when the decision depends on one event. Equal totals can hide substitution. |
| summary-gap, partial-summary | `check-summary-coverage` | Inspect availability of current summaries for that time window. |
| mapping-gap | `check-model-scope` | Test the event's tags and model constraints. |
| both-gaps | `check-model-and-summary` | Find omissions at both stages using the same cohort. |
| empty | `no-matches-in-scope` | The three completed searches found no matching records. Check source activity separately if expected. |
| unverified | `incomplete-search-evidence` | Fix or inspect the incomplete job before drawing a conclusion. |
| scope-mismatch | `recheck-comparison` | Confirm time, role, constraints and job snapshot before interpreting the counts. |

If the empty and unverified cases produce the same label, check where you convert blank fields to counts. For a control, set the first raw count to `-1` in a copy. The script should exit nonzero before printing labels. All eight rows and this invalid-count control were executed with Python. The SPL and product behavior were reviewed against official documentation.

## 5. Check your reasoning

1. **The summary-only search is empty, but a fallback query finds your marker. Did the source stop sending logs?** The recorded marker is available to the model. Check summary coverage and job status. Use input and source evidence to assess delivery for other records.
2. **The raw search returns 17, and both model searches return zero. Will widening the summary range fix it?** First verify the searches use comparable scopes and check the model's selection rules. Widening a summary does not make an ineligible event qualify.
3. **All three totals agree. Is a specific failed login present?** Locate the same stable event or marker in each relevant result. Count parity alone does not establish row identity.

You are done when you can reproduce the eight labels and the invalid-count rejection, and can name evidence that distinguishes a summary gap, a model gap and an incomplete search.

## Official references

Reviewed December 2, 2026. The SPL example targets the cited Splunk Enterprise 10.6 reference. Confirm availability and field mappings in the installed CIM release and deployment.

- Splunk Enterprise 10.6 command syntax and summary options, September 2026 documentation. [tstats search reference](https://help.splunk.com/en/splunk-enterprise/spl-search-reference/10.6/search-commands/tstats)
- Summary and backfill ranges, app context, and summary-only searches in the September 2026 Enterprise 10.6 and Cloud documentation. [Enterprise data model acceleration](https://help.splunk.com/en/splunk-enterprise/manage-knowledge-objects/knowledge-management-manual/10.6/use-data-summaries-to-accelerate-searches/accelerate-data-models), [Cloud data model acceleration](https://help.splunk.com/en/splunk-cloud-platform/manage-knowledge-objects/knowledge-management-manual/10.6/use-data-summaries-to-accelerate-searches/accelerate-data-models)
- Authentication model query example and source fields for Enterprise Security 8.4, February 2026 documentation. [Splunk AI Toolkit troubleshooting](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.4/splunk-ai-toolkit/splunk-ai-toolkit-troubleshooting-in-splunk-enterprise-security)
