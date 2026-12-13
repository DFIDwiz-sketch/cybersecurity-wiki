---
title: "Splunk Scheduled Detection Gaps · Trace a Missing Alert"
description: "Trace a due time through scheduler records, the actual search window, event availability, alert evaluation and delivery."
category: blue-team
tags: [Splunk, Detection Engineering, Alerting, Blue Team, DFIR]
level: Beginner
updated: "2026-12-14"
translation_url: /ko/wiki/splunk-scheduled-detection-gap-evidence/
---

A detection that runs every five minutes sends no alert. A manual search for the same period finds the event later. Before changing the rule, find out whether the original job ran, what event-time bounds it actually searched, and whether the event was searchable while it ran. A rerun can establish what is searchable now. It cannot recreate the original data availability or actions.

Read [Splunk event and index time evidence]({{ '/wiki/splunk-index-time-evidence/' | relative_url }}) for the two event clocks. Use [detection validation]({{ '/wiki/detection-validation/' | relative_url }}) for end-to-end controls, and [data model coverage]({{ '/wiki/splunk-data-model-coverage/' | relative_url }}) if the saved search depends on accelerated summaries.

## 1. Separate five points in the pipeline

A **saved search** stores a search definition and settings. For a **scheduled alert**, the scheduler attempts to dispatch jobs regularly, the search produces results, Splunk evaluates a trigger and any suppression, and an action can send a notification or create a downstream record. A **SID** identifies a search job. One due time and one job are separate facts: the scheduler can defer a job, skip a run, or attempt it under a different execution context from the one you used manually.

| Evidence | What it answers | What to keep |
| --- | --- | --- |
| Rule and planned schedule | Which run and event-time interval were intended? | App, owner, rule name and revision, cron and its effective timezone, intended search bounds, trigger and throttle configuration. |
| Scheduler record | Did it dispatch, defer or skip the run? | Scope and node, scheduler time, outcome and reason when present, and the SID if you can link one. An absent record under incomplete collection means unknown. |
| Search job | What range did this job actually search, and how did it finish? | SID, dispatched and completed times, effective earliest/latest, job status, messages and results or count when available. Look for partial or failed execution, and retention limits for job artifacts. |
| Indexed event | Was this event in scope and available? | Original event time, parsed `_time`, `_indextime`, index, source, sourcetype and a stable event identity. Index time is an availability clue. Confirm execution context and data sources separately. |
| Trigger, action and destination | Did an alert qualify, was it throttled, and did the destination receive it? | Trigger evaluation, suppression evidence, action status and destination receipt or ticket ID where available. |

**The scheduling window** gives the scheduler latitude to start a job later than planned. **The search time range** selects events. Verify the effective bounds for the original SID before attributing a missing match to delay. A later dispatch can retain the originally scheduled bounds, as Cisco illustrates for scheduling-window adjustments. In SPL time searches, the lower event-time bound is inclusive and the upper is exclusive. An event exactly at `latest` belongs to a following interval that starts there. Inline time modifiers can override a UI time picker.

<figure>
  <img src="{{ '/assets/diagrams/splunk-scheduled-detection-gap-evidence-en.svg' | relative_url }}" alt="An event occurs at 10:04:50 inside the job range from 10:00 to 10:05 UTC. The job runs at 10:05:40 and finishes at 10:05:55. Indexing occurs at 10:06:15, after the original job completes." width="640" height="394">
  <figcaption>The two timelines share a clock but represent different evidence: selected event time and job or indexing time.</figcaption>
</figure>

## 2. Walk one ordinary run and one late event

All times, objects and evidence below are synthetic. The rule searches five-minute event-time windows. For the planned 10:05 UTC run, the job artifact reports `[10:00:00, 10:05:00)`, starts at 10:05:40, completes at 10:05:55 and returns zero results. A known test record within the same interval was indexed well before dispatch. Use such an independent control to confirm that the job could retrieve in-scope data, separately from whether its predicate would match the test record.

The expected incident event has `_time=10:04:50` and `_indextime=10:06:15`, after job completion. It fits that original event-time range, but could not have been retrieved by that historical job via that indexed view. The next job has bounds `[10:05:00, 10:10:00)`, so it excludes that event by time. A later manual search over `[10:00:00, 10:05:00)` can find the late event even though both scheduled windows missed it. An event indexed between dispatch and completion is harder to reason about. Require original job or independent evidence of visibility before concluding it was missed because of indexing time.

| Observation | Interpretation and next check |
| --- | --- |
| Explicit scheduler skip | The planned run did not dispatch. Preserve the reason and scope, then examine concurrency, duration or repeated overlap. Compare eventual coverage from any later or overlapping run. |
| Dispatch evidence and a failed or incomplete job | Execution started. Inspect job messages and peer or summary coverage before accepting a zero result. |
| Complete zero-result job | The original search produced no matches under its original context. Check data availability, effective time bounds and predicate with appropriate controls. |
| Results exist but no delivered alert | Check trigger threshold, throttling, action telemetry and a receipt at the destination. A successful scheduled search alone does not establish delivery. |

Splunk 10.6 describes **real-time scheduling** as prioritizing timely runs and allowing scheduled runs to be skipped. **Continuous scheduling** favors running deferred periods. Both can schedule historical searches. Neither label establishes that sources were online, peer coverage was complete, or a receiver got an alert. Use observed scheduler and job history rather than assuming a mode recovered the gap. The Monitor Console reference applies to Splunk Enterprise. For Splunk Cloud, use the monitoring and permissions available in the service.

## 3. Collect, detect and recover

1. **Find the exact saved search.** Preserve effective configuration, revision or change history, owner, app and schedule. Normalize display timestamps to UTC while retaining their original forms and clock sources. Match work to the proper deployment and due time. Names can be duplicated across apps or owners.
2. **Reconcile due times with scheduler and job history.** Use Scheduler Activity or the collected `scheduler.log` where authorized, with coverage across the involved search heads. Check that role access, retention and forwarding cover the period. Read original job details by SID while artifacts are available. A skip and a missing record require different conclusions. Compare actual time bounds and job state before performing a rerun.
3. **Follow a known event through the path.** Compare source event time, parsed event time, index time and original job behavior. Check comparable time constraints, app context, field extraction, index access and search peers or accelerated summaries. Compare same-source positive and negative controls. Preserve the alert action and destination timelines if the job returned results.
4. **Investigate changes and bound the recovery.** An unauthorized edit to a rule, its schedule, owner or throttling can reduce visibility. Long-running searches, ingestion backlogs and approved maintenance can yield similar symptoms. Check configuration changes and actor evidence before classifying intent. For recovery, replay a precise approved window in an analysis context with alert actions separated, and reconcile against existing downstream records before notifying. Keep separate counts for runs skipped, time windows covered, events newly found and actions delivered. If tuning lag or overlap, use measured arrival delays and a stable rule-plus-event key to control duplicates. Aggregate rules may require their own deduplication scope. Validate both an on-time control and a deliberately late synthetic control.

## 4. Offline defense validation

Download the [Python lab file]({{ '/assets/downloads/splunk-scheduled-detection-gap-lab.py' | relative_url }}) and run it in a practice directory you control with Python 3.10 or later. It uses the standard library and fictional job evidence. It never connects to Splunk or sends an action.

~~~sh
python3 splunk-scheduled-detection-gap-lab.py
~~~

Expect `12/12 cases passed`. The cases include missing and skipped scheduler records, incomplete execution, an empty result without a known event, the exclusive upper time boundary, events arriving after and during execution, an unaccounted event, a trigger that did not match, throttling, action failure and confirmed delivery. If a modified fixture fails, check that the evidence describes one due time and one SID, that the lower/upper bounds are in order, and that the event's clock and the scheduler's clock are comparable. The lab classifier labels fictional observations. It is not an SPL engine or a scheduler simulator.

**Validation scope.** The Python lab was executed with synthetic data. Splunk behavior was checked against versioned documentation and Cisco's scheduler guidance. No Splunk deployment, alert action, backfill or notification was exercised.

## 5. Review and completion

1. **If the job dispatched 40 seconds late, should you shift its event-time range by 40 seconds?** Inspect the original job bounds. Dispatch delay and event selection are separate.
2. **If the exact event is found manually later, is the scheduled detection proven?** Compare index time and the actual bounds, and check job context and results. Later visibility alone does not establish earlier availability.
3. **Can zero results be counted for a scheduler skip?** A skip establishes an unrun occurrence. Treat match count as unknown for that slot.
4. **The job completed and matched. Where do you check delivery?** At trigger evaluation, suppression, action execution and the destination itself.

Complete the chapter by reproducing the twelve cases and recording a finding with the due time, original job state, effective bounds, event availability evidence and the last confirmed delivery step. Continue with [detection validation]({{ '/wiki/detection-validation/' | relative_url }}) to design controls for every stage.

## Official references

Reviewed 2026-12-14. Scheduler and SPL examples are scoped to Splunk 10.6 documentation. The alert configuration overview is from 10.4. Check the installed deployment, permissions and retention before applying an investigation workflow.

- Scheduling modes and flexibility. [Splunk 10.6 scheduled report priority](https://help.splunk.com/en/splunk-enterprise/create-dashboards-and-reports/reporting-manual/10.6/report-management/configure-the-priority-of-scheduled-reports) · [Cisco troubleshooting for skipped scheduled jobs in a search head cluster](https://www.cisco.com/c/en/us/support/docs/observability/splunk-platform/splunk-enterprise/4/SPLK050332-troubleshooting-scheduled-skipped-searches-in-sear.html)
- Scheduler and event-time evidence. [Splunk Enterprise 10.6 Scheduler Activity](https://help.splunk.com/en/splunk-enterprise/administer/monitor/10.6/monitoring-console-dashboard-reference/search-scheduler-activity) · [SPL time modifiers](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.6/time-format-variables-and-modifiers/time-modifiers)
- Trigger, throttle and action settings. [Splunk 10.4 scheduled alerts](https://help.splunk.com/en/splunk-enterprise/alert-and-respond/alerting-manual/10.4/create-alerts/create-scheduled-alerts)

[OTLP log delivery and partial success]({{ '/wiki/otlp-log-delivery-evidence/' | relative_url }}) separates receiver acceptance, rejection and forwarding before records reach the index.
