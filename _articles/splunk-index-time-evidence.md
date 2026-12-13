---
title: "Splunk Index-Time Evidence · Trace Late and Misdated Events"
description: "Separate the event clock, relay receipt and index clock, then explain time-window misses with eight offline checks."
category: tools
tags: [Splunk, SIEM, Logs, Detection Engineering, Blue Team, DFIR]
level: Beginner
updated: "2026-12-04"
translation_url: /ko/wiki/splunk-index-time-evidence/
---

A search for the last hour returns zero. After widening the event-time range, an event from yesterday appears, even though Splunk indexed it ten minutes ago. Both queries can be correct. Start with [Splunk investigation basics]({{ '/wiki/splunk-basics/' | relative_url }}) if indexes and sourcetypes are new to you.

## 1. Identify the clock behind each timestamp

Splunk assigns `_time` when processing an event. It usually represents the source event time, but it can reflect a parsed field, an inferred date or a fallback determined by the input and configuration. Splunk stores the time when it indexed the event in `_indextime`. An intermediate relay may separately record when it received the event. All three can describe the same event. Keep the original timestamp string and verify which time zone and field the parser used.

| Clock | What it shows | Common interpretation mistake |
| --- | --- | --- |
| Source timestamp and Splunk `_time` | Claimed event time and the time Splunk assigned | Assume the source clock or parser is always correct |
| Relay receipt, if collected | When an intermediate layer saw the event | Assume every input has a receipt field or a comparable clock |
| Splunk `_indextime` | When the event was indexed | Treat it as the moment activity occurred or first reached any collector |
| Scheduled search time | When a detection evaluated its time range | Equate the scheduled time with source time, indexing or alert delivery |

The difference `_indextime - _time` is **apparent lag** in seconds. It can combine true transmission delay, buffering, backfill and timestamp error. A negative value can reflect a source clock ahead, a parsing issue or an indexer clock discrepancy. Preserve it for investigation. Measure a processing stage using two timestamps on a common time basis and verified event identity.

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/splunk-index-time-en.svg' | relative_url }}" width="360" height="336" alt="A source records activity, a relay may record receipt and Splunk indexes the event. A search applies separate event-time and index-time filters.">
  <figcaption>Figure 1. The index window can include an event that the event-time window excludes.</figcaption>
</figure>

## 2. Walk a normal event and a late arrival

**Fictional UTC example.** One event occurs at 12:00:20, arrives at a relay at 12:00:30 and is indexed at 12:00:36. The apparent lag is 16 seconds. Another event occurs at 11:56:00, reaches the relay at 12:00:49 and is indexed at 12:00:55. Apparent lag is 295 seconds, but relay-to-index difference is six seconds. If the clocks and join are sound, most of the gap preceded relay receipt.

An event-time search for 12:00–12:01 misses the late event. An index-time search for the same minute with sufficient event-time coverage can find it. Splunk applies event-time filtering even when index-time bounds are supplied. For an index-time completeness check, Splunk documents using **All Time** for event time. Restrict the index, sourcetype and index-time window to control search cost.

## 3. Collect, look for explanations, and verify recovery

Use this example in an authorized **Splunk Enterprise SPL** search against an index and sourcetype you can read. Replace the fictional selectors and choose **All Time** in the time picker for this bounded diagnostic. This query uses the 15 complete minutes before the current minute. Preserve individual raw samples alongside the aggregate.

```spl
index=training sourcetype=lab:events _index_earliest=-15m@m _index_latest=@m
| eval apparent_lag_s=_indextime-_time
| stats count AS events count(eval(apparent_lag_s<0)) AS negative
    min(apparent_lag_s) AS min_s perc95(apparent_lag_s) AS p95_s
    max(apparent_lag_s) AS max_s BY host sourcetype
```

1. Record which time picker and modifiers a search used. Confirm index and search role visibility. If an alert uses an accelerated data model, verify raw availability first and check [summary coverage]({{ '/wiki/splunk-data-model-coverage/' | relative_url }}) separately.
2. Compare raw timestamp strings with `_time` and independently observed receipt. A nearly constant offset for one sourcetype makes a time zone or extraction issue worth testing. A broad spread across hosts after a relay outage can be consistent with a backlog. Compare clock sync, input configuration, relay queue metrics and indexer health before assigning cause.
3. Establish ordinary per-source lag baselines. Changes in forwarding, replay or timestamp parsing can hide activity from narrow detections. A gap during an incident warrants preserving source copies and comparing raw and indexed counts. A high lag value or negative value alone does not establish tampering.
4. Confirm recovery with an approved benign event carrying a stable test ID. Verify source generation, receipt where available, index appearance and detection evaluation separately. When adjusting a scheduled detection for expected late data, size the lookback from observed lag and use stable deduplication identifiers when the source provides them.

## 4. Offline defensive lab

Download [splunk_index_time_lab.js]({{ '/assets/labs/splunk_index_time_lab.js' | relative_url }}) and run it with Node.js in an authorized environment:

```bash
node splunk_index_time_lab.js
```

The synthetic events use seconds relative to noon UTC and the half-open interval `[0, 60)`. Index time selects four rows. Event time selects two. The intersection contains one row. Check the late event's 295-second apparent lag, six-second relay-to-index difference, the future-stamped event's −60 seconds and both interval boundaries. Expect `8 synthetic checks passed`. Check that the downloaded file is JavaScript and that Node.js is on PATH if it does not start. An error identifies the mismatched check.

The file was executed successfully in a JavaScript runtime. It models predicates over supplied fixture data without contacting Splunk. The SPL, timestamp assignment and product time-picker behavior were reviewed in the Splunk documentation.

## 5. Check your interpretation

1. **The source time is old, and the index time is recent. Was it a backlog?** Compare relay and source clocks and receipt evidence. Replay or parsing problems can also produce this observation.
2. **Do index-time bounds override the event-time filter?** Search with an event-time range that covers the candidates, then apply the index-time bounds.
3. **Did no event occur when a detection returned zero?** Confirm source generation, collection, searchable coverage and the detection's time criteria before drawing that conclusion.

**Completion criteria.** Explain all eight fixture checks and identify the actual time window used by a search. For a new case, name an independent observation that would help distinguish late arrival from a wrong timestamp.

## Official references

Reviewed 2026-12-04. The SPL example follows the Splunk Enterprise 10.0 docs. Confirm the syntax and input settings for your deployed release.

- [Splunk Enterprise 10.0 · Time modifiers](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.0/time-format-variables-and-modifiers/time-modifiers).
- [Splunk Enterprise 10.0 · Timestamp assignment](https://help.splunk.com/en/splunk-enterprise/get-started/get-data-in/10.0/configure-timestamps/how-timestamp-assignment-works).

## Trace a gap in scheduled detection

[Splunk scheduled detection gaps]({{ '/wiki/splunk-scheduled-detection-gap-evidence/' | relative_url }}) connects the due time, effective search bounds, late arrival and delivery evidence.

[OTLP log delivery and partial success]({{ '/wiki/otlp-log-delivery-evidence/' | relative_url }}) separates receiver acceptance, rejection and forwarding before records reach the index.
