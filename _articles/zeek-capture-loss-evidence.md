---
title: "Zeek Capture Loss: Read ACK Gaps and Sensor Statistics"
description: "Match capture_loss.log and stats.log by sensor, worker and time to distinguish observed gaps, reported drops and missing coverage."
category: network
tags: [Zeek, Network Security, Blue Team, DFIR, Packet Capture]
level: Beginner
updated: "2026-12-13"
translation_url: /ko/wiki/zeek-capture-loss-evidence/
---

A dashboard shows 2% capture loss during an investigation. Before relying on a quiet `http.log`, ask which Zeek worker saw the gaps, what it counted, and which time window it covered. This chapter walks through those checks and helps you write a conclusion about the reliability of your evidence.

**Learning path.** Start with [capture visibility]({{ '/wiki/capture-visibility/' | relative_url }}) and see how TCP reports progress in [TCP ACK and SACK evidence]({{ '/wiki/tcp-sack-evidence/' | relative_url }}). After examining sensor health here, use [Zeek connection evidence]({{ '/wiki/zeek-conn-evidence/' | relative_url }}) to assess a particular connection.

## 1. What the sensor is measuring

In TCP, an **ACK** is an acknowledgment. A cumulative ACK identifies the next sequence position the receiver expects. If Zeek sees an ACK advance past bytes missing from its own view of the stream, the gap can count toward its capture-loss estimate. The receiver sends the ACK. The monitoring sensor uses it as indirect evidence about what the sensor itself observed.

Think of a switch mirroring both directions of a connection to a Zeek worker. The worker sees a server acknowledge receipt of client bytes it never observed. The switch's mirror path, the host's capture path, or the view assigned to the worker could account for this difference. An ACK gap is a reason to check those paths. It carries no location label for the missing data.

| Record | Scope | What to read |
| --- | --- | --- |
| `capture_loss.log` | TCP ACK and gap events over one peer's measurement interval | `ts` is the measurement time, `ts_delta` is elapsed measurement time, and `peer` identifies the reporting instance. Read `gaps`, `acks` and `percent_lost` together. |
| `stats.log` | Health of a Zeek process and its packet source over its own reporting intervals | `ts` and `peer` identify the report. `pkts_proc` counts packets received in the interval according to Zeek's network statistics. Optional `pkts_dropped` and `pkts_link` depend on the capture source's counters. `pkt_lag`, if available, is a sample at logging time. |
| `conn.log` | One tracked connection | `uid` identifies the connection. `missed_bytes` counts content bytes missed in analysis. Keep the sensor and connection scope when following the UID into application logs. |

In Zeek 9.0.1, the capture-loss policy computes `100 × gaps ÷ acks` for a positive ACK count. A row of `24/1200` is **2% of observed ACK events** associated with gaps. Multiplying 2% by the number of packets on a switch does not estimate the packets lost there. The policy expresses `CaptureLoss::too_much_loss` as a **fraction** such as `0.1` for 10%, while the log column uses percentage points such as `10.0`. The tagged implementation checks the threshold inclusively. Its default minimum ACK count for the low-traffic notice is one. A sample of five ACKs can therefore avoid that notice and still be very weak evidence.

<figure>
  <img src="{{ '/assets/diagrams/zeek-capture-loss-evidence-en.svg' | relative_url }}" alt="A 15-minute capture-loss report ending at 12:15 aligns with three 5-minute statistics intervals from the same Zeek worker. A report from another worker stays separate." width="620" height="378">
  <figcaption>Synthetic timeline in UTC. Match the measurement periods and the reporting worker before comparing the signals.</figcaption>
</figure>

## 2. Reconstruct the window

1. **Identify the vantage point.** Keep a stable sensor ID, the raw `peer`, capture interface or feed, and worker-to-feed assignment. If a restart or configuration change altered that assignment, record when it changed. Two sensors can both have a peer named `worker-1`.
2. **Use measurement time.** For `capture_loss.log`, use `ts - ts_delta` through `ts`. Keep the original timestamp and precision. Zeek 9.0.1 requests a first report around one minute into capture and subsequent reports at 15-minute intervals by default. Use the recorded duration when startup, quiet traffic, scheduling or policy settings differ.
3. **Match statistics by overlap.** The default `Stats::report_interval` is five minutes. Reconstruct each statistics window with consecutive timestamps from the same uninterrupted worker and validate the cadence against its effective policy. Carry gaps and partial overlaps into your notes. Keep the first row's start unknown if the previous boundary cannot be established. Count drops from fully contained, distinct intervals only when reporting a total within the capture-loss window. A partial overlap cannot tell you which side of the boundary the drops occurred on.
4. **Check collection time separately.** Save the forwarding and index timestamps alongside source time where available. Compare a missing row with the raw sensor log and look for rotation, forwarding backlog, field extraction failures, and sensor restarts. A search restricted to arrival time may omit a late report from the incident window.

### Worked example and alternatives

All rows in this example are synthetic. At `12:15 UTC`, sensor `edge-a` peer `worker-1` reports an interval of `900` seconds with `24` gaps and `1200` ACKs. Its three confirmed statistics intervals ending at `12:05`, `12:10` and `12:15` show `0`, `37` and `0` capture drops. The report from `edge-b/worker-1` belongs to another viewpoint even at the same times.

A defensible entry reads: “Between 12:00 and 12:15 UTC, edge-a/worker-1 observed 24 gap events in 1,200 ACK events and reported 37 capture drops in its statistics during that period. The sensor's coverage may be incomplete. The counters do not identify which flows were affected.” Verify the capture source and independent evidence before assigning a cause or ruling out application activity.

| Observation | Interpretation and next check |
| --- | --- |
| Gap events with reported local drops | Two signals warrant investigating capture load. Check interface counters, capture backend and worker health. The 37 drops cannot be mapped to the 24 gap events. |
| Gap events with `pkts_dropped=0` in available intervals | The counter reported zero within its observed scope. Check the mirror, bidirectional coverage, traffic filters and worker assignment. |
| Gap events with `pkts_dropped` absent | Backend support, parsing, cadence and collection state are open questions. Preserve the null separately. |
| `1` gap in `5` ACK events | The arithmetic gives 20%. Give the count with the percentage and seek additional comparable windows before drawing a trend. |
| `acks=0` and `percent_lost=0.0` | Zeek 9.0.1 writes this percentage when the denominator is zero. There is no ACK sample from which to infer capture quality. |
| Expected window has no capture-loss row | Coverage is unknown. Check policy loading, traffic source, startup or restart, logging and delivery. |

Combine compatible, non-overlapping, deduplicated windows for the same measurement scope with `100 × sum(gaps) ÷ sum(acks)`, retaining counts and the windows omitted. For example, `24/1200` and `1/5` combine to `25/1205`, about 2.07%. Averaging 2% and 20% gives each report equal weight even though their ACK samples differ sharply. Keep peers and feeds separate where topology can lead them to see the same traffic.

## 3. Collect, detect and respond

**Before an incident**, confirm that `policy/misc/capture-loss.zeek` and `policy/misc/stats.zeek` are loaded where expected. Record the effective settings, backend, capture and filter configuration, and delivery path. Verify that the SIEM preserves optional fields as null, numeric counts as numbers, and sufficient timestamp precision. Set a baseline by peer and feed, including expected traffic, report cadence and routine maintenance.

**During triage**, separate three alert conditions. First measure report freshness by expected peer and cadence, allowing for measured forwarding delay. Then watch for recurring gap rates on windows above a locally justified ACK floor and show both counts to the analyst. Finally watch supported drop counters for changes alongside throughput and host load. A restart or a feed move changes the baseline. Match these signals by source time before evaluating their coincidence.

**During response**, preserve original rows and rotation boundaries, capture configuration, interface or mirror-port counters, and worker restart times. For an authorized collection, compare packet evidence from an independent observation point that sees the same directions. For the flow under investigation compare its `conn.log` entry, application endpoint or proxy logs, and file or TCP reassembly evidence. If a suspected incident depends on missing application events, record the sensor coverage gap explicitly and reassess scope with those independent sources. Intentional disruption is one possible explanation for lost visibility. Ordinary load, asymmetric mirroring, changes and forwarding problems can produce similar symptoms, so the observed gap alone supports no attribution.

## 4. Offline defense validation

Use the [Python lab file]({{ '/assets/downloads/zeek-capture-loss-lab.py' | relative_url }}) in a practice directory you control. The exercise uses seven synthetic cases and the standard library from Python 3.10 or later. The exercise runs locally with its built-in data.

~~~sh
python3 zeek-capture-loss-lab.py
~~~

Read both columns in the output as findings of differing scope. A gap signal and a complete statistics window with a nonzero drop count form corroboration, whereas empty statistics leave the drop question unresolved. The lab uses a teaching floor of `100` ACKs and a 300-second statistics cadence, and requires complete, unique intervals as a condition for totaling drops. In production, justify the floor against traffic and check cadence and process continuity before deriving intervals.

Expected output includes `corroborated | reported_drops=37`, `gaps | reported_drops=0`, `gaps | reported_drops=unknown`, `small_sample`, `zero_acks`, `missing_report`, `no_gaps`, and ends with `7/7 cases passed`. A worker with the same name on another sensor and a partially overlapping stats report are included to test matching boundaries. If the file does not open, verify its name and current directory. If a case fails after you edit the samples, print sensor and peer, UTC bounds, optional counts and the selected stats intervals before interpreting the percentage. Keeping a copy of the original synthetic inputs makes comparisons reproducible.

**Verification scope.** The downloadable Python exercise was run against its synthetic data. Zeek log fields, defaults and notice comparisons were reviewed against the v9.0.1 docs and tagged code. Capture hardware, a live Zeek instance and a SIEM pipeline were outside this execution check.

## 5. Review and completion

1. **Can you close a missing-event investigation when `percent_lost=0.0`?** Read `acks` first. Zero ACKs means no usable denominator. A large observed sample with zero gaps improves evidence for that sample, while other protocols, invisible flows and missing directions remain outside it.
2. **Can you include a 12:13–12:18 stats row in the 12:00–12:15 drop total?** You can record the overlap as context. Its counter is for the full five minutes and cannot be apportioned without finer evidence.
3. **What would distinguish raw-log collection failure from a sensor that stopped reporting?** Find the matching source-time row on the sensor using its identity and rotation history. Compare it with the collector and index timelines. A raw row that is absent from the index points to the delivery or parsing path.
4. **What can a defense validator show with this lab?** Record each case's expected handling and verify that absent rows, zero ACKs and missing drop fields stay distinct. Confirm real defense coverage separately with authorized monitoring and actual sensor and collector evidence.

You have completed the chapter when you can reconstruct both time windows, explain the denominator and drop-counter scope, run the seven cases, and write one incident note stating the observation, its limit and the next source to check.

## Official references

Reviewed 2026-12-13. Product behavior in this chapter is scoped to the Zeek 9.0.1 documentation and the corresponding release tag. Check your deployed version and capture backend for local behavior.

- Zeek capture-loss policy schema, intervals and notices. [Versioned documentation](https://docs.zeek.org/en/v9.0.1/scripts/policy/misc/capture-loss.zeek.html) · [Tagged implementation](https://github.com/zeek/zeek/blob/v9.0.1/scripts/policy/misc/capture-loss.zeek)
- Zeek statistics policy and optional source counters. [Versioned documentation](https://docs.zeek.org/en/v9.0.1/scripts/policy/misc/stats.zeek.html) · [Tagged implementation](https://github.com/zeek/zeek/blob/v9.0.1/scripts/policy/misc/stats.zeek)
- Zeek connection record fields. [Versioned documentation](https://docs.zeek.org/en/v9.0.1/scripts/base/protocols/conn/main.zeek.html)

For the next step, use [Zeek connection evidence]({{ '/wiki/zeek-conn-evidence/' | relative_url }}) to follow a connection within its reporting scope.
