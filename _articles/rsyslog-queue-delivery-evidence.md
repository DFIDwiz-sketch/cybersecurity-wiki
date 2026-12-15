---
title: "rsyslog Forwarding Queues · Reconcile Backlog, Drops and SIEM Delivery"
description: "Read impstats across an interruption and verify individual records at the receiver and the SIEM."
category: dfir
tags: [Syslog, Log Collection, SIEM, DFIR, Blue Team]
level: Intermediate
updated: "2026-12-16"
translation_url: /ko/wiki/rsyslog-queue-delivery-evidence/
---

The log relay reconnects to its collector and the action queue falls to zero. The SIEM still shows a gap. To establish what happened, compare the relay's queue statistics with individual record IDs at each boundary.

[Previous · TCP syslog framing and collection gaps]({{ '/wiki/syslog-tcp-framing-evidence/' | relative_url }})

## 1. Why the relay uses queues

In rsyslog an **input** accepts a message, a **ruleset** decides what to do with it, and an **action** performs an output such as writing to a file or forwarding with `omfwd`. A **queue** holds work until a consumer can process it. Depending on the configuration, there can be a main queue, a separate ruleset queue and a queue for a specific output action. Identify the monitored object before interpreting its numbers. One message can be routed to multiple actions, so their totals can overlap.

**Backpressure** slows an upstream stage when a downstream stage cannot keep up. It can propagate to inputs that can wait. An inbound transport or producer that cannot wait can lose messages elsewhere. **Spooling** stores pending work in local queue files. A disk-assisted queue normally starts in memory and spills to disk under pressure. The high and low watermarks control entry into and exit from disk-assisted operation. On orderly shutdown, `queue.saveOnShutdown` can save items still in the memory portion. An abrupt exit can remove that opportunity.

| Configuration or boundary | What it can support | Which evidence to collect |
| --- | --- | --- |
| Per-action memory queue | Temporary buffering for a particular destination | Queue depth, discard policy, process identity and lifetime |
| Disk-assisted action queue | Memory-first buffering and disk spillover with a configured spool | Actual spool location and capacity, disk I/O, queue configuration and shutdown evidence |
| Pure disk queue | Pending work stored on disk with durability depending on configuration | Queue engine, checkpoint and sync settings, filesystem and recovery behavior |
| TCP or TLS send | Transport progress to the next endpoint under the actual connection policy | Connection and action logs, plus receiver records to verify application receipt |
| Receiver and SIEM | Receipt, parsing and indexing at distinct stages | Original or trusted record identifier, receive and index times, parser outcome and index route |

For pure disk queues, inspect the deployed engine's checkpoint and sync settings, storage durability and in-flight handling. Test recovery on a disposable system before relying on it. A retry policy can keep an action trying while messages still face queue and storage limits. If using RELP, check the exact receiver acknowledgement semantics for that deployment and continue to verify sink receipt and indexing. RFC 5425 describes TLS-protected syslog transport. It does not define a durable acknowledgement from a downstream SIEM.

## 2. Read impstats in its own scope

`impstats` reports statistics periodically. A sample can be delayed. Preserve its emission time and collection time. Use the queue or action object's name and origin, the original relay, and the rsyslog instance lifetime. Keep configuration changes and counter resets in the timeline.

| Field | Interpretation | Limit |
| --- | --- | --- |
| Queue `size` | Number of active messages at sampling time | A gauge can fall while some records have already been discarded or moved downstream. |
| Queue `full` | Occurrences of a full queue | A full condition can lead to waiting. Count loss using relevant discard observations. |
| `discarded.full`, `discarded.nf` | Discards due to a full queue or near-full shedding policy | Counts cover that queue and interval, with no per-message identities in the counters. |
| Action `suspended`, `resumed` | Transitions into and out of suspension | A resume indicates the action found the failure condition cleared. Verify the resulting delivery at the receiver and index. |
| Action `failed` | Messages reported failed by that action | Another configured action can succeed for the same message. Check the actual route. |

For cumulative counters, subtract earlier from later only for the same object and process lifetime with consistent reporting. If reset-on-emission is enabled, handle the emitted interval values according to that configuration and the counter's reset semantics. Do not subtract two interval counts. A negative delta calls for checking restarts, resets, ordering and collector transformations. Queue depth and action counters may be sampled at different instants, so a subtraction across stages rarely establishes a per-record outcome.

## 3. Follow three fictional messages

Suppose an approved test emits `a01`, `a02` and `a03` through a relay. During a collector interruption its forwarding queue has depth 2, `full=4`, `discarded.full=1` and `discarded.nf=0`. The next sample after reconnection shows depth 0, `full=5` and `discarded.full=2`. Within that same cumulative queue timeline, one additional record was discarded due to a full queue. The receiver and SIEM both show `a01` and `a02`. `a03` is the missing test ID, while the aggregate includes other traffic. A source action ID or scoped reproduction would be needed to associate that discard with `a03`.

<figure>
  <img src="{{ '/assets/diagrams/rsyslog-queue-delivery-evidence.en.svg' | relative_url }}" width="560" height="359" alt="The source emits IDs a01, a02 and a03. The relay queue reports one discard in a mixed traffic interval. Receiver and SIEM evidence both show a01 and a02. The relay metric has no ID to associate its discard with a03.">
  <figcaption>Follow record IDs across each stage. Use interval counters to locate pressure and event evidence to identify affected records.</figcaption>
</figure>

A different outcome is possible after recovery. If the receiver records `a03` but its row is missing in the SIEM, examine receive-to-index latency, parse failures, routing and timestamp selection before attributing the gap to the relay. If two copies of `a01` appear, retain both first and compare source, receiver and index identity. Retries, collector replay and duplicate routing produce different evidence.

## 4. Collect, detect and respond

1. **Establish the actual route.** Keep the relay input and action configuration, queue names, process start and boot identity, UTC times, receiver route and SIEM pipeline version. Preserve each event's source time, receive time and index time where available. For test traffic, use unique IDs scoped to a source and run. Real indicators such as a syslog hostname or RFC 5424 MSGID may be reused, so corroborate with the available source and capture context.
2. **Verify the observations before assigning a cause.** Compare queue depth, deltas and action state with input rates and receiver availability. A rising depth with stable discard counters supports a backlog hypothesis within monitored scope. Discard growth establishes loss at the monitored queue but needs corroboration for any specific message. Record counters after restart as a new series. Cross-check local metrics if monitoring statistics travel through the same congested forwarding route.
3. **Investigate abnormal changes and possible misuse.** A remote outage, permission error, spool exhaustion or misrouted action can resemble telemetry suppression. Unusual log volume can crowd out other records when shedding is configured. Check independent service or host data, disk usage, configuration changes, diagnostic output and known maintenance. A gap alone cannot distinguish a fault from deliberate interruption.
4. **Recover evidence with the service owner.** Preserve logs and queue parameters before recovery actions. Treat spool files as sensitive records and use the approved procedure for snapshot or export. Restore the failing destination or ingestion stage, then compare source, receipt and SIEM IDs over the affected interval. Record duplicate handling and remaining unknowns, and confirm the normal route with a controlled record before closing the incident.

### Read-only host checks

On an authorized systemd host with rsyslog and sufficient journal and filesystem access, adjust the UTC incident window and replace the directory with the effective spool location. The unit and directory names vary by deployment. These commands inspect service diagnostics and space. They do not emit impstats or read receiver indexes.

```sh
journalctl -u rsyslog.service --utc --since '2026-12-16 08:00:00 UTC' \
  --until '2026-12-16 08:30:00 UTC'
df -h -- /var/spool/rsyslog
df -i -- /var/spool/rsyslog
```

For queue metrics, use the enabled impstats destination and verify the object's identity, interval and reset mode. The commands and rsyslog behavior were reviewed against documentation.

## 5. Offline lab · Ten fictional intervals

Use Python 3.10+ on a machine you own or an approved training system. The lab compares embedded stats snapshots and fictional per-stage records. It assumes bounded windows and unique test IDs. It was run in the cloud on Python 3.12.16. Product behavior was reviewed through official rsyslog documentation.

<a href="{{ '/assets/labs/rsyslog-queue-delivery-evidence.py' | relative_url }}" download>Download the Python lab</a>

```sh
python3 rsyslog-queue-delivery-evidence.py
```

Expect `10/10 cases passed`. Compare `aggregate-drop` with `identified-drop`. Only the second has an independent drop record for the test ID. The `drained-before-index` case locates an observation gap after receipt. The `receiver-log-gap` case shows indexing even though receiver evidence is incomplete. In a copy, change the `discarded_full` value in the `aggregate-drop` fixture from 2 to 1. Only that case should fail because the discard delta no longer matches its expected evidence. Restore the value before repeating. If output differs, compare process scope, counter mode and each observation's test ID.

## 6. Check your reasoning

- **Queue depth is zero. Are all events indexed?** Check the receiver and index records and compare them with the expected IDs.
- **`full` increased by three. How many messages were discarded?** Look up the discard deltas for the same queue and scope. Three full occurrences can involve waiting.
- **The new process reports fewer discards than the old process. Did coverage improve?** Begin a new counter series and validate delivery with event evidence.
- **The same ID appears in both a drop record and receiver evidence. What now?** Check routing, retry lineage and whether both observations concern the same copy.

Finish when you can describe observed queue pressure, confirmed receipt and indexing, identified losses, and any event still unaccounted for.

## Official references

Reviewed December 16, 2026. The rsyslog references describe maintained v8 upstream documentation. Check the installed package version and effective configuration before applying settings.

- Queue design, storage modes and persistence parameters. [Understanding rsyslog queues](https://docs.rsyslog.com/doc/concepts/queues.html) · [Queue parameters](https://docs.rsyslog.com/doc/rainerscript/queue_parameters.html)
- Statistics, resets and action behavior. [impstats](https://docs.rsyslog.com/doc/configuration/modules/impstats.html) · [Counter definitions](https://docs.rsyslog.com/doc/configuration/rsyslog_statistic_counter.html) · [Actions](https://docs.rsyslog.com/doc/configuration/actions)
- Saturation and forwarding modules. [Full queue diagnosis](https://docs.rsyslog.com/doc/troubleshooting/queue_full.html) · [omfwd](https://docs.rsyslog.com/doc/configuration/modules/omfwd.html) · [omrelp](https://docs.rsyslog.com/doc/configuration/modules/omrelp.html)
- Syslog message format and TLS transport, March 2009, alongside maintained host tooling. [RFC 5424](https://www.rfc-editor.org/rfc/rfc5424.html) · [RFC 5425](https://www.rfc-editor.org/rfc/rfc5425.html) · [journalctl](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html) · [GNU df](https://www.gnu.org/software/coreutils/manual/html_node/df-invocation.html)

[Next · Read the syslog fields that reached the SIEM]({{ '/wiki/syslog-structured-data-evidence/' | relative_url }}) · [Related · OTLP log delivery and partial success]({{ '/wiki/otlp-log-delivery-evidence/' | relative_url }})
