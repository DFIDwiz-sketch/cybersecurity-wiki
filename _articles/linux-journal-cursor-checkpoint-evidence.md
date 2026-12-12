---
title: "Linux Journal Cursor Checkpoints · Investigate Gaps After Restart"
description: "Verify a journal cursor anchor, distinguish source position from durable delivery, and reproduce restart gaps and replays with SQLite."
category: dfir
tags: [Linux, systemd, Journald, DFIR, Log Collection, Blue Team]
level: Beginner
updated: "2026-12-13"
translation_url: /ko/wiki/linux-journal-cursor-checkpoint-evidence/
---

A collector restarts. The first message after restart looks reasonable, but one entry never reaches the central store. A saved cursor tells you where the reader intended to resume. To explain the gap, find out whether the journal can still locate that entry, when the collector saved the position, and which events the destination had accepted. For the wider source-to-destination workflow, start with [Linux journal coverage]({{ '/wiki/linux-journal-coverage/' | relative_url }}).

## 1. What a cursor and checkpoint tell you

A systemd **journal entry** is a record with fields such as `MESSAGE`, `_MACHINE_ID` and `_BOOT_ID`. A **cursor** is an opaque string that represents a position in the journal and can refer to an entry again after the reader restarts. Preserve it verbatim. It is not a numeric counter, a timestamp, or a byte offset into a particular file. The systemd API can recognize more than one cursor encoding for the same entry, so unequal strings alone do not prove that the referenced entries differ.

A **checkpoint** is state saved by the reader or collector. It typically includes a cursor and may be scoped to a host, namespace, source selection and collector instance. **Acknowledgment** means some component accepted an event or batch. Identify which component sent it and what it guarantees. A durable local buffer, a transport response and an indexed central record are separate observations. An acknowledgment can arrive before an event becomes searchable, and its durability depends on the destination contract.

| Evidence | What it can establish | What to corroborate |
| --- | --- | --- |
| Journald cursor in an authorized export | A reference associated with the exported entry | Expected origin, journal namespace, available files and active match filters |
| Collector checkpoint | What the collector persisted for that stream | Whether it represents read, buffered, sent or committed data |
| Transport acknowledgment | What the receiving component accepted under its protocol | Event coverage, retry policy and whether acceptance survives failure |
| Destination event or receipt | Evidence of that event reaching the observed stage | Stable source identity, duplicate handling and search lag |

## 2. Follow a normal restart and two failure windows

<figure>
  <img src="{{ '/assets/diagrams/linux-journal-cursor-checkpoint-evidence-en.svg' | relative_url }}" alt="Read an entry, confirm it was durably stored, save its cursor, and check the exact anchor before resuming after restart." width="420" height="390">
  <figcaption>Figure 1. Example of a checkpoint advanced only through a confirmed prefix of one ordered stream.</figcaption>
</figure>

The training service produces events A, B and C in that order. The destination already has A. The collector reads B, the destination durably commits B, and the collector saves B's cursor. After restart it confirms B as the exact anchor and continues with C. The destination now contains A, B and C. In a batch, advance through a contiguous prefix. If C was accepted but B is unresolved, a checkpoint at C can hide the hole.

- **Saved early.** The collector saves B's cursor, stops before delivering B, and resumes after B. The seek can be exact and B can still be missing from the destination. A collector with a durable buffer may recover B from the buffer. Check that path before declaring loss.
- **Saved late.** The destination commits B and then the collector stops before saving its cursor. The checkpoint still points at A. On restart B is sent again. An idempotent destination can recognize the repeat for the same source event. A repeated record is evidence of two observations or deliveries until you can establish whether the application emitted it twice.
- **Anchor unavailable.** If retention removed A, or the reader now uses another namespace, journal set or filter, selecting a nearby entry can look like a successful resume. Establish the actual scope and first available entry before estimating loss. Routine retention, a configuration rollout and an unauthorized state change can produce similar symptoms.

## 3. Distinguish a successful seek from an exact match

For a reader using the systemd library, `sd_journal_seek_cursor()` sets a seek position. A return value of zero means the seek operation succeeded. Call `sd_journal_next()` to select an entry. A negative result indicates an error, zero means there is no following entry to select, and a positive result means an entry is available. Then `sd_journal_test_cursor()` returns positive for a matching position, zero for a different entry, or negative for an error. The library can position the reader near a cursor when the exact entry is unavailable. If the selected entry is already the nearest following record, blindly advancing once more would skip that record.

For an operator, `journalctl --cursor-file=FILE` reads after a saved position when one exists and writes the last displayed cursor back to the file. Treat it as a read position. Its documented behavior does not tie that write to a downstream commit. During an investigation, preserve the collector's live checkpoint and inspect copies instead.

On an authorized Linux system with systemd and a readable copy of a directory containing native journal files, this command prints up to three recent entries from the matching unit in that copy. Replace the path and unit with the approved evidence scope. It does not update the collector checkpoint.

```sh
journalctl --directory=/path/to/journal-copy --no-pager --output=json --unit=reports.service --lines=3
```

Read the exported `__CURSOR` together with `_MACHINE_ID`, `_BOOT_ID`, `__REALTIME_TIMESTAMP` and `__MONOTONIC_TIMESTAMP` where available. Maintain namespace provenance separately from the fields if the export does not include it. Monotonic time is comparable only within its boot. A sample of three entries helps establish scope, but proving coverage requires evidence across the incident interval. This command and the API behavior were reviewed against the manual. The runnable exercise below uses SQLite and synthetic inputs.

## 4. Collect, detect and respond

1. **Preserve the restart context.** Record the host and boot, UTC interval, collector version, restart reason, journal files and namespace, filters, and checkpoint path or key. Acquire checkpoint and buffer state through the collector's supported snapshot procedure. For a live database, an arbitrary copy of one file may omit pending writes or companion files.
2. **Build an event-by-event timeline.** Collect the last checkpoint before restart, the reader's first selected entry, the last contiguous acknowledgment, queued events and the destination's observed coverage. Retain event identity and the timestamp of each stage. A receipt for a batch is useful only if membership and acknowledgment semantics are known.
3. **Compare the input and destination.** Track source events missing after the expected delivery lag, replay counts and checkpoint age, scoped per collector and stream. Correlate sudden checkpoint changes with restart, retention, storage errors, or configuration and access audit records. A fresh checkpoint is compatible with a delivery gap. An old one can be normal for a quiet input.
4. **Recover from a known boundary.** Preserve the original state before adjusting it. If the anchor cannot be established, record the uncertain interval, recover from retained journals or authorized copies, and replay only through a path with a tested idempotency or duplicate-handling policy. Verify the first and last recovered events and any remaining gaps. Where possible, give the retained input enough time to cover expected outage and recovery.

Fluent Bit's Systemd input illustrates product scope. The documented `db` setting stores a cursor, and `db.sync` controls SQLite disk synchronization. It does not by itself establish where the output acknowledgment boundary lies. Check the deployed version's buffering and output behavior separately. If a checkpoint change is unexplained, correlate filesystem or configuration audit data where it was collected. Restrict state-file writes to the collector's approved identity. Evidence of missing entries alone cannot identify a person or prove deletion.

## 5. Offline lab · Five restart cases

Use Python 3.9+ with its standard-library `sqlite3` module on a machine you own or are authorized to use. Download the <a href="{{ '/assets/labs/linux-journal-cursor-checkpoint-evidence.py' | relative_url }}" download>Python lab file</a> and run it from its folder.

```sh
python3 linux-journal-cursor-checkpoint-evidence.py
```

The script uses synthetic ordered events A, B and C, and commits checkpoint and sink changes in separate SQLite transactions. It closes and reopens the database across a controlled stop. The sink enforces uniqueness by fixture event ID so you can see a replay attempt even when a second copy is suppressed. The temporary files are cleaned up at exit. The source fixture only models whether an anchor is available. It does not emulate libsystemd’s nearest-entry behavior, read local logs, or connect to a collector.

| Case | Resume candidates | Final destination |
| --- | --- | --- |
| `normal` | C | A, B, C |
| `early` | C | A, C. B was skipped despite the exact anchor. |
| `late` | B, C | A, B, C. B was attempted again. |
| `retained` | None. A is outside the retained input. | A. B and C are still available for a supported recovery. |
| `empty` | None. The observed scope has no entries. | A. Recovery needs another source. |

Expect `5 checkpoint cases matched`. For a control, edit a copy and change the `save(connection, "B")` call in the branch covering `normal` and `late` to save A. The normal case should exit at the first mismatch, with B and C as candidates instead of C alone. If the original fails, check that Python includes SQLite and the download is intact. The original and changed control were run with Python 3.12.16. The controlled stop tests transaction ordering across reopen. It does not simulate power loss or prove an actual collector’s durability.

## 6. Check your understanding

1. **Resume finds B exactly, but B is missing centrally. What could explain it?** The cursor may have been saved before delivery. Compare the checkpoint, durable buffer and the destination receipt for B to find the last confirmed stage.
2. **The API seek returned zero. Can you say the requested entry exists?** No. Select an entry, check whether selection succeeded, and use the cursor test. Verify the journal set and filters as well.
3. **The destination recorded B twice after restart. Did the service run twice?** Check source identity and delivery attempts. An acknowledgment followed by a stop before checkpoint persistence can cause a replay.

Complete the chapter when you can reproduce the five cases and control, separate cursor availability from durable delivery, and identify the evidence needed to justify where to restart. Continue with [Linux text-log rotation and reader offsets]({{ '/wiki/linux-log-rotation-collection-evidence/' | relative_url }}) for file-based collection.

## Official references

Reviewed December 13, 2026. The systemd sources below are from the online v262 manual. The cursor API dates from v187. The Fluent Bit example reflects its online Systemd input documentation and describes `db.sync` for v1.4.6 and later.

- systemd library docs on positioning, selecting and testing cursor matches. [Seek](https://www.freedesktop.org/software/systemd/man/latest/sd_journal_seek_cursor.html) · [Select next](https://www.freedesktop.org/software/systemd/man/latest/sd_journal_next.html) · [Get or test a cursor](https://www.freedesktop.org/software/systemd/man/latest/sd_journal_get_cursor.html)
- systemd references on journal fields and sequential reads. [Journal fields](https://www.freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html) · [journalctl](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html)
- Fluent Bit Systemd input settings for cursor storage and disk synchronization. [Systemd input](https://docs.fluentbit.io/manual/data-pipeline/inputs/systemd)
