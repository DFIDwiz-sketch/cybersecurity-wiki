---
title: "Linux Log Rotation Evidence · Trace Gaps and Duplicate Events"
description: "Compare rename-and-reopen and copytruncate, then use file identity, reader offsets and delivery evidence to explain missing or repeated events."
category: dfir
tags: [Linux, Log Collection, Log Rotation, DFIR, Blue Team, Detection Engineering]
level: Beginner
updated: "2026-12-04"
translation_url: /ko/wiki/linux-log-rotation-collection-evidence/
---

**Learning goal.** Given a gap or duplicate near a Linux text log rotation, determine whether the writer, local files, collector or destination explains it. For the underlying file-descriptor and namespace behavior, start with [Linux open file evidence]({{ '/wiki/linux-open-file-evidence/' | relative_url }}).

## 1. Follow the bytes across four stages

**Rotation** preserves or retires older data and makes room for new entries. A **pathname** is the name used to locate a file. An **inode** identifies a file object on its filesystem. Compare the device number and inode together within the same host and filesystem view. Check them near the incident because identifiers can be reused after a file is removed. A writer holding an open **file descriptor** can still refer to the old object after the pathname changes. A reader has a byte **offset**, a position at which it next tries to read. A collector may also persist a **checkpoint** so it can resume, often keyed by a file identity specific to the product. That checkpoint may reflect reading or acknowledgment depending on implementation.

| Rotation method | Active path after rotation | What the investigation should check |
| --- | --- | --- |
| Rename and create, then writer reopen | New file object. The previous object usually remains under a rotated name until retention acts | Writer reopens the correct path. Collector drains the previous object, discovers the new one and can read both under its access policy |
| Copy and truncate in place (`copytruncate`) | Same file object, usually with a temporarily smaller size. The archive is a separate copy | Reader notices truncation and resumes correctly. Records written after copying finishes and before truncation may be absent from both files |
| Compression or retention | An older archive can change format, move or be deleted according to policy | Verify retention, collection timing and whether the collector can read the actual archive format |

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/linux-log-rotation-collection-evidence-en.svg' | relative_url }}" alt="A writer appends to a named file. Rotation either changes the active file identity or shrinks the existing file. The analyst compares file identity, reader offset and delivered records.">
  <figcaption>A rotated file, a collector checkpoint and a received event describe different stages of the same data path.</figcaption>
</figure>

## 2. Walk through a normal rotation and two gaps

In a fictional service, an approved sample produces unique markers. At 09:59 UTC, `E01` is written to `status.log`. At 10:00 the file is renamed to `status.log.1`, a fresh active file is created with the required permissions, and the service reopens its log. At 10:01, `E02` appears in the new active file. A correctly configured collector can finish the old file and read the new one. Confirm both markers at the destination after the expected delivery delay. A scheduled rotation alone does not establish that the writer reopened or that the collector acknowledged either marker.

If `E02` is in the new file but absent at the destination, inspect discovery, file permissions, checkpoint, queue and delivery. If `E02` is on the archive instead, compare the writer's open file identity and the reopen action. A path-based reader that switches too early can miss late writes to the previous object.

In a separate copytruncate example, the copy finishes just before the writer appends `E02`. The rotator then truncates the original file. A collector might have read the intervening record already. If it did not, the record can be unavailable from both disk files. If the saved offset lies beyond the smaller new file size, a simple reader can also miss later entries until it detects the shrink and changes its position. A later size sample may miss the shrink if rapid writes have already grown the file. Re-reading a copied archive from byte zero can duplicate entries already sent, and retries can also cause duplicates downstream.

## 3. Collect, detect and respond

1. **Define the route.** Record the host, service instance, mount view, active and rotated paths, UTC interval and collector version. Find the effective rotation strategy and the expected reopen behavior in deployment configuration. For plain text logs written in containers, verify both the writer's and collector's view of mounted paths. This chapter does not cover journald's binary journal rotation. See [journal collection coverage]({{ '/wiki/linux-journal-coverage/' | relative_url }}) for that pipeline.
2. **Snapshot local evidence.** Preserve metadata for the current file and relevant archives. Compare the writer's open-object identity where approved. Gather the sequence of markers and hashes of captured copies when appropriate. A hash of a growing file describes the bytes captured and says nothing about earlier records omitted before sampling.
3. **Trace checkpoints and queues.** Preserve agent logs and documented checkpoint state where available. Correlate discovery or truncation messages, offset, queue pressure, reconnects, acknowledgments and destination times. Use [Splunk event and index time]({{ '/wiki/splunk-index-time-evidence/' | relative_url }}) if the destination is Splunk. Search for identifiers at both the source and destination. Matching lines without event IDs can be legitimate repeats, so keep metadata and timing.
4. **Test continuity against a baseline.** Use an approved test instance to send distinct benign markers before and after the scheduled change and confirm both reach the destination once. Alert on repeated gaps after rotation, restart or configuration changes. Validate collector scope and expected delivery latency before escalation. Missing text can result from normal maintenance, backpressure, filtering or unauthorized alteration. Corroborate an unexpected configuration change with an independent audit or deployment record. Preserve evidence before any replay, state reset or restart, then scope recovery to the verified gap.

### Read-only snapshot on an authorized Linux host

These GNU `stat` commands require traversal permissions and the correct mount view. Replace the illustrative paths with the identified active and archive paths, using the actual archive suffix. The command reads metadata and does not signal the writer or trigger rotation.

```bash
stat -c '%n dev=%d inode=%i size=%s mtime=%y' -- /var/log/example/status.log /var/log/example/status.log.1
```

Record UTC and compare multiple samples. A single command can read the two paths at different instants. An absent archive could reflect naming, compression, retention or permissions. Names may also be symlinks. Verify the actual file and obtain metadata for the target if warranted. For Filebeat, Elastic documents that file identity defaults vary by version. The native device-plus-inode identity used by default before 9.0.0 can cause duplicated collection of a newly copied archive. For Fluent Bit Tail, consult the deployed version's rotation and path matching notes. Whether rotated files should match collection patterns is specific to the agent and configuration.

## 4. Local experiment · three markers under each method

Use Python 3 on an authorized Linux environment with a writable temporary directory. Download <a href="{{ '/assets/labs/linux-log-rotation-collection-evidence/rotation-continuity.py' | relative_url }}" download>rotation-continuity.py</a>. The program creates ordinary temporary files, appends harmless markers, renames one file and runs a copy-and-truncate sequence on another. It makes no network requests and does not require logrotate or a collector.

```bash
python3 rotation-continuity.py
```

| Observation | Expected outcome |
| --- | --- |
| Rename and continue writing with the old descriptor | Same identity on the archive. The old reader gets `R02` and the new path holds `R03` |
| Copy then truncate and leave the cursor at its old offset | Active identity stays the same. Its size is smaller than the offset, so that reader misses `C03` until it rewinds |
| Compare both disk files after the truncation | Marker `C02`, written deliberately between the completed copy and truncation, is absent from both |
| Replay the copied archive with no identity or position check | `C01-before-copy` would be delivered twice by the simulated replay |

The experiment controls the order to show why a gap **can** happen. It does not estimate how frequently it happens. It uses fresh temporary files on every run. If a temporary-file or permission error occurs, verify that the temporary directory is writable. If identity assertions fail, try the exercise on a local Linux filesystem where device and inode values are meaningful. Compare the lines with the table before using them as evidence.

**Verification scope.** The Python lab and GNU `stat` metadata format were executed with temporary files on Linux. The logrotate, Filebeat and Fluent Bit behaviors were reviewed against their documentation. No production log, logrotate service or ingestion agent was exercised.

## 5. Check your reasoning

1. **The active path has the same device and inode but now ends before the old offset. Is the old position still usable?** The file shrank. Check how the collector detects truncation and where it actually resumed. One sample alone does not identify who changed the file.
2. **A marker is present locally and missing at the destination. Was it lost during copying?** It was preserved in the local evidence you examined. Examine reader discovery, queueing, parsing and delivery for that marker.
3. **A marker appears in the SIEM twice after rotation. Did the application perform the action twice?** Replay of a copied archive or retries can produce two destination records. Compare source IDs, file identities, offsets and ingestion evidence.

**Completion criteria.** Reproduce the observations and explain the difference between a missing disk record, a stale offset and a duplicate introduced by replay. Write a case note identifying the writer, file and rotation method, reader state and destination records, including any unresolved stage.

## Official references

Reviewed 2026-12-04.

- Upstream logrotate manual, directives for `copytruncate`, creation and post-rotation handling. [logrotate manual source](https://github.com/logrotate/logrotate/blob/main/logrotate.8.in)
- Linux man-pages contracts for open descriptors across rename and offsets on truncation. [rename(2)](https://man7.org/linux/man-pages/man2/rename.2.html) · [truncate(2)](https://man7.org/linux/man-pages/man2/truncate.2.html)
- Elastic's Filebeat documentation, file identity and the historical distinction before version 9.0.0. [Lost or duplicate events during rotation](https://www.elastic.co/docs/reference/beats/filebeat/file-log-rotation)
- Fluent Bit Tail documentation available on the review date, file rotation, checkpoints and backpressure. [Tail input](https://docs.fluentbit.io/manual/data-pipeline/inputs/tail)

## Investigate a journal checkpoint after restart

[Linux journal cursor checkpoints]({{ '/wiki/linux-journal-cursor-checkpoint-evidence/' | relative_url }})
