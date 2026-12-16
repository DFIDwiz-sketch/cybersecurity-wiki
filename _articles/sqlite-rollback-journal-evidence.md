---
title: "SQLite Rollback Journal · Preserve Before Recovery"
description: "Distinguish a pending rollback from ordinary journal cleanup and recover a synthetic database pair without changing the acquisition."
category: dfir
tags: [SQLite, Rollback Journal, Evidence Preservation, DFIR, Blue Team]
level: Beginner
updated: "2026-12-16"
translation_url: /ko/wiki/sqlite-rollback-journal-evidence/
---

You are handed `notes.sqlite` and `notes.sqlite-journal` after an application stops. A normal SQLite read can trigger recovery and alter the evidence set before it returns its first row. Preserve the pair before asking SQLite what the rows mean. If the companion is `-wal`, start with [SQLite WAL acquisition]({{ '/wiki/sqlite-wal-acquisition-evidence/' | relative_url }}).

## 1. Why save the previous pages?

A SQLite database is divided into **pages**, blocks the engine reads and writes. A **transaction** groups changes into a unit that becomes visible as committed or is rolled back. In a disk-backed **rollback journal** mode, SQLite normally saves the earlier contents of existing pages before overwriting them in the main database file. The journal also records the original database size, so recovery can undo file growth as well as restore pages. This lets SQLite undo a partially written transaction after a process stops. A write-ahead log (WAL) instead carries newer versions of pages and identifies commits in the WAL. That difference decides how to collect and interpret the companion file.

| Journal mode or artifact | What the companion can show | What it cannot establish by itself |
| --- | --- | --- |
| Rollback `DELETE` | A transaction that finishes normally removes the journal in this mode | An absent file cannot explain all earlier writes or prove how the application stopped |
| Rollback `TRUNCATE` | Normal completion truncates the journal to zero bytes | A zero-byte file cannot classify the preceding transaction or the writer |
| Rollback `PERSIST` | Normal completion invalidates the header by zeroing it, even when bytes remain | Residual bytes cannot establish a pending rollback, a committed row or its deletion time |
| WAL | Current committed data may still be in `-wal` while the main file looks older | Applying rollback-journal rules to this file can conceal committed rows |

Other modes exist. The effective setting can depend on the application connection, the SQLite version and the file-system interface (VFS). A setting read on a newly opened copy does not necessarily recover the original application's configuration.

## 2. Follow the write and the next read

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/sqlite-rollback-journal-evidence-en.svg' | relative_url }}" width="360" height="498" alt="A writer saves earlier pages to the rollback journal. Dirty pages may enter the main file before commit. After a stop, preserve both files before an SQLite read, then recover only a working copy to obtain a logical view.">
  <figcaption>Figure 1. The acquired file pair shows the files at collection time. The recovered query result is a derived artifact.</figcaption>
</figure>

1. Before an existing page is overwritten, SQLite records what it looked like in the rollback journal. An application can accumulate changes in memory. A page cache spill can write dirty data to the main file while the transaction is still pending.
2. On successful commit, SQLite completes its writes and invalidates the journal using the mode's cleanup behavior. If the writer exits before that point and a valid journal remains, SQLite may need to undo incomplete writes.
3. Before returning a normal read, SQLite checks for a **hot journal** and can obtain write locks to restore earlier pages. Recovery itself can rewrite the main file and remove or invalidate the journal. Asking for rows in read-only mode can instead fail with `SQLITE_READONLY_ROLLBACK` when SQLite cannot perform the required rollback.

SQLite's locking documentation lists multiple hot-journal conditions. The journal exists and is larger than 512 bytes, has a nonzero and well-formed header, has no missing referenced super-journal, and the corresponding database has no RESERVED lock. A **super-journal** is a companion for transactions involving multiple database files in applicable configurations. A header prefix and size are screening observations. A static copy lacks the original live lock context, and a prefix cannot validate every record or prove that the files belong together.

## 3. Interpret a normal case and an interruption

In a fictional dispatch application, a clean `PERSIST` commit leaves a journal with a zeroed header. The database returns its new status. The remaining bytes are consistent with cleanup. A second incident occurs while a different worker is changing many rows. The database and journal are acquired from the same frozen view after the worker exits. The main file differs from the last known clean copy and the journal has the expected format prefix. On a separate writable working pair, SQLite restores the baseline logical rows.

This supports an interrupted transaction and successful recovery **on that pair**. It does not identify the person who started the write, establish that a machine lost power, or date each recovered page. Administrative maintenance, crashes, abrupt service stops and storage faults can affect the same files. An actor with write access could also leave an incomplete or modified acquisition. Timing, storage health, process termination and independent application audit records can distinguish some of those explanations.

## 4. Acquire, correlate and respond

| Observation | Corroboration to seek | Record or action |
| --- | --- | --- |
| Sidecar present, empty or invalid header | Acquired size and bytes, original journal mode if known, application stop or commit log | Record the exact observation. Keep it with the same acquisition |
| Matching pair suspected after an interruption | Common snapshot, expected basename, paths and member hashes, application/service and storage timeline | Keep the original names together. Record whether the pair is crash-consistent or application-consistent |
| Open failed with `SQLITE_READONLY_ROLLBACK` | Extended error from the correct URI and engine, working pair integrity, whether the destination allows controlled writes | Preserve the failed read result. Recover another writable working copy if authorized |
| Logical rows recovered successfully | Raw pair hashes, recovery output and library version, application history or independent export | Record the recovered view as derived and state which events or periods it can support |

Capture names, paths, UTC window, volume or snapshot ID, process state, capture method, size, modification metadata and SHA-256 for each member. Record lock state if already available from approved telemetry. Use a storage snapshot that covers the database and companions together, or an application-supported, consistent acquisition. Separate copying from a live changing folder can mix time intervals. If approved and accessible, a SQLite online backup preserves a logical snapshot. It answers a different question from the raw on-disk pair and does not replace it in a crash investigation.

Preserve the original files and use separate copies for static inspection and for SQLite recovery. Keep the basename and same-directory layout on your working pair. Record pre/post working hashes, tool version, query, error, and output. Correlate abnormal application exits by service or host and UTC window, then review disk errors and expected maintenance. An event missing from a recovered database could be an uncommitted operation, an acquisition gap, or outside scope. Verify business impact from an independent log before escalating or attributing intent. See [digital evidence preservation]({{ '/wiki/evidence-preservation/' | relative_url }}).

## 5. Approved offline exercise

Download [the Python rollback-journal exercise]({{ '/assets/labs/sqlite-rollback-journal-evidence.py' | relative_url }}). Run it with **Python 3.11 or later**, a local writable temporary directory and a SQLite build supporting the modes below. It takes no database input. It generates all files in a private temporary directory, intentionally stops only a child process of the exercise, and compares separate copies. No administrator access or network is needed.

```sh
python3 sqlite-rollback-journal-evidence.py
```

| Checks | Expected observation |
| --- | --- |
| 1–3 | After clean completion, `DELETE` removes the sidecar, `TRUNCATE` keeps an empty file, and the `PERSIST` fixture retains bytes with a zeroed header |
| 4 | The interrupted transaction leaves the expected journal signature and the main-file digest differs from the baseline |
| 5 | A read-only copy returns `SQLITE_READONLY_ROLLBACK` |
| 6 | The recoverable copy returns 120 baseline rows, reports `quick_check` as `ok`, and the preserved pair and read-only pair still match their original hashes |

Executed on **Python 3.12.16 with SQLite 3.55.0** in the cloud Linux test environment. The expected last line starts with `6/6 checks matched`. This is an observed result on synthetic databases. It is not a power-failure test. If the child fails to exit with status 23, check that the script was saved intact and can launch a spawned local Python process. If the dirty pages did not reach the main file or the extended result differs, record the SQLite version, local file-system behavior and reported code. Do not substitute an actual evidence database to make the check pass.

## 6. Check your reasoning

1. **A nonempty `-journal` has a zeroed header. Is a crash established?** No. A completed transaction in `PERSIST` can leave that artifact. Check the acquisition and application metadata.
2. **Why can a `SELECT` alter the working copy?** SQLite may have to roll back an unfinished transaction before presenting a consistent result. Preserve the raw pair first.
3. **What does `quick_check=ok` support after recovery?** It supports the structural checks performed on that recovered view. It cannot prove that all application actions were logged or that the original was authentic.
4. **Both files have valid individual hashes. Is the pair coherent?** Hashes preserve recorded bytes. Establish the shared snapshot or acquisition context and correct filenames separately.

Complete the chapter when you can reproduce all six checks, explain why the raw and recovered copies answer different questions, and document one independent source needed to explain an unexplained process stop. Continue with [SQLite WAL acquisition]({{ '/wiki/sqlite-wal-acquisition-evidence/' | relative_url }}) or [backup restore verification]({{ '/wiki/backup-restore-evidence/' | relative_url }}).

## Official references

Reviewed 2026-12-16. The locking and file-format pages document the rollback-journal mechanism. The lab reports the exact engine version used.

- [SQLite Locking and Concurrency, section 4](https://www.sqlite.org/lockingv3.html#hot_journals) and [The Rollback Journal, database file format](https://www.sqlite.org/fileformat.html#the_rollback_journal) · SQLite 3 hot-journal checks and file structure, reviewed December 2026.
- [SQLite journal modes](https://www.sqlite.org/pragma.html#pragma_journal_mode) and [read-only rollback result](https://www.sqlite.org/rescode.html#readonly_rollback) · SQLite 3 cleanup modes and extended result, reviewed December 2026.
- [SQLite Online Backup API](https://www.sqlite.org/backup.html) · SQLite 3 live logical snapshot semantics, reviewed December 2026.
- [Python sqlite3 module](https://docs.python.org/3/library/sqlite3.html#sqlite3.Error.sqlite_errorname) · Extended error name in Python 3.11 and later. Executed with Python 3.12.16.
