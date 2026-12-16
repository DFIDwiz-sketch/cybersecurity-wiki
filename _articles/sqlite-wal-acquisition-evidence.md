---
title: "SQLite WAL Evidence · Preserve Committed Rows and Acquisition Scope"
description: "Compare a main-only copy, a matching WAL pair and a SQLite online backup in a reproducible offline exercise."
category: dfir
tags: [SQLite, WAL, Evidence Preservation, DFIR, Blue Team]
level: Beginner
updated: "2026-12-14"
translation_url: /ko/wiki/sqlite-wal-acquisition-evidence/
---

**Learning path** · [Preserving digital evidence]({{ '/wiki/evidence-preservation/' | relative_url }}) → SQLite WAL acquisition → [backup restore verification]({{ '/wiki/backup-restore-evidence/' | relative_url }}) · [endpoint collection]({{ '/wiki/endpoint-collection-evidence/' | relative_url }}).

You receive a SQLite database from a test application. Its hash matches the acquisition manifest, and SQLite reports `ok` for its integrity check. But the database lacks two rows that the application had already committed. When Write-Ahead Logging is active, a recent commit can live in an accompanying file. Hash verification and structure checks cannot establish that the acquired files included it.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/sqlite-wal-acquisition-evidence.en.svg' | relative_url }}" width="600" height="380" style="max-width:100%;height:auto" alt="A commit can land in the WAL before checkpointing into the main database. Compare coordinated file capture with a logical backup and record which evidence each preserves.">
  <figcaption>Commit makes changes visible to new readers. Checkpointing changes where committed pages reside.</figcaption>
</figure>

## What the files do

SQLite stores data in units called **pages**. A **transaction** groups changes, and a **commit** makes the transaction visible to later readers. In **WAL mode**, SQLite writes changed pages to the write-ahead log, usually named by appending `-wal` to the database filename. Readers use a consistent view built from the main file and valid committed WAL frames. A **checkpoint** transfers eligible pages back to the main file. A reader already holding an older snapshot can continue seeing it and can delay part of a checkpoint.

| Evidence | Role | Interpretation |
|---|---|---|
| Database file | Main store for SQLite pages. | Its SHA-256 covers those bytes. The file can be structurally valid while omitting commits still in the WAL. |
| Matching `-wal` | Contains WAL frames and commit information, and may contain committed state absent from the main file. | Preserve it with the matching main file and capture boundary. File presence or size alone does not identify a committed row. |
| `-shm`, when present | Shared-memory backing file for the WAL index used by readers and writers. | Record and preserve it when in scope. SQLite can reconstruct the index for analysis in a suitable working directory from the matching database and WAL. It is not a substitute for the WAL. |
| SQLite online backup | A consistent database view produced by the SQLite backup API, which copies database pages. | Verify rows and application state. The result is not a raw copy of the original file set or its historical frames. |

WAL is one journal mode. Other databases can use a rollback journal, and different SQLite versions or virtual file systems can change the operational files you observe. Classify the source before assigning meaning to sidecars.

## Follow two commits and a checkpoint

In the exercise, a fictional database starts with one row, `baseline`. After WAL mode is enabled and automatic checkpoints are disabled for this test connection, the app commits `committed A` and `committed B`. The main file still has its earlier hash. A copy of that file alone returns one row. Opening a separately captured matching pair in a writable analysis directory returns three rows. Both readable views pass `PRAGMA integrity_check`.

A logical backup taken by a separate reader while the writer has an uncommitted fourth row returns the same three committed rows. The fourth row never commits, so that observation should not appear in the logical snapshot. After the lab explicitly checkpoints and truncates the source WAL, the main file hash changes. That change reflects the test's checkpoint. It is not evidence of tampering.

## Collect, detect and respond

1. **Choose the evidence scope.** If the question concerns the original files or historical storage, seek an authorized coordinated filesystem snapshot that captures the main file and available sidecars from the same boundary. Sequential copies of a production database and its WAL while writers or checkpoints are active can combine different states. For a consistent view of committed records, use the application's supported backup or SQLite backup API when appropriate. Record which method you used and which artifacts it produced.
2. **Record the acquisition boundary.** Preserve filenames, relative paths, host or volume identifier, UTC acquisition interval, source application, SQLite version if known, and snapshot or backup method. Record presence and absence of the sidecars before opening a copy. Hash each acquired file and preserve custody. An absent WAL may reflect a checkpoint, last-connection cleanup, a different journal mode or an acquisition gap. Avoid combining a database with a WAL from a different acquisition.
3. **Inspect a separate working copy.** Keep the acquired bytes as evidence. SQLite can perform recovery, rebuild an index or clean up sidecars as connections open and close. A read-only database connection can still need a writable directory or suitable existing sidecar files. On a working copy, preserve the exact pairing and report the library version, options, query and expected schema. If a read fails with `SQLITE_BUSY` or a permission error, record the limitation. Do not modify the original to make inspection succeed.
4. **Verify structure and application meaning.** Compare row identifiers, expected event ranges and external logs for the specific time window. A successful integrity check establishes structure for the opened view. It cannot establish that an expected transaction is in the capture. Deliberate removal of sidecars or selective file disclosure can create an incomplete view, but routine cleanup and tool limitations can create the same symptom. Corroborate any attribution with access, change or collection records.

SQLite documents a WAL-reset corruption bug fixed in 3.51.3 and in selected backports, including 3.44.6 and 3.50.7. If corruption is observed, inventory the actual library embedded in the source application and compare its vendor's build and fixes before assigning a cause. The exercise covers routine WAL behavior on 3.53.1.

## Authorized offline exercise

[Download the Python exercise]({{ '/assets/labs/sqlite-wal-acquisition-evidence.py' | relative_url }}) and run it with Python 3.10 or later and its bundled `sqlite3` module. It creates a temporary directory and synthetic rows. The only raw file copies occur while the exercise's own writer is idle and under its control. Checkpoint and truncation commands operate on that disposable source.

```sh
python3 sqlite-wal-acquisition-evidence.py
```

Eight checks passed with SQLite 3.53.1. Compare the `main-only`, `paired view` and `logical backup excludes open transaction` outputs. Explain why matching integrity results can accompany different row counts. If WAL mode cannot be activated, check the printed SQLite version and whether the temporary directory is writable on a local filesystem. If a test fails after modification, compare the commit and checkpoint order and check which files stayed paired. The test runs real SQLite operations. It does not validate a production snapshot tool or reconstruct deleted records.

## Check your understanding

1. **The main file is hash-identical before and after a commit. Can both observations be accurate?** Yes. The committed pages may exist in the WAL before checkpointing.
2. **Both views report `ok`, but one has fewer rows. Which supports the later commit?** The view containing the matching WAL or a logical snapshot of the committed state. Check which acquisition boundary and query produced it.
3. **Does a missing `-shm` prove that committed rows are gone?** No. That file is an index. Determine whether the matching WAL was captured and whether the working environment can open the pair.
4. **Will a logical backup preserve the original file-level evidence?** It preserves a consistent database view. Preserve the raw artifacts separately if the investigation needs them.

You have completed the chapter when you can explain which view was acquired, which committed rows it supports and where evidence of a missing transaction would have to come from.

## Official references

Reviewed 2026-12-14. WAL entered SQLite in 3.7.0 (2010), and the documented read-only behavior changed in 3.22.0 (2018). Use the linked library version and vendor fixes in an actual investigation.

- SQLite, [Write-Ahead Logging](https://sqlite.org/wal.html) and [temporary files](https://www.sqlite.org/tempfiles.html).
- SQLite, [Online Backup API](https://www.sqlite.org/backup.html) and [integrity check](https://www.sqlite.org/pragma.html#pragma_integrity_check).
- Python, [Connection.backup](https://docs.python.org/3/library/sqlite3.html#sqlite3.Connection.backup).

## Preserve a SQLite rollback journal before opening it

[SQLite rollback-journal acquisition]({{ '/wiki/sqlite-rollback-journal-evidence/' | relative_url }}) explains how to retain the raw file pair and record recovery on a separate copy.
