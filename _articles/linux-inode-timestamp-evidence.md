---
title: "Linux File Timestamps · Read the Inode Before Building a Timeline"
description: "Distinguish access, data modification, status change and birth times, then verify writes, mode changes and replacement in a local Linux lab."
category: dfir
tags: [Linux, File Systems, Timestamps, DFIR, Blue Team]
level: Beginner
updated: "2026-12-08"
translation_url: /ko/wiki/linux-inode-timestamp-evidence/
---

**Learning path** · [Linux Audit file evidence]({{ '/wiki/linux-audit-file-evidence/' | relative_url }}) → File timestamps → [Incident timelines]({{ '/wiki/incident-timeline-evidence/' | relative_url }}).

For a Linux copy or restore that also needs to preserve file metadata, see [Linux extended attribute preservation]({{ '/wiki/linux-xattr-copy-evidence/' | relative_url }}).

## 1. Start with the object behind the path

A deployment report says that `report.txt` changed at 14:03, but a hash collected later matches the approved version. Which record answers what? The hash compares bytes. The file's timestamps describe the latest recorded states of a filesystem object. A pathname is resolved to an object, and the object has metadata stored in an **inode**. A file replaced at the same name gets the timestamps of the object now at that path.

Use device number plus inode number to compare objects **within the same filesystem view and collection window**. Two hard links in that view can name the same inode. The kernel can reuse an inode number after deletion, and mount namespaces, overlay filesystems and remounts complicate comparisons across views or time. Record the path, device and inode together with the host, mount information and collection time.

<figure>
  <img src="{{ '/assets/diagrams/linux-inode-timestamp-evidence-en.svg' | relative_url }}" alt="Start with the path and its mount view. Record the device and inode. If the object is consistent, compare its timestamp fields. If the object changed, investigate replacement or a different filesystem view.">
  <figcaption>Compare object identity before interpreting clock values. The pair is an identifier within a filesystem view and time window.</figcaption>
</figure>

## 2. Read the four timestamps

| Field and GNU stat format | What it records | Investigative limit |
|---|---|---|
| **atime** · `%x` | Recorded access time. Reading file bytes can update it. | Mount policy, access method and caching matter. An unchanged value cannot rule out a read. |
| **mtime** · `%y` | Recorded data modification time. Writing bytes or truncating a file can update it. | A copy or restore can carry an older mtime. A directory's own mtime tracks changes such as adding or removing entries. |
| **ctime** · `%z` | Recorded inode status change time. A write or metadata change such as a mode change can update it. | It cannot establish creation, data modification or actor identity on its own. |
| **btime** · `%w` | Birth time of the current object when the filesystem and tool expose it. | A new object can contain older data. GNU stat displays `-` if the birth time is unknown. With `statx`, check the returned `STATX_BTIME` mask bit before using the field. |

On Linux, `relatime` limits atime updates based on the relationship to mtime or ctime and the age of the existing atime. `noatime` suppresses file access time updates. `lazytime` can delay writing updated timestamps from memory to disk, which matters when comparing a live read with an image. Network and layered filesystems can add their own caching and resolution effects. Confirm your actual mount options before interpreting a difference.

## 3. Compare normal changes and questionable evidence

**Illustrative example.** At 14:00 UTC, a service creates inode 410 for `report.txt`. At 14:01 it appends a line, and the next sample shows newer mtime and ctime on inode 410. At 14:03 a maintenance job changes mode from 600 to 640. The next sample shows a newer ctime on that inode and the same mtime. The job's independently collected audit evidence and the matching bytes support a metadata-only change for that observed operation. A ctime change alone would support a much narrower conclusion.

At 14:06 a deployment stages inode 512 on the same filesystem and renames it over `report.txt`. The path now resolves to inode 512. The staged file can have the same bytes and hash as inode 410 even though the inode and its birth time differ. An application that still holds an open descriptor to the old file can continue to refer to that old object. Look for the deployment record and both names in available process or Audit evidence.

A misleading timestamp sequence can arise from legitimate restores, preserved timestamps, clock corrections or a filesystem view change. It can also appear when someone changes file metadata to obscure activity. Preserve the values and look for independent evidence of the operation and actor. Equality, unusual ordering and timestamp precision are leads to test, with no single combination proving intent.

## 4. Collect evidence and investigate a difference

1. **Record the view first.** On the authorized host or approved acquisition, record UTC collection time, source path, symlink handling, host and mount namespace, filesystem type and mount options. In a container investigation, determine whether the investigator and the application resolve the same object. The example below uses GNU stat's default behavior of inspecting the final symlink itself. To investigate its target, record that as a separate observation.
2. **Capture metadata before reading file content.** Preserve path, device, inode, numeric owner and mode, size and all available timestamps. Retain raw output, timezone and precision. Hash a forensically acquired copy where possible. Reading bytes for a hash on a live source can change atime. A live stat sample can also race with writers or replacements. Record how you acquired the file and any limitations.
3. **Correlate and respond.** Compare deployment jobs, trusted package or backup records, clock evidence and already collected Linux Audit logs. To use Audit for a file operation, confirm the relevant operation was in rule scope, the event was collected without a known gap, and the records show the outcome and applicable path or inode. Scope device and inode matches to the host and time window. Investigate unexpected metadata changes and inode switches together with known-good baselines. Preserve current evidence before any approved restoration or containment.

The following commands require Linux, GNU Coreutils `stat` and util-linux `findmnt` with read access to the approved path and mount information. `findmnt` shows the collector's current mount view. Where the path is a symlink, document the distinction between the link observation and any lookup of its target.

```sh
# Replace file-to-review with an approved path.
path=./file-to-review
TZ=UTC0 LC_ALL=C stat --printf='path=%N\ndev=%d ino=%i mode=%a uid=%u gid=%g size=%s\natime=%x\nmtime=%y\nctime=%z\nbtime=%w\n' -- "$path"
findmnt --target "$path" --noheadings --output TARGET,FSTYPE,OPTIONS
```

## 5. Offline lab · Observe six real local snapshots

Download [review-inode-times.py]({{ '/assets/labs/linux-inode-timestamp-evidence/review-inode-times.py' | relative_url }}){: download="review-inode-times.py"} and run it on approved Linux with Python 3.8+ and GNU stat. The script uses its own temporary directory, performs ordinary operations on files it creates, removes those files when it exits and makes no network calls.

```sh
python3 review-inode-times.py
```

| Steps | Expected observation |
|---|---|
| Create and append | Same device and inode. The append updates mtime and ctime. |
| Change mode | Same object and mtime, new ctime and mode 640. |
| Read bytes | mtime and ctime stay unchanged. Whether atime advances depends on the mount and access conditions. |
| Stage and publish | The original path now shows the staging file's inode. The two files' SHA-256 digests match. |

Expect six snapshots, four `PASS` lines and exit status 0 on a compatible filesystem. `CHECK ENVIRONMENT` and a nonzero exit mean an observation did not match the lab prediction. Verify the GNU stat version, mount type, clock behavior and timestamp resolution. A missing birth time and either atime result are valid observations for this exercise. The comparison ran on Linux 6.18.64 with tmpfs, GNU Coreutils 9.7 and Python 3.12. The observed atime advanced and tmpfs supplied btime. Other filesystems, remote access and Audit collection were reviewed in documentation or left outside this execution scope.

## 6. Check your understanding

1. **Does a newer ctime establish that someone wrote new bytes?** A content write is one possibility. A mode change can explain a ctime change without a corresponding mtime change.
2. **Can the same path and SHA-256 still refer to a new object?** Yes. Verify device and inode within the same view and time window, then use deployment or Audit evidence to explain the change.
3. **What do you record for GNU stat's `btime=-`?** Record birth time as unavailable for that observation.

Finish when you can explain the six snapshots and describe one credible timeline entry with its object identity, clock assumptions, corroborating source and remaining uncertainty.

## Official references

Reviewed **2026-12-08**. The Linux man-pages document kernel metadata and rename semantics. The GNU and util-linux manuals describe tool behavior.

- Linux man-pages current online editions. [inode(7)](https://man7.org/linux/man-pages/man7/inode.7.html) · [statx(2)](https://man7.org/linux/man-pages/man2/statx.2.html) · [rename(2)](https://man7.org/linux/man-pages/man2/rename.2.html)
- GNU Coreutils online manual as reviewed. [File status and stat formats](https://www.gnu.org/s/coreutils/manual/coreutils.pdf#page=173) · [Copying with preserved timestamps](https://www.gnu.org/s/coreutils/manual/coreutils.pdf#page=122)
- util-linux online manuals as reviewed. [mount(8)](https://man7.org/linux/man-pages/man8/mount.8.html) · [findmnt(8)](https://man7.org/linux/man-pages/man8/findmnt.8.html)
