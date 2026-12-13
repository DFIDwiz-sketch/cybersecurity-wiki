---
title: "Linux File Lock Evidence · Identify the Object Behind a Busy Lock"
description: "Compare flock, POSIX and OFD locks, then explain contention using device and inode, byte ranges and live process evidence."
category: blue-team
tags: [Linux, File Locks, Linux Processes, Blue Team, DFIR]
level: Intermediate
updated: "2026-12-03"
translation_url: /ko/wiki/linux-file-lock-evidence/
---

Two workers both report that they acquired the export lock. Another worker waits for it after the original holder appears to exit. Both symptoms are possible on ordinary Linux. To explain them, identify the file object, the locking API, the range, and what keeps the lock alive. Start with [open files and replaced paths]({{ '/wiki/linux-open-file-evidence/' | relative_url }}) if device numbers and inodes are new to you.

## 1. What a lock coordinates

A **file descriptor** is a number in one process. It refers to an **open file description**, a kernel record created by an open operation. Duplicating a descriptor with `dup()` can create another reference to that same record. Opening the same inode again creates a separate open file description. A pathname is a name used to find the inode, and names can change independently of open references.

An **advisory lock** coordinates participants that agree to request compatible locks. Shared locks can coexist. An exclusive lock conflicts with another shared or exclusive lock in the same conflict domain when their covered bytes overlap. Ordinary reads and writes on a local filesystem still depend on access controls such as permissions and ACLs. The presence of an advisory lock grants no access and does not enforce this coordination on every program.

| Linux locking API | Owner and coverage | What releases it |
| --- | --- | --- |
| `flock()` | Open file description, whole file | Explicit unlock or closure of the last descriptor referring to that open file description |
| POSIX `fcntl(F_SETLK)`, also exposed by Linux `lockf()` | Process, byte range | Unlock of that range, process exit, or that process closing **any** descriptor for the same file |
| Linux `fcntl(F_OFD_SETLK)` | Open file description, byte range | Unlock of that range or closure of the last descriptor referring to that open file description |

On ordinary local Linux, `flock` is independent of the two `fcntl` families. Conflicting OFD and traditional POSIX locks do interact, even if requested by the same process. `F_SETLKW` and `F_OFD_SETLKW` are the blocking versions. A nonblocking conflict instead returns an error promptly. Interpret the error in the context of the attempted operation. The errno for a lock attempt does not explain an earlier failure to open the path.

## 2. Follow a normal export and a replacement

In a fictional reporting service, workers A and B each open the same dedicated lock file and request an exclusive `flock`. A acquires it, writes to the separate export file, then unlocks. B's nonblocking attempt reports busy while A holds the lock and succeeds after release. The shared convention is the API and lock object; the export file is a separate object.

Suppose a deployment installs a fresh lock file at the same pathname while A still holds the old inode open. B now opens the replacement and can obtain an exclusive lock on it. Both worker messages can be true. If A duplicated its descriptor or a child retained a reference to the same open file description, closing the original descriptor alone need not release the old lock.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/linux-file-lock-en.svg' | relative_url }}" alt="Worker A retains a lock on the original inode. After replacement, worker B opens the same pathname and can lock a different inode.">
  <figcaption>Compare device and inode while both objects still exist. The shared pathname does not establish a common lock object across replacement.</figcaption>
</figure>

Unexpected replacement of a lockfile, inconsistent APIs and a writer that skips the locking convention can all undermine coordination. Legitimate cleanup jobs, deployment scripts, library changes and inherited descriptors can produce the same symptoms. Treat concurrent writes as an integrity or availability question. Use deployment and request evidence to establish the cause before inferring intent.

## 3. Collect, detect and respond

1. **Record the failing or unexpected operation.** Collect UTC time, host and boot identity, worker instance, PID and start time, target path, API, mode, range, elapsed time and result. The last four details require application telemetry or approved tracing during the relevant window. A slow export by itself could also reflect storage latency or a downstream service.
2. **Take a live lock snapshot.** On an authorized Linux host with procfs mounted, read `/proc/locks`. If util-linux is installed, use `lslocks --output PID,TYPE,MODE,START,END,PATH` for a human-oriented view. Check installed columns with `lslocks --help`; path recovery can fail or be incomplete. Keep the raw snapshot and its timestamp. From Linux 4.9, procfs can filter the view by its associated PID namespace.
3. **Join by object identity.** Compare `stat -L` on the current pathname and on the holder's `/proc/PID/fd/FD` using `stat -L -c '%Hd:%Ld:%i %n' -- PATH` with GNU coreutils, substituting the actual path or descriptor link. This prints decimal device major and minor numbers; the two device numbers in `/proc/locks` are hexadecimal and its inode is decimal. Compare in the same host and time window. Resolve `mnt_id` from `/proc/PID/fdinfo/FD` against that process's `/proc/PID/mountinfo` if mount views differ. You need access to the process metadata and the relevant namespace. A disappearing descriptor or reused PID calls for a new snapshot with identity checks.
4. **Compare scope and decide.** Check API, compatible modes and, for record locks, overlapping byte ranges. For example, the illustrative row `12: POSIX ADVISORY WRITE 3812 08:01:64321 0 3` describes a write lock on bytes 0 through 3 inclusive. A write-lock request for bytes 4 through 7 is outside that range. `EOF` as an end in the snapshot denotes a range through end of file. A modern `OFDLCK` row may show PID `-1` because the open file description can have multiple references. A holder displayed by a tool may be only one of them.
5. **Correlate and restore coordination.** Group application lock events by host, service, lock family and observed file identity where available. Investigate overlapping reported exclusive acquisitions from different workers if the common locking convention predicts exclusion. A device/inode mismatch during a rollout points to object replacement as a hypothesis. Preserve relevant records and deployment state, then coordinate a controlled worker drain or restart with the service owner and recheck acquisition and export integrity. Removing a lockfile is not an unlock and can introduce a second object.

A single snapshot cannot prove lock history, earlier I/O, data corruption or responsibility. Correlate opens and outcomes with application records. Preserve separate access evidence if you need to establish which bytes were actually read or changed. The examples cover local regular files. For example, Linux's NFS emulation since 2.6.12 and SMB emulation since 5.5 can make the lock families interact. SMB can also enforce lock restrictions on I/O through a separate descriptor. Consult the installed client, mount options and server before applying the local model to a network share.

## 4. Approved local lab · eight kernel observations

Download <a href="{{ '/assets/labs/linux-file-lock-lab.py' | relative_url }}" download>linux-file-lock-lab.py</a> to a private working directory on an ordinary local Linux filesystem, for example ext4. Run as an unprivileged user with Python 3. The script creates a private temporary directory there, uses a separate local process for each nonblocking attempt and cleans up its own test files. It uses no production paths, services or network.

```bash
TMPDIR="$PWD" python3 linux-file-lock-lab.py
```

| Control | Expected evidence |
| --- | --- |
| `same-object-flock` | Busy after the original descriptor closes because a duplicate is still open |
| `different-family-posix` | Acquired on the same inode even while the other process's `flock` remains |
| `same-path-new-object` | True, the device/inode identity differs |
| `replacement-flock` / `retained-object-flock` | Acquired for the replacement, busy on the old inode |
| `last-reference-closed` | Acquired on the old inode after the duplicate closes |
| `overlapping-posix` | Busy in the child while traditional POSIX bytes 0–3 are locked |
| `posix-after-unrelated-close` | Acquired after the parent closes a different descriptor for that same inode |

Expect `8 controls passed.` A mismatch prints the failing label with expected and observed values. If the families unexpectedly conflict, check the actual filesystem under `TMPDIR` and whether it implements the local Linux behavior. If same-inode contention unexpectedly succeeds, check that the script is intact and that you are using Linux on a local filesystem with locking support. The number printed for the original object varies by run.

The eight controls were executed under Linux 6.18.64 with Python 3.12.16 on local storage. OFD, procfs interpretation and remote-mount distinctions were reviewed against documentation.

## 5. Check your reasoning

- **Can two workers hold exclusive locks associated with the same pathname?** Yes, if they opened different inodes before and after replacement, or used independent lock families on ordinary local Linux.
- **Why might a process close a descriptor yet leave a `flock` active?** A duplicate or inherited reference can keep the open file description alive. With traditional POSIX locks, the same process closing any descriptor for that file instead releases its record locks on the file.
- **Does a lock prove no other program wrote the file?** No. Ordinary local advisory locking requires cooperating users. The lock snapshot does not report I/O history.
- **What does an empty `/proc/locks` search settle?** It records what was visible in that view at collection time. Confirm namespace, timing and object identity before stating that a relevant lock was absent.

**Completion criterion.** Run the lab and explain both why the replacement can be locked and why the old inode remains busy. Given a held range and an attempted range, identify whether they overlap and what other evidence is needed to infer a conflict.

[Previous · Open files and deleted paths]({{ '/wiki/linux-open-file-evidence/' | relative_url }}) · [Continue · Linux file access controls]({{ '/wiki/linux-file-permissions-evidence/' | relative_url }})

## Official references

Reviewed December 3, 2026. These references describe upstream Linux and util-linux behavior. Tools and remote mounts should be checked against the versions deployed.

- Linux man-pages, [open(2)](https://man7.org/linux/man-pages/man2/open.2.html), [flock(2)](https://man7.org/linux/man-pages/man2/flock.2.html) and [fcntl locking](https://man7.org/linux/man-pages/man2/F_OFD_SETLK.2const.html) · local ownership, byte-range conflicts and historical NFS/SMB changes.
- Linux man-pages, [proc_locks(5)](https://man7.org/linux/man-pages/man5/proc_locks.5.html) and [proc_pid_fdinfo(5)](https://man7.org/linux/man-pages/man5/proc_pid_fdinfo.5.html) · namespace filtering since Linux 4.9, OFD PID reporting corrected in Linux 4.14, and per-descriptor fields.
- util-linux, [lslocks(8)](https://man7.org/linux/man-pages/man8/lslocks.8.html) · output and limits of path and holder attribution in the upstream manual.

[Linux file seals and memfd evidence]({{ '/wiki/linux-file-seals-evidence/' | relative_url }}) shows how to test when an anonymous open object's contents and size became stable.
