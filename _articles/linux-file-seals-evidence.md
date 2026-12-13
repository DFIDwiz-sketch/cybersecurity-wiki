---
title: "Linux File Seals · Verify What Can Still Change on a memfd"
description: "Interpret inode-level seals, distinguish existing writable mappings from new writes, and establish when an anonymous file's bytes and size became stable."
category: dfir
tags: [Linux, File Integrity, DFIR, Blue Team]
level: Beginner
updated: "2026-12-14"
translation_url: /ko/wiki/linux-file-seals-evidence/
---

A collector receives a file descriptor for a memory-backed report. The producer says the file is sealed. Before recording a digest as evidence of what was handed over, ask which changes the kernel prevents. A seal can block future write access while an existing shared mapping can still change the report. The distinction matters for reliable IPC (communication between processes) and for incident evidence collected from a running system.

On Linux, `memfd_create()` creates an anonymous, RAM-backed file and returns a file descriptor (FD), a process-local handle to an open file. A seal is enforced on the file's **inode**, the kernel object underlying the open handles. Duplicated or passed FDs to that inode see the same seal bits. A seal cannot be removed after it is set. The label shown for a memfd helps people inspect it, but it is not a unique ID, an authenticated producer identity, or an execution record. The `(deleted)` suffix can be normal for an anonymous memfd.

## Read the mask by operation

| Seal | Kernel restriction | Remaining question |
| --- | --- | --- |
| `F_SEAL_SEAL` | Rejects subsequent attempts to add seals. | Which data and size seals had already been applied? |
| `F_SEAL_SHRINK` | Prevents reducing the file size. | Can the contents change or the file grow? |
| `F_SEAL_GROW` | Prevents increasing the file size. | Can existing bytes change or the file shrink? |
| `F_SEAL_WRITE` | Prevents ordinary writes to the file and new writable shared mappings. Adding it while a writable shared mapping exists can fail with `EBUSY`. | Check size seals too. Private copy-on-write changes do not modify the underlying file. |
| `F_SEAL_FUTURE_WRITE` | Blocks ordinary writes and new writable shared mappings after it is set. | A writable shared mapping created earlier can still modify the underlying bytes. |

Use `fcntl(fd, F_GET_SEALS)` on a descriptor for the object to read the mask. A zero result on a supported object means no seals; a syscall error is a separate outcome. `F_ADD_SEALS` needs a writable descriptor and a sealing-capable object. A memfd made without `MFD_ALLOW_SEALING` starts with `F_SEAL_SEAL`, which prevents adding more seals but does not itself make the data immutable. The list here focuses on data and size. Modern kernels have separate execution-related behavior and policy, including `F_SEAL_EXEC`. These seal bits do not establish whether execution occurred.

<figure>
  <img src="{{ '/assets/diagrams/linux-file-seals-en.svg' | relative_url }}" width="640" height="420" alt="A producer writes a memory-backed report. Future-write sealing blocks new writes but an old writable shared mapping can still change it. After releasing that mapping, write, grow and shrink seals stabilize the same inode for the receiver's checks.">
  <figcaption>Confirm the seal set after the producer completes the handoff. The future-write seal is useful for live shared data, where an earlier writer is expected to remain.</figcaption>
</figure>

## Follow a reporting handoff

Suppose a service prepares four bytes, `ABCD`, and maps them writable and shared. It applies `F_SEAL_FUTURE_WRITE` before the receiver starts reading. A normal `pwrite()` and a new writable shared `mmap()` now fail with `EPERM`. The producer can still use the old mapping to update the first byte to `Z`, and a reader can observe `ZBCD`. Adding `F_SEAL_WRITE` in this state fails with `EBUSY` in the lab.

For a finished report, the producer first releases its writable shared mappings, applies `F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK`, and checks the result before handoff. The receiver confirms the mask on its own FD for the same object before taking size and digest. Those checks establish stability for the kernel-controlled file operations in scope. Document who supplied the FD, when the measurement was made and what the expected content was. Seals do not sign the report or attest how its bytes were produced.

File seals are different from [advisory file locks]({{ '/wiki/linux-file-lock-evidence/' | relative_url }}), which coordinate participants, and [fs-verity]({{ '/wiki/linux-fs-verity-evidence/' | relative_url }}), which verifies file data on reads against a Merkle tree on supported filesystems. For a long-lived artifact, provenance and a trusted digest or signature remain separate parts of evidence.

## Collect and interpret defensive evidence

1. **Identify the live object.** Record host, boot context, process ID and start time, descriptor number, capture time, and device/inode information obtained from the same open object where possible. A process can close and reuse a descriptor number. A repeated memfd label does not imply the same object. Keep container and namespace context when it affects interpretation. Use only authorized acquisition methods that can access the live FD.
2. **Read the mask before claiming stability.** Record the raw mask and decoded bits, including unsupported or unknown bits without guessing. Preserve the operation's return value and errno. If you only have path text or a process snapshot, mark the seal state unobserved. If acquisition policy or permissions prevent access, do not change protections to force access. For a stable digest here, check write, grow and shrink seals before reading the same object. If changes remain possible, label the extraction as a point-in-time attempt rather than a proven stable handoff.
3. **Check mapping and operation evidence.** Authorized `/proc/<pid>/maps` evidence can show a writable shared mapping at an observation point. One process's map does not enumerate every prior mapping or every process holding the object. Distinguish byte writes, resize attempts and seal additions. `EPERM` alone does not prove which seal or security policy caused the failure. Capture effective runtime configuration and locate corroborating evidence before attributing an operation to a process.
4. **Investigate a misleading handoff.** A producer could falsely claim a final report was immutable even though existing mappings could still change it. Baseline expected emitters and object ownership. If the object remains mutable, preserve the consumer's observations, compare trusted source records and ask the service owner to confirm the handoff sequence. A memfd name, an absent seal or a `(deleted)` label does not prove compromise. [Linux open-file evidence]({{ '/wiki/linux-open-file-evidence/' | relative_url }}) explains why path labels and open object identity can differ.

## Run the Linux exercise

On a self-owned or explicitly approved Linux environment, download [the C lab]({{ '/assets/labs/linux-file-seals-evidence.c' | relative_url }}). Use Linux 5.1 or newer for `F_SEAL_FUTURE_WRITE` and a C compiler with libc headers exposing the Linux seal constants. Compile in a writable directory. The lab writes only synthetic bytes to anonymous non-persistent file objects. It does not inspect another process, require root or map executable memory.

```bash
cc -std=c11 -Wall -Wextra -Werror linux-file-seals-evidence.c -o linux-file-seals-lab
./linux-file-seals-lab
```

Expect eight `PASS` lines and `8 kernel checks passed.` The checks cover the default seal, the old writable mapping, new write and mapping rejection, the busy write-seal attempt, final byte and size restrictions, and the mask shared by duplicated FDs. Executed on Linux 6.18.64 in the build environment. Implementation behaviour outside the exercise is based on the linked Linux documentation.

If compilation cannot find `F_SEAL_FUTURE_WRITE`, check the development headers rather than guessing a numeric constant. If `memfd_create()` or a seal operation fails earlier than expected, record the kernel version and exact errno and verify the runtime supports sealing. Keep sandbox rules and execution policies in place. If the lab reports an unexpected state, check that operations address the same inode and that a shared mapping is still live at the busy check.

## Check your understanding

1. **Does `F_SEAL_SEAL` alone protect the report's bytes?** It prevents further seal additions. The data can remain writable.
2. **A new write fails after applying `F_SEAL_FUTURE_WRITE`. Can an earlier writable shared mapping change the report?** Yes. The existing mapping is outside the new-write restriction.
3. **Does a locked-down mask authenticate the source of the report?** It describes kernel constraints on the object. Verify provenance separately.
4. **Do two processes with the same descriptor number or memfd label necessarily share an inode?** No. Compare process context and the live object identity, or verify a known descriptor transfer.

Finish when you can reproduce the eight checks and write a finding that specifies the observed inode, mask, measurement time and any remaining uncertainty.

## Official references

Reviewed 2026-12-14. Sources cover the current Linux userspace API and the future-write seal introduced in Linux 5.1.

- Anonymous file descriptors and sealing. [Linux man-pages memfd_create(2)](https://man7.org/linux/man-pages/man2/memfd_create.2.html)
- Inode-level seal operations, types and errors. [Linux man-pages F_ADD_SEALS(2const)](https://man7.org/linux/man-pages/man2/F_ADD_SEALS.2const.html)
- Separate file read verification. [Linux kernel fs-verity documentation](https://docs.kernel.org/filesystems/fsverity.html)
