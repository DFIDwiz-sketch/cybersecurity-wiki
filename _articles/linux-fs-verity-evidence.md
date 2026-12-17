---
title: "Linux fs-verity · Verify File Reads and Release Identity"
description: "Separate file read integrity, the kernel measurement and release trust. Compare fs-verity evidence with public Merkle digest test vectors."
category: blue-team
tags: [Linux, File Integrity, Cryptography, Supply Chain, Blue Team, DFIR]
level: Beginner
updated: "2026-12-05"
translation_url: /ko/wiki/linux-fs-verity-evidence/
---

The package install finished. Later, an application reports a read error, or it opens an artifact whose digest no longer matches the release manifest. First identify the exact file the process opened. Then separate an integrity failure during a read from a policy failure about which artifact was allowed.

[Previous · APT repository integrity]({{ '/wiki/apt-repository-integrity/' | relative_url }}) · [Next · Verify build provenance]({{ '/wiki/artifact-provenance-evidence/' | relative_url }})

## 1. What fs-verity verifies

**fs-verity** is a Linux filesystem feature for individual files. Once enabled on an eligible file, the kernel makes its contents read-only. When data is fetched for a read or memory mapping, the filesystem checks that it matches the integrity tree associated with that file. It can serve already verified data from cache. In ordinary use the kernel rejects inconsistent data. This helps detect corruption without hashing the entire file every time it is opened.

A **Merkle tree** groups hashes of file blocks into higher-level hashes until it has one root. The filesystem stores the tree so it can verify a block by following its path toward the root. The **descriptor** combines the root with properties including file length, block size, hash algorithm and salt. Hashing the descriptor produces the **fs-verity file digest**. The explicit length distinguishes some byte sequences that produce the same root after padding. The digest is not interchangeable with a plain `sha256sum` of the file, even when both use SHA-256.

Filesystem and kernel support are prerequisites. Upstream documents ext4 and f2fs from Linux 5.4, and btrfs from 5.15, with `CONFIG_FS_VERITY` required. Ext4 and f2fs have filesystem-feature prerequisites. Distribution configurations, backports and individual mount features can change what is usable. A new kernel version or the name `ext4` alone is insufficient evidence that a particular file can be measured.

| Evidence or control | Scope | What to establish separately |
| --- | --- | --- |
| Plain file SHA-256 | An entire sequence of bytes when measured. | The approved baseline, later reads, and pathname binding. |
| fs-verity flag and measurement | Kernel-reported protection and digest for one file object. | Whether the object is expected for the service, path, and release. |
| Signed release manifest or attestation | A statement about one or more digests under a signing and policy model. | Which signature/key was trusted, which digest format was signed, and which object the workload actually opened. |
| dm-verity | Integrity of a read-only block-device mapping against its trusted root hash. | Per-file policy and release identity where required. |

<figure>
  <img src="{{ '/assets/diagrams/linux-fs-verity-evidence.svg' | relative_url }}" width="354" height="280" alt="Block hashes form a Merkle root. The descriptor includes the root, file length and parameters. Compare the measured digest with a trusted release value separately from verification on reads.">
  <figcaption>A read can be verified against its tree while release membership still requires an independent check.</figcaption>
</figure>

## 2. Follow a normal release

**Fictional example.** A release team publishes a data artifact and signs a manifest identifying its service, release and expected fs-verity digest. The installer validates the manifest against approved trust material, computes or measures the artifact as appropriate, and enables fs-verity in an approved deployment workflow. It verifies that the installed protected object's measurement is the expected value before making it available to the service.

1. At service start, the loader policy identifies the intended artifact in the workload's mount namespace. It checks the protection and measured digest against the approved manifest. For a security decision, bind the check to the opened file, such as using the same file descriptor for measurement and consumption. Checking a pathname and opening it again leaves an interval for the pathname to resolve differently.
2. When a process reads a block, the kernel verifies it against the Merkle tree as needed. The kernel can reject bad data with `EIO` for reads or `SIGBUS` when accessing a memory mapping. A successful `measure` retrieves the digest and does not scan every data block for corruption.
3. A later release is a new object with its own expected digest. Deployment records and the expected path-to-release mapping establish whether the service began using that object. The digest alone does not show that a process loaded it.

## 3. Recognize what can go wrong

File integrity and release trust are independent decisions. Renaming, deleting or linking a verity file can still be permitted by surrounding directory and access policy. Metadata such as ownership, mode, timestamps and extended attributes can also change. A path can therefore point at a different file object after a deployment, restore, configuration error or unauthorized change. A plain copy usually preserves the bytes but does not preserve fs-verity protection. A different verity-protected file can also have internally consistent reads.

Trust must come from an independent approved expectation, such as a verified manifest that binds the digest to the intended artifact and version. An unsigned digest retrieved beside the suspect file offers no independent trust. The optional kernel built-in signature configuration verifies signatures attached to verity files under its own key policy. It still requires enforcement of which files must have verity and which artifact is allowed in a given role. If an older release still verifies under an approved key, enforce release or rollback policy separately. An analyst should not infer a publisher compromise from a single mismatch.

## 4. Collect and respond

| Observation | Corroborating evidence | First interpretation |
| --- | --- | --- |
| Expected verity file has the right digest | Manifest signature and policy verdict, exact file object, release record. | The measurement matches the identified approved artifact. It does not prove all bytes were read successfully or that the service consumed that file. |
| No verity measurement | Error, tool version, mount and namespace, kernel support and file state. | `ENODATA` can indicate the file is unprotected. `ENOTTY` or `EOPNOTSUPP` can mean the filesystem, feature or kernel does not support the request. |
| Different measurement | Algorithm, block size/salt when recomputing, trusted reference, file identity and upgrade or restores. | Could be a different object, wrong parameters, an approved version change, or an unexpected replacement. |
| `EIO` or `SIGBUS` during use | Application and kernel logs when available, I/O or storage errors, timestamps and affected process/file. | Investigate a failed verified read among other storage or mapping causes. Neither error alone identifies a verity mismatch or malicious tampering. |

Use the following read-only commands on an approved regular file. Replace the example path with one you are authorized to inspect. This Linux example uses util-linux `findmnt`, GNU `stat`, and the optional `fsverity` CLI. Use the workload's actual mount context. Capture each exit status and stderr as well as stdout. These are separate pathname lookups, so a live investigation with possible path changes should preserve descriptor-based or trusted collection evidence.

```bash
file=./approved-artifact.bin
findmnt -T "$file" -o TARGET,SOURCE,FSTYPE
stat -Lc 'device=%d inode=%i size=%s mode=%a uid=%u gid=%g' -- "$file"
fsverity measure "$file"
```

`fsverity measure` asks the kernel for the existing verity digest. `fsverity digest` computes the digest in userspace for bytes it can read, including an ordinary unprotected file. Use the intended hash parameters when comparing a computed result with an approved measurement. A computation alone does not prove that the kernel is enforcing verification on that file.

For detection, baseline declared protected paths and manifest versions per workload. Alert on missing required protection, an unexpected observed digest, or a cluster of related verified-read failures. Correlate with mount changes, package/deployment logs and device health. If the policy mismatch remains unexplained, preserve the file and its identity, relevant kernel and application records, and the manifest verification evidence. Contain use of the affected artifact through approved procedures, restore from trusted release material and recheck both artifact identity and read protection before declaring recovery.

## 5. Offline lab · Verify digest computation

Download <a href="{{ '/assets/labs/linux-fs-verity-evidence/check-verity-digest.py' | relative_url }}" download>check-verity-digest.py</a> and run it in a directory you control with Python 3.9 or later. The script uses the standard library, creates training bytes in memory, and implements the SHA-256/4096-byte-block subset with optional salt. It runs without an fs-verity filesystem or network access. The five reference results come from pinned upstream libfsverity test vectors. The three local controls compare related measurements.

```bash
python3 check-verity-digest.py
```

| Checks | Expected evidence |
| --- | --- |
| Empty file and one block | The empty case uses a zero root. A full block hashes directly to its root. Their descriptor digests match the corresponding upstream values. |
| 100,000 bytes and 1,000,000 bytes | The sample grows from one level of hash blocks to multiple levels. Both digests match upstream. |
| Salted 1,000,000-byte test | The result matches the upstream value for the same salt and parameters. |
| Length, content and hash-format controls | Appending a zero to a short string can preserve its padded root, but length changes the descriptor digest. A one-byte change also changes the digest. Plain SHA-256 has a different meaning and value for the sample. |

Expect `8 checks passed (5 upstream vectors, 3 local controls)`. If an edited script fails, compare the upstream input-byte pattern and last-block padding first. Then inspect hash-block grouping, little-endian descriptor fields, and salt padding. These checks passed on Python 3.12.16. A separate disposable file probe on the cloud Linux 6.18.64 build returned `EOPNOTSUPP` for kernel measurement and enabling, so live enforcement was not verified in this environment. The `fsverity` CLI examples were reviewed against documentation.

## 6. Questions and completion

1. **Does a valid measurement prove the process loaded the approved artifact?** Compare the measurement to the verified release manifest, then find evidence connecting the process to that exact object.
2. **Why can two roots match but two file digests differ?** With zero padding, certain short byte sequences can produce the same padded block. The descriptor preserves the original file length.
3. **Does an unchanged digest rule out a permission change?** No. fs-verity protects file contents. Collect mode, owner, authorization policy and relevant metadata independently.
4. **Does `EOPNOTSUPP` mean the file was altered?** It is an unsupported-operation result. Check kernel, filesystem and deployment configuration before assessing the artifact.

**Completion.** Reproduce all eight checks. Explain the difference between a plain digest, a verity measurement and an approved manifest. Write a short investigation note that identifies the file object, names the independent trust evidence and states what remains unknown about runtime use.

## Official references

Reviewed 2026-12-05. Consult the version matching the deployed kernel and filesystem.

- Linux upstream, current documentation at review. Filesystem support from Linux 5.4 onward, digest format, status codes, and authentication policy options. [fs-verity](https://docs.kernel.org/filesystems/fsverity.html) · [dm-verity](https://docs.kernel.org/admin-guide/device-mapper/verity.html)
- Debian Bookworm manual and upstream fsverity-utils. CLI measure/digest behavior and fixed reference data, with the vector source pinned to its June 2021 revision. [fsverity(1)](https://manpages.debian.org/bookworm/fsverity/fsverity.1.en.html) · [Upstream utility](https://github.com/ebiggers/fsverity-utils) · [libfsverity test vectors](https://github.com/ebiggers/fsverity-utils/blob/3b7ac7d54a75cc17a4272cf3b3346561f00af68d/programs/test_compute_digest.c)

[Linux file seals and memfd evidence]({{ '/wiki/linux-file-seals-evidence/' | relative_url }}) shows how to test when an anonymous open object's contents and size became stable.

## Compare filesystem integrity with runtime measurements

Follow [Linux IMA measurement evidence]({{ '/wiki/linux-ima-measurement-evidence/' | relative_url }}) to see how a runtime policy can log an object and how a verifier checks the measured sequence.
