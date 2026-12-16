---
title: "Linux Extended Attributes · Verify What Copy and Restore Preserve"
description: "Use inode IDs, content hashes and xattr inventories to investigate metadata loss, with ten disposable GNU cp and tar checks."
category: dfir
tags: [Linux, File Systems, Extended Attributes, Backup, Blue Team, DFIR]
level: Beginner
updated: "2026-12-17"
translation_url: /ko/wiki/linux-xattr-copy-evidence/
---

A file restored from backup has the expected SHA-256, but the review label used by an application has disappeared. The content hash answers a question about the file's bytes. To find out what happened to the label, compare the filesystem metadata at the source, in the archive and after restore. If you are new to path and inode identity, start with [Linux file timestamps and inodes]({{ '/wiki/linux-inode-timestamp-evidence/' | relative_url }}).

## 1. Know which evidence belongs to the file

A **pathname** leads to a filesystem object. The **inode** represents that object within its filesystem. Its metadata describes things such as ownership, permissions and timestamps. An **extended attribute**, or **xattr**, associates a name and a byte value with that object. Xattr names have a namespace and a key, for example `user.wiki_review`. A value can be empty, which differs from having no attribute with that name. Size limits and supported namespaces vary with the filesystem and mount.

| Evidence | What it describes | How you use it |
| --- | --- | --- |
| Path, device and inode | The object currently found at that path. | Use device and inode together to compare a live sample. Record the mount and time as well. Inode numbers can be reused. |
| SHA-256 of the file bytes | The contents read from the file. | Compare copies and restores for byte integrity. |
| Xattr inventory | Names, visibility and values at acquisition time. | Compare inventory and collection results separately from the data hash. |
| Mode, owner, ACL and security label | Different inputs an application or the kernel may use. | Use the appropriate reader for each input, and collect the process and mount context when diagnosing an access decision. |

Common namespaces include `user.*` for application data, `system.*` for kernel-managed information such as a supported POSIX-style ACL, `security.*` for controls such as SELinux labels or file capabilities, and `trusted.*` for privileged use. Visibility and write rules depend on the namespace, policy and filesystem. Treat a `user.*` label as application data and identify who can write it before using it as evidence of approval. For the meaning of ACLs, see [Linux file permission evidence]({{ '/wiki/linux-file-permissions-evidence/' | relative_url }}).

<figure>
  <img src="{{ '/assets/diagrams/linux-xattr-copy-evidence-en.svg' | relative_url }}" alt="One file has both data and an extended attribute. A hard link or same-filesystem rename keeps the object. A copy or restore creates a new object, where the attribute must be checked separately." width="360" height="330">
  <figcaption>Compare the source and destination data and metadata after an operation that creates a new object.</figcaption>
</figure>

## 2. Follow a normal backup and restore

Consider a **fictional** report whose bytes and `user.wiki_review` value are both part of the agreed backup scope.

1. Acquire the source bytes and the expected xattr names and values or permitted value digests. Record the object identity, mount, collector and collection time.
2. A hard link names the same object, so the two names see the same xattr. A rename within the same filesystem preserves the object being renamed. A move across filesystems may be implemented as copy and removal and needs its own verification.
3. A plain copy to a new file restores the bytes in the demonstrated GNU cp workflow. Explicit `--preserve=xattr` requests xattr preservation. A destination can still reject attributes or represent them differently.
4. GNU tar can store xattrs when creating an archive with `--xattrs` and can restore them when extraction is also configured to do so. Check the selected namespace and key, as well as tool versions, destination permissions and filesystem support.
5. Read the newly restored object. Compare its byte hash and xattr inventory with the source. Test downstream behavior separately if a business process consumes those attributes.

The lab uses newly created destinations. Reusing an existing destination adds another possible source of attribute values. For another example of verifying restoration separately from capture, see [backup and restore evidence]({{ '/wiki/backup-restore-evidence/' | relative_url }}).

## 3. Interpret missing or changed metadata

An application can lose a review marker during export, backup migration or restore. A marker can also be altered independently of data bytes by someone with write rights. Either action can leave the file's SHA-256 unchanged. If the marker drives a workflow, use the application's authoritative approval record or a verifiable signature over the relevant data and metadata. Confirm who had write access and which copy is being examined before treating a difference as tampering.

Default `getfattr -d` reports the `user.*` namespace. A collector can miss other namespaces because of the filter, caller privileges, mount support or acquisition policy. A direct `getxattr(2)` call can report `ENODATA` for a nonexistent attribute or one to which the caller has no access. Record permission and support failures separately from a successful scoped inventory. Application-defined labels, ACLs and security labels have different meanings and collection requirements.

In a **synthetic** timeline, a source inventory at 02:10 UTC records the review label. A backup manifest at 02:15 UTC records the file hash. At 03:05 UTC a restore has that hash, but the label is absent in a successful inventory of the restored file. This identifies a discrepancy between two recorded states. To locate the cause, check the exact backup invocation, archive contents, extraction settings and destination support. A later ctime reflects inode status change and provides no direct attribution to a person or syscall. To investigate an unexpected change, correlate object identity and time with [Linux Audit file evidence]({{ '/wiki/linux-audit-file-evidence/' | relative_url }}) where rules and collection coverage already allow it.

## 4. Acquire and compare on an authorised system

On a controlled Linux snapshot, use GNU stat and the Linux attr package for a first look at a confirmed regular file. Replace `report.txt` with a path within scope. The first two commands report the named object without following a final symlink. Record the command, UTC time, version, exit status, stderr and acquisition identity. Hex output can still contain sensitive values. Restrict raw collection accordingly.

~~~sh
stat -c 'dev=%d ino=%i links=%h mode=%a ctime=%z' -- report.txt
getfattr -h -d -m - -e hex -- report.txt
sha256sum -- report.txt
~~~

The hash command follows a symlink, so use it on the confirmed regular file in the frozen snapshot. In a live path that may change between calls, prefer a controlled acquisition of a stable object and record what may have changed. Record the relevant mount namespace or snapshot ID. Inventory ACLs with `getfacl` and security labels with the tools for the actual policy when those fields are in scope.

| Finding | Next check | Response if confirmed |
| --- | --- | --- |
| Bytes match and expected marker is absent only on restored files | Reproduce with the backup version, archive options and destination filesystem in a test restore. | Correct the capture or restore profile. Revalidate expected attributes and downstream behavior. |
| Marker changes on the same object with matching bytes | Correlate with approved writes, application events and available kernel audit coverage. | Preserve the before/after records. Review write permissions and decisions that depended on the marker. |
| Attribute probe fails or only one namespace was collected | Check privileges, filesystem, filters and the collection error. | Mark the field unverified and acquire it through an approved method. |

For monitoring, compare metadata for a defined set of sensitive files against a baseline with tool version, timestamp, namespace coverage and an authorised change record. Alert on an unexpected change to a selected attribute, retaining object identity and collector status. An alert based only on an empty field can confuse a collection failure with a real removal.

## 5. Run the disposable local lab

[Download the Python lab]({{ '/assets/labs/linux-xattr-copy-evidence.py' | relative_url }}). Use an authorised Linux environment with Python 3.8+, GNU cp, GNU tar and a temporary filesystem location that supports `user.*` xattrs and hard links. The script uses a fresh temporary directory, touches only its own synthetic files and extracts only archives it creates. It uses no elevated privileges. If the default temporary location lacks support, set `TMPDIR` to an approved writable directory with those features.

~~~sh
python3 linux-xattr-copy-evidence.py
~~~

| Checks | Expected observations |
| --- | --- |
| 1–4 · Fresh file, write, hard link, rename | The fresh file has no marker. The write adds it, and the last two paths see it on the same inode. |
| 5–6 · GNU cp | Plain copy omits the marker. The explicit preservation copy retains it on a different inode. |
| 7–9 · GNU tar | Extraction cannot recover an attribute omitted at archive creation. A tagged archive's extraction also needs `--xattrs` in this workflow. Enabling it at both stages restores the marker. |
| 10 · Remove through the alias | The renamed path also loses the marker because the alias names the same object. |

All ten checks also compare the data SHA-256. They were executed with Python 3.12.16, GNU coreutils 9.7 and GNU tar 1.35 on Linux 6.18.64 tmpfs. On failure, record the step and exact error. An unsupported operation points to the filesystem or mount. A permission error calls for checking ownership and the approved laboratory path. For a tar mismatch, confirm the GNU implementation and settings at both stages. ACLs, SELinux labels, file capabilities and production backup products are discussed as evidence context. Their preservation was outside this lab.

## 6. Check your reasoning

1. **Two files have identical byte hashes. Can their visible attributes differ?** Yes. Hashing the file bytes does not include xattr names and values. Acquire and compare both.
2. **The marker disappears from both names after removal through a hard link. Why?** The names refer to the same inode, so they share the attribute state. A new copied file is a separate object.
3. **Extraction used the correct flag. Why could the restored marker still be missing?** The archive may never have stored it, the selected name may be filtered, or the destination may not support the write.
4. **A successful default listing returned no attributes. What can you claim?** State the scope and caller of the listing. Check other required namespaces with an appropriate approved collector before claiming completeness.

Complete the chapter by recording the ten outcomes and writing a three-line evidence note that identifies the object, the byte-hash comparison and the metadata observation or collection limit.

## Official and upstream references

Reviewed 2026-12-17.

- [Linux man-pages xattr(7)](https://man7.org/linux/man-pages/man7/xattr.7.html) and [getxattr(2)](https://man7.org/linux/man-pages/man2/getxattr.2.html) · Linux interface documentation. Namespaces, return values and error limits.
- [Linux attr getfattr(1)](https://man7.org/linux/man-pages/man1/getfattr.1.html) · Listing scope, name matching, encoding and symlink behavior.
- [GNU cp(1)](https://man7.org/linux/man-pages/man1/cp.1.html) · GNU Coreutils manual page, preservation options. The lab records the separately executed version.
- [GNU tar manual, Extended File Attributes](https://www.gnu.org/software/tar/manual/tar.pdf#page=82) · GNU tar 1.35 manual, archive and extraction settings.
- [Linux kernel ext4 extended attribute documentation](https://docs.kernel.org/filesystems/ext4/attributes.html) · ext4 storage layout reference, separate from the tmpfs execution above.
