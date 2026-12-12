---
title: "OverlayFS and OCI Layers · Why a File Disappears"
description: "Separate a container's merged path, writable layer and OCI image history. Examine whiteouts and opaque directories with ten offline tar checks."
category: dfir
tags: [Linux, Containers, OverlayFS, OCI, Supply Chain, DFIR, Blue Team]
level: Beginner
updated: "2026-12-13"
translation_url: /ko/wiki/overlayfs-layer-evidence/
---

A debug file is absent inside a running container. It might still be present in the image stored in the registry. It might also have been added or hidden after the container started. To distinguish these cases, identify three things: the mount seen by the process, the runtime's writable layer, and the ordered layers of the original image.

[Previous · Linux mount namespace evidence]({{ '/wiki/linux-mount-view-evidence/' | relative_url }}) · [Related · Kubernetes image digest evidence]({{ '/wiki/kubernetes-image-digest-evidence/' | relative_url }}) · [Next · Linux open file evidence]({{ '/wiki/linux-open-file-evidence/' | relative_url }})

## 1. Learn the three views

**OverlayFS** is a Linux filesystem that presents a **merged view** built from upper and lower directory trees. In a common container layout, the image provides lower content, the container has a writable **upper directory**, and the **work directory** supports filesystem internals. A **mount namespace** determines which mounts a process sees. A bind mount or volume on top of the merged path can change what that process sees again. Verify the actual runtime and snapshotter before assuming it uses OverlayFS.

| Representation | What to look for | What it can establish |
| --- | --- | --- |
| OCI image layer archive | Ordered layer references, names such as `app/.wh.debug.txt` and `var/state/.wh..wh..opq` | How an image's tar changesets alter the cumulative image view. Earlier blobs can still contain original bytes |
| Native OverlayFS upper or lower tree | File or directory entries, whiteout markers and extended attributes under the active mount options | What an applicable backing layer supplies, hides or marks opaque |
| Live merged path in the target process's filesystem | Path, mount namespace, timestamps and observable file bytes | What a fresh lookup can see there at the observation time |
| Already-open file descriptor | The object referenced by a particular process and descriptor | An earlier open may refer to a different object even if a new lookup uses the same path |

<figure>
  <img src="{{ '/assets/diagrams/overlayfs-layer-en.svg' | relative_url }}" alt="Ordered OCI archives describe image changes. Linux OverlayFS combines runtime upper and lower entries. The process can see an additional mount covering the merged path.">
  <figcaption>Check the image history, what the runtime uses, and the mount actually seen by the process. <a href="{{ '/assets/diagrams/overlayfs-layer-en.svg' | relative_url }}">Open the full-size diagram</a>.</figcaption>
</figure>

## 2. Follow a normal image update and runtime write

In this fictional example, the base image contains `app/default.ini` and `app/debug.txt`. A later OCI layer supplies a replacement `app/default.ini` and `app/.wh.debug.txt`. An OCI **whiteout** tells the layer application to hide a named entry from earlier layers. The merged image exposes the replacement configuration, with no debug file at that path. The earlier image blob can still contain the debug bytes.

Assume the verified runtime then uses OverlayFS. A write to a lower-only file requiring write access normally causes **copy-up**, which creates an applicable upper object and makes subsequent access use it. Copy-up can be caused by access mode or a metadata operation even if the file contents end up unchanged. With `metacopy` enabled, some metadata-only changes initially copy metadata without copying file contents. A later write can copy up the data. A file in upper storage is therefore not enough to infer a content change or a particular writer. If a volume mounts over `app`, look at the volume separately from the image and writable layer.

## 3. Read markers in their own format

| Marker | Context | Interpretation |
| --- | --- | --- |
| `.wh.debug.txt` | OCI tar changeset | Hide the sibling `debug.txt` from earlier layers, without masking a replacement supplied by the same layer |
| `.wh..wh..opq` | OCI tar changeset | Hide earlier contents under the marker's parent directory. Entries in the same layer stay visible, regardless of the marker's archive ordering. |
| Character device 0:0 or supported zero-size file with a whiteout xattr | Native OverlayFS representation | Hide a matching lower name. The marker itself is hidden from the merged lookup. |
| Directory marked `overlay.opaque=y` in the applicable xattr namespace | Native OverlayFS representation | Suppress the corresponding lower directory's contents. The value `x` has a different purpose in the Linux documentation and does not by itself mean directory opacity. |

Linux commonly uses the `trusted.overlay.*` extended attribute namespace. A mount with `userxattr` uses `user.overlay.*` instead. Inspect the installed kernel documentation, mount options and collection permissions. An extended attribute is filesystem metadata and some collections will not preserve it. A native upper tree does not need to contain literal OCI `.wh.*` names. In an archive, a whiteout tells the consumer how to apply a layer. Flattening an image or listing the merged filesystem will hide the deletion marker and can lose the relationship to older bytes.

## 4. Investigate and respond

A build can place a sensitive file in an early layer and hide it in a later layer. If the earlier blob is retrievable, the bytes can still be recoverable. A runtime change can also hide or replace an expected file without changing the image's digest. Both effects occur in routine operations as well. Check build history, workload configuration, file-operation telemetry and approved changes before treating a whiteout or upper file as an intrusion indicator.

1. **Bind the observation to the workload.** Identify the container instance, resolved image manifest digest and target process or mount namespace. Record the UTC observation time and collection vantage point. With appropriate permissions, `/proc/<pid>/mountinfo` shows the relevant process mount namespace. Make sure the process identity still matches your investigation. `findmnt -T . -no TARGET,FSTYPE` identifies the filesystem for the collector's current directory, which may be a different view. In the cloud exercise this read-only command returned `/tmp tmpfs` in the exercise directory, illustrating that the exercise files were not on a test OverlayFS mount.
2. **Collect relevant views.** Preserve image layer descriptors in manifest order and the relevant original blobs and hashes. For the runtime view, use supported collection for the actual snapshotter and mount context. Preserve representation metadata, including xattrs and device numbers where applicable. Gather the exact accessible file bytes independently from any metadata classification, when authorised. Avoid changing backing directories while they are part of an active mount.
3. **Compare within scope.** Compare the image reconstructed from the resolved digest to the merged runtime path and any volume covering it. Verify whether a writable layer entry, image marker, mount shadowing or old FD explains the difference. Device and inode identity can appear differently across overlay contexts. Record both the collection vantage point and content hashes as appropriate.
4. **Contain confirmed exposure.** If sensitive bytes existed in a distributed layer, coordinate revocation or rotation with the owner, check access to affected image digests and rebuild without placing secret material in layers. A whiteout alone does not revoke a credential or purge earlier blobs. Preserve build and runtime evidence if an unexpected change is independently corroborated.

## 5. Offline layer exercise

Use the [Python lab file]({{ '/assets/labs/review-overlay-layers.py' | relative_url }}){: download="review-overlay-layers.py" } with Python 3.10+ on a host or sandbox you own. It creates two small in-memory tar archives and reads only those generated entries. It does not fetch an image, extract an archive to disk, create devices or mount a filesystem. The exercise covers selected OCI whiteout rules for generated regular-file entries. It does not implement general OCI unpacking, native OverlayFS copy-up or xattr handling.

```bash
python3 review-overlay-layers.py
```

The cloud run on Python 3.12.16 returned `10/10 fictional layer checks matched.` Check that the base debug bytes remain, the debug path and a whole earlier subtree are hidden, the regular configuration is replaced, and same-layer additions survive both kinds of whiteout. For a negative control, in a copy rename the fixture marker `var/state/.wh..wh..opq` to `var/state/not-an-opaque-marker`. Keep the expectations unchanged. Two earlier nested or direct files should become visible, causing their checks to fail with exit status 1. Restore the original to get all ten checks. If a real image result differs, confirm platform and manifest digest, layer order, and whether you inspected an OCI archive, native backing directory or a merged runtime view.

## 6. Check your understanding

1. **A path is absent in the merged image. Are its original bytes gone?** Earlier blobs may retain them. Confirm the applicable layer history or an independent absence test at the storage boundary.
2. **A file now exists in the runtime upper tree. Did its content change?** Copy-up can happen on a metadata operation or a write-capable open. Compare the bytes and corroborate the event.
3. **An opaque archive marker appears after a new file in the same directory. Is the new file hidden?** No. The opaque marker suppresses earlier layers' contents. The same layer's additions remain.
4. **A digest matches the image deployment record, but a process reads different bytes. What next?** Verify its mount namespace, the volume or bind mount, writable layer and any already-open descriptor before assigning a cause.

**Completion criterion.** Pass all ten fixtures, reproduce the opaque-marker failure, and explain which evidence could distinguish hidden image bytes from runtime replacement.

## Official references

Reviewed 2026-12-13. OCI archive examples follow Image Specification v1.1.1. Native kernel behaviour uses the upstream Linux OverlayFS and procfs documentation available on the review date. Kernel mount behaviour was reviewed in documentation. Execution tested generated tar changesets and a read-only filesystem type check on Linux 6.18.64.

- [OCI Image Specification v1.1.1 · layers and whiteouts](https://github.com/opencontainers/image-spec/blob/v1.1.1/layer.md)
- [Linux kernel · OverlayFS, copy-up, whiteouts and opaque directories](https://docs.kernel.org/filesystems/overlayfs.html)
- [Linux man-pages · proc_pid_mountinfo](https://man7.org/linux/man-pages/man5/proc_pid_mountinfo.5.html)
- [util-linux manual · findmnt](https://man7.org/linux/man-pages/man8/findmnt.8.html)
