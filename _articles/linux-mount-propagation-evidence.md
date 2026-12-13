---
title: "Linux Mount Propagation · Trace Direction in mountinfo"
description: "Use shared peer groups, master references and scoped mount snapshots to distinguish possible propagation from evidence of a mount change."
category: dfir
tags: [Linux, Mount Namespaces, Containers, Blue Team, DFIR]
level: Beginner
updated: "2026-12-14"
translation_url: /ko/wiki/linux-mount-propagation-evidence/
---

A new filesystem appears beneath a service's data directory. The service and host have different mount namespaces, but both can see it. Before assigning responsibility, check the mounts that contain the affected paths and determine which direction their mount events can travel. A relationship in a snapshot can explain how a change became visible. Establishing who initiated it requires time-aligned evidence.

Start with [Linux mount namespace evidence]({{ '/wiki/linux-mount-view-evidence/' | relative_url }}) for the meaning of the row fields and process root. Use [open file evidence]({{ '/wiki/linux-open-file-evidence/' | relative_url }}) when the investigation concerns a file descriptor rather than a mount event.

## 1. Understand the event and its direction

A **mount namespace** defines the mount tree a process sees. A **mount** attaches a filesystem or subtree to that tree. **Mount propagation** controls whether mounting or unmounting a child immediately beneath one mount is reflected beneath related mounts. File writes and permission checks are separate. Two views can expose the same files even when child mount events do not propagate.

Read the optional tags between the regular mount fields and the standalone `-` in `/proc/PID/mountinfo`. The **mount ID** identifies a mount while it exists. A **peer group ID** on `shared:N` identifies a group whose mounts exchange child events. `master:N` refers to an upstream peer group, rather than another row's mount ID.

| Observed tag or combination | Meaning and possible direction |
| --- | --- |
| `shared:31` in two relevant parent rows | They are peers in group 31. Child mount events can flow between them. Confirm the same kernel and time context. |
| `master:31` on a receiver | The mount is a slave of group 31. It receives from that group. This relationship does not send events back to group 31. |
| `shared:45 master:31` | The mount receives from group 31 and shares events with its peers in group 45. Downstream relationships must be checked separately. |
| `master:31 propagate_from:55` | The immediate master remains group 31. The extra tag describes the closest dominant peer group relative to the process root. Preserve it as a visibility clue. |
| No recognized propagation tags | Linux reports private mounts without these tags. Preserve unfamiliar optional tags and check version or tooling before classifying unfamiliar data. |
| `unbindable` | Like a private mount for propagation, with the additional restriction that it cannot be bind-mounted. |

A process's root can hide mount rows, including a reported parent ID. Missing peers or parents in one view leave the topology incomplete. Peer groups and mount IDs can be recycled. Compare time-aligned snapshots from the same boot and actual namespace context. Never join unrelated hosts by a numeric group ID.

<figure>
  <img src="{{ '/assets/diagrams/linux-mount-propagation-evidence-en.svg' | relative_url }}" alt="Two group 31 mounts are peers and exchange child mount events. A group 45 mount receives from group 31 through master 31 and shares with its own peers. The receiver does not send back through the master link." width="640" height="420">
  <figcaption>Arrows point in the direction child mount events can travel. This is a topology diagram, so it cannot identify the actor or event time.</figcaption>
</figure>

## 2. Follow a normal observation

These rows are fictional and represent two approved snapshots from one boot. Their parent trees and paths have already been identified. The optional tags appear before `-`.

~~~text
401 88 0:54 / /srv/data rw shared:31 - tmpfs tmpfs rw
612 99 0:54 / /app/data rw master:31 - tmpfs tmpfs rw
~~~

At 09:10 UTC the host view contains mount `401` at `/srv/data` and the service view contains `612` at `/app/data`. At 09:11 UTC an approved maintenance record reports a host operation that mounted a child at `/srv/data/import`. The next pair of snapshots shows a new child mount with parent `401` in the host view and a corresponding child with parent `612` in the service view. The `shared:31 → master:31` relationship supports host-to-service propagation. The approved operation and the before-and-after evidence support the origin statement. A matching path or source string alone would not.

| Compare | Evidence to support it | Limit |
| --- | --- | --- |
| Same files visible in both views | Filesystem identity, root within the filesystem and an authorized object lookup | Different local paths and mount IDs can still map to the same object. This does not establish propagation direction. |
| Child mount now present | New row, containing parent ID, source and observation time in each view | A later snapshot alone does not identify the initiator. |
| Mount event could flow between parents | Peer or master links for the actual containing mounts | A more deeply nested mount may form its own boundary. Pick the immediate containing mount for the affected path. |
| Workload configuration requests a propagation mode | Versioned workload and runtime configuration | The effective kernel topology can differ. Use the live rows for the observed view. |

In Kubernetes the docs describe `None`, `HostToContainer` and `Bidirectional` as generally corresponding to Linux recursive private, recursive slave and recursive shared modes, respectively. The documentation notes a CRI exception for `None` when private propagation is not applicable. It also distinguishes ordinary read-only mounts from recursively read-only ones. Read-only status, recursive propagation and the actual subordinate mounts answer different questions. Record the runtime and effective mount facts for the workload being investigated.

## 3. Collect, detect and respond

1. **Bound the snapshots.** Record host, boot ID, process identity and start time, mount namespace handle, process root and UTC collection time. Preserve raw `mountinfo` for both approved views as close in time as possible. If the process restarts or exits, record the failed read. A recycled PID can otherwise attach new evidence to the wrong process.
2. **Find the containing mounts.** Decode escaped path fields with tooling that understands `mountinfo`. Resolve the relevant target and its parent in each view. Stacked mounts or paths with separate filesystem roots need more than a text suffix match. Preserve the options on each actual mount if read-only state matters. If a parent row is hidden by the process root, record the gap.
3. **Compare direction and chronology.** Build edges from shared group to receiver using `master:N`; a mount with another `shared:N` also links its own peers. Do not substitute `propagate_from` for the immediate master. Compare with the last known-good snapshots, mount or unmount telemetry if collected, runtime configuration changes, orchestrator audit records and maintenance history. Keep the original events and timestamps because a current graph need not match the pre-change graph.
4. **Scope unexpected visibility.** Broad propagation can increase how far a configuration error or unauthorized mount is visible. A new child mount in several sensitive views merits review of actor, source device or filesystem, workload identity and approved change history. Also check legitimate removable media or network-volume actions and independent mounts. Preserve the affected views before recovery and have the service owner verify the expected post-change state. Containment should target the confirmed operational cause and affected surfaces, with sensitive file access examined separately.

For an authorized read-only check on Linux, the observer can gather only its own mount display and namespace handle. The commands require procfs and ordinary read access to those files. Use the selected process's namespace and identity when investigating a service. A procfs denial or a process root limiting visibility can leave evidence missing.

~~~sh
readlink /proc/self/ns/mnt
cat /proc/self/mountinfo
~~~

Here, each command's `self` refers to that command's process. The two normally inherit the shell's mount namespace when invoked directly. Do not assume this holds for a wrapper that enters another namespace.

## 4. Offline defense validation

Download the [Python lab file]({{ '/assets/downloads/linux-mount-propagation-lab.py' | relative_url }}) and run it with Python 3.10 or later in a directory you control. It parses embedded synthetic rows and reports whether each pair shows a direct link, no direct link or insufficient evidence. It does not change mounts or namespaces.

~~~sh
python3 linux-mount-propagation-lab.py
~~~

Expect `11/11 cases passed`. Cases cover peers, downstream direction, reverse direction, a mount that is shared and slave, isolated mounts, a dominant-group hint, unknown optional fields, incomparable snapshots and a missing parent row. Check the output against your prediction. If an edited fixture fails, confirm the standalone `-`, the parent row selected in each view and the exact shared or master ID. The parser receives one preselected parent row per view and leaves stacked paths, recursive paths and multi-hop inference outside the model.

The optional `--self` mode counts parsed rows and propagation tags from `/proc/self/mountinfo`. It reads the Python process's own view and prints no paths. The synthetic cases and this read-only procfs parser mode were executed in Linux. Kernel propagation behavior and Kubernetes modes were reviewed against the official documentation. No live mount propagation experiment was performed.

## 5. Review and completion

1. **Host is `shared:31` and service is `master:31`. Which direction is established by the topology?** Group 31 can send child events to the service mount. The master link does not provide a path back to group 31.
2. **Both views display the same path and device number. Did a mount propagate?** You still need the actual parents, their relationships and the before-and-after observations. Similar strings can occur in independent mount operations.
3. **What does `propagate_from` tell you?** It gives a dominant-group clue relative to the process root. Read `master` for the immediate master and preserve incomplete visibility as such.
4. **If a new mount appears in both views, who initiated it?** The observations show presence and possible reach. Correlate operation telemetry or approved records in time before naming the initiating actor.

Complete the chapter by labeling the propagation direction for both parent rows, reproducing eleven fixtures, and recording one investigation conclusion that separates the possible route from the observed event and its provenance.

## Official references

Reviewed 2026-12-14. Linux man-pages 6.19 documents mount namespace behavior and `mountinfo` fields. `propagate_from` is documented since Linux 2.6.26. The kernel guide and Kubernetes volume documentation describe propagation behavior and runtime-dependent conditions. Check the deployed kernel, runtime and workload configuration for a concrete system.

- Propagation types, group IDs and visibility. [Linux mount_namespaces(7)](https://man7.org/linux/man-pages/man7/mount_namespaces.7.html) · [Linux kernel shared subtree guide](https://docs.kernel.org/filesystems/sharedsubtree.html)
- Mount rows, field separator, reused IDs and invisible parents. [Linux proc_pid_mountinfo(5)](https://man7.org/linux/man-pages/man5/proc_pid_mountinfo.5.html)
- Containers, propagation and recursive read-only mounts. [Kubernetes volume documentation](https://kubernetes.io/docs/concepts/storage/volumes/#mount-propagation)

Next, use [Linux open file evidence]({{ '/wiki/linux-open-file-evidence/' | relative_url }}) to follow a reference across rename and unlink.
