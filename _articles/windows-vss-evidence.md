---
title: "Windows VSS Evidence · From Shadow Copy to Recovery"
description: "Separate snapshot creation, writer consistency, repository retention and service recovery, then test ten evidence controls offline."
category: dfir
tags: [Windows, VSS, Backup, Incident Response, Blue Team, DFIR]
level: Beginner
updated: "2026-12-13"
translation_url: /ko/wiki/windows-vss-evidence/
---

The backup console shows that a Windows volume shadow copy was created at 02:00. At 02:15 the job fails during transfer. During morning triage the shadow copy is absent from the host inventory. These observations describe different stages of the same job. They leave open whether a separate recovery point was retained and why the local snapshot disappeared.

## 1. What VSS coordinates

**Volume Shadow Copy Service (VSS)** coordinates the creation of a point-in-time view of one or more Windows volumes while a system is running. A volume is a logical storage unit. A database can put data on one volume and transaction logs on another. To recover the application, a backup product may need both from one coordinated operation. A **shadow copy set** groups copies of the volumes requested together. Each individual copy has its own identity and original volume.

| Component or result | Role | Evidence to look for |
| --- | --- | --- |
| **Requester** | Starts the snapshot and chooses the components and volumes to back up. Usually the backup application. | Requester identity, product job and attempt IDs, selected components and snapshot set ID. |
| **Writer** | Prepares application-owned data for capture and reports status. It can flush cached data or coordinate transaction logs. | Required writer and component, participation and status recorded for this specific attempt. |
| **Provider** | Creates and maintains the point-in-time copy in software or on storage hardware. | Provider identity, commit result, set ID and individual shadow copy IDs with original volumes. |
| **Backup repository** | Holds the retained backup data and its catalog or manifest. | Verified copy, location, retention, dependencies and permissions. |
| **Restored service** | Opens the restored data and serves its intended workload after checks. | Isolated restore result and application-specific acceptance evidence. |

The VSS service coordinates requester, writer and provider. Microsoft's built-in system provider uses **copy-on-write**. Before a source block is overwritten, the provider preserves the earlier block in the **diff area**, the storage area for changed blocks. It uses those blocks and the source volume to reconstruct the point-in-time view. A storage provider can use a different method. Ask where the snapshot and the data it depends on live before judging what survives a volume failure or loss of administrative trust.

## 2. Follow one scheduled backup

<figure>
  <img src="{{ '/assets/diagrams/windows-vss-flow-en.svg' | relative_url }}" alt="The requester selects volumes and components. Writers prepare application data and briefly pause writes while the provider commits the snapshot set. Writes resume while the requester copies from that set. Repository verification and isolated restore are separate stages.">
  <figcaption>The provider commits the set while writes are paused. Repository transfer and service validation happen later and have their own evidence.</figcaption>
</figure>

The following times and abbreviated IDs are fictional and shown in UTC.

| Time | Recorded observation | Interpretation |
| --- | --- | --- |
| 02:00:00 | Backup requester starts job J17 attempt 2 on LAB-DB01. It selects a database component that spans the data and log volumes. | Capture the job scope and expected volumes before inspecting the result. |
| 02:00:02 | The relevant writer prepares its component and VSS coordinates a brief freeze of writes. | The pause provides a stable point for the snapshot. It does not run for the whole backup. |
| 02:00:04 | Provider commits SET-B, containing a copy of each required volume. VSS releases the file-system freeze and signals writers to thaw. | The committed set provides two point-in-time views. Application consistency also needs writer evidence from this attempt. |
| 02:04:30 | The requester records writer status for J17/2 and the repository verifies the backup under RP-52. | Tie the retained backup to SET-B. Later release of an auto-release snapshot can be expected even while RP-52 remains usable. |
| 09:15:00 | An isolated restoration of RP-52 passes database startup, catalog queries and a known transaction checkpoint. | Recovery has been demonstrated for this recovery point within the tested scope. |

**Crash-consistent** means the disk view is comparable to the state after an abrupt interruption. In-memory changes may be absent and the application might have to replay its log or roll back incomplete work. A successful shadow copy without a relevant writer can be crash-consistent. **Application-consistent** describes a copy prepared with the application's coordination and the required components and volumes. A registered writer in a later inventory cannot establish that it participated in the earlier job. Some backup products use their own supported application-consistency mechanisms. Check their per-job documentation and evidence. A restore test is still needed to establish usability of either kind of copy.

## 3. Investigate a missing shadow copy

- **Expected lifecycle.** VSS contexts differ in whether a copy persists and how it is released. Some copies are automatically released when the requesting backup operation no longer holds them. A retention action can also be expected. Correlate the disappearance with the same copy or set ID and a matching requester or storage record.
- **Storage pressure or view change.** With the Windows system provider, a full or resized diff area can remove older snapshots. A provider change, different volume, filtered inventory or failed query can also change what is visible. Compare before/after inventory from the same scope, free space and shadow storage limits, and the provider's diagnostics.
- **Recovery inhibition.** An intruder with sufficient permissions can interfere with accessible snapshots, backup jobs and retention. A snapshot gap alongside unexpected privileged activity and a corroborating provider or repository change warrants escalation. Inventory absence and a process name by themselves leave the cause unresolved. A process start establishes that a process launched. The storage effect needs its own evidence.
- **Retention and restoration are different.** The disappearance of a local snapshot does not determine whether a repository copy still exists. A present copy can also be inaccessible, incomplete or unsuitable for restoration. Check the inventory, permissions, dependencies and tested results for the specific recovery point.

## 4. Collect, detect and respond

1. **Define the scope and preserve records.** Collect host and storage identifiers, time zone and UTC acquisition time, provider and OS build, volume identifiers, set ID and member IDs. Preserve raw VSS and provider diagnostics where available along with requester logs, writer results, repository audit records, and change tickets. Record the exact channels, time range and errors so missing records stay visible to a reviewer.
2. **Compare present state with earlier jobs.** On an approved Windows host with the provider and administrative visibility needed to enumerate VSS, use the following read-only commands from an elevated shell. Save the output and errors with the collection time. These are inventories of currently visible copies and subscribed writers. Consult provider tools and job logs for anything outside that scope.

   ```text
   vssadmin list shadows
   vssadmin list writers
   ```

3. **Correlate state changes with actors.** Compare copy-count changes and changes in backup success against maintenance windows and pressure on storage. Pivot by host, volume and set ID to repository and provider audit records. If Windows Security Event 4688 is collected, Audit Process Creation success auditing must have been active for the period. The separate policy **Include command line in process creation events** is needed for arguments in the relevant event versions. Match process observations by host, time, process identifiers and available account or logon identifiers. Use product audit or storage evidence to verify an actual change, including API-driven or remote changes that may lack an obvious command-line record. Restrict exported arguments and backup logs to authorized evidence storage.
4. **Respond and verify replacement protection.** Coordinate with the backup and incident response teams before modifying the host or storage. If evidence supports compromise, use the incident procedure to contain the affected host and administrative access, preserve the audit trail, and verify the status of an independent backup. When investigating capacity or policy failures, correct the confirmed issue through the change process. Track the latest **restorable** point separately from the most recent job status. Test an independently retained, protected recovery point in isolation and record application acceptance before treating the service as recoverable. CISA's ransomware guide recommends offline encrypted backups and periodic recovery tests.

## 5. Authorized offline exercise

Download the <a href="{{ '/assets/labs/review-vss-evidence.py' | relative_url }}" download>Python lab file</a> and run it with Python 3.10 or later in your own workspace. It reads no external logs and uses only fictional normalized records in memory. Its labels represent evidence for the example, not native Windows event names.

```bash
python3 review-vss-evidence.py
```

| Compare these output rows | Expected result | Why it matters |
| --- | --- | --- |
| `volume mismatch`, `different attempt`, `writer conflict` | Volume coverage or writer consistency is unverified. | A different host or attempt cannot supply missing evidence. Conflicting status needs review. |
| `other snapshot set`, `copy without restore`, `isolated acceptance` | Snapshot supported, repository copy verified, and restore accepted, respectively. | Each conclusion needs evidence tied to the same source and attempt. |
| `inventory incomplete`, `absence alone`, `documented expiry` | Coverage is uncertain, absence has no confirmed cause, or matching lifecycle evidence explains it. | The fixture requires independent lifecycle evidence for the final result. |

Expect `10/10 controls passed.` An unexpected result prints the expected value and exits nonzero. Check the Python version and use the original download. To verify the distinction yourself, replace the assignment to `restore` in a working copy with `restore = Record("LAB-DB01", "J17", 2, "SET-C", "restore", "accepted")` and rerun. The acceptance control should fail and the result should fall back to repository copy verified with restoration unverified.

The controls were run with Python 3.12.16. Windows commands, VSS and provider behavior were reviewed against documentation. No live Windows backup, snapshot removal or app recovery was performed by this exercise.

## 6. Check your understanding

1. **The provider committed the data volume. The database log volume was omitted. What can you conclude?** The data volume snapshot is supported by the record. The expected volume set was not covered. Find the original scope and the application's recovery requirements.
2. **The database writer is stable now. Does that certify last night's snapshot?** No. Compare the production job's required writer and components, statuses and volume IDs within the same attempt.
3. **An older local copy vanishes after a backup. Does that establish tampering?** No. Review inventory scope, provider warnings, automatic release, retention and changes controlled by the repository. Seek a matching action and effect before attributing the change.
4. **A repository copy passed its verification. What would establish recovery?** Restore that exact point in an isolated environment, then test application startup, representative data and the intended business operation.

Finish when you can trace an application from writer and volume evidence to a repository recovery point and explain which records support each conclusion. Continue with [backup restore verification]({{ '/wiki/backup-restore-evidence/' | relative_url }}), [Windows process creation evidence]({{ '/wiki/windows-process-creation-evidence/' | relative_url }}) or [NTFS change journal evidence]({{ '/wiki/ntfs-usn-evidence/' | relative_url }}).

## Official references

Reviewed 2026-12-13. Microsoft Learn's Server and client command references identify their applicable releases. The Win32 material describes the documented VSS API and provider model.

- [Microsoft Learn · Volume Shadow Copy Service](https://learn.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service) covers Windows Server VSS roles, freeze and thaw, providers and diff area behavior.
- [Microsoft Learn · Shadow Copy Context Configurations](https://learn.microsoft.com/en-us/windows/win32/vss/shadow-copy-context-configurations) and [Backups without Writer Participation](https://learn.microsoft.com/en-us/windows/win32/vss/backups-without-writer-participation) document lifetime and crash consistency.
- [Microsoft Learn · vssadmin](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/vssadmin) lists inventory commands for supported Windows Server 2016–2025 releases and Windows 10/11, among other documented platforms.
- [Microsoft Learn · Security Event 4688](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688) describes event versions and when process arguments are recorded.
- [CISA and MS-ISAC · StopRansomware Guide, part 1](https://www.cisa.gov/sites/default/files/2025-03/StopRansomware-Guide%20508.pdf#page=5) covers preparation and recovery testing. The linked PDF is from CISA's March 2025 publication directory.
