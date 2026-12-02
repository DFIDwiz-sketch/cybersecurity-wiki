---
title: "Windows Removable Storage · From Device Recognition to File Access"
description: "Interpret Security events 6416, 4656 and 4663, and identify the volume using the drive mapping in effect at the time."
category: dfir
tags: [Windows, Event Logs, Removable Storage, USB, Blue Team, DFIR]
level: Intermediate
updated: "2026-12-03"
translation_url: /ko/wiki/windows-removable-storage-evidence/
---

Windows recognizes a USB device. A process later uses a write right on `E:\export.txt`. Before connecting those events, confirm which device Windows recognized, which volume the path addressed at that moment, and what the process did. Each observation has a different source.

## 1. Start with the evidence source

**Plug and Play (PnP)** identifies a device instance. A **volume** is a logical storage unit. One physical device can have several PnP nodes and several volumes. A **drive letter** is an alias for a mounted volume and can be reassigned. Some volumes have other mount paths. An **access mask** encodes rights as bits. The meaning depends on the event and the kind of object.

| Security event | Observation | Collection requirement |
| --- | --- | --- |
| **6416** | Windows recognized a PnP instance. A keyboard can also produce this event. The subject is typically SYSTEM | **Audit PNP Activity**, success |
| **4656** | A handle was requested with specified rights. The audit result describes the request | Applicable success/failure in **Audit Removable Storage** or another applicable object audit subcategory |
| **4663** | An audited right was used on the object. Check `ObjectName`, `AccessMask`, `ProcessId`, `SubjectLogonId` | Applicable success in **Audit Removable Storage** or another applicable object audit subcategory. 4663 is success-only |

A **SACL** specifies which actions on an object should be audited. Regular **Audit File System** requires a matching SACL. Microsoft documents **Audit Removable Storage** as auditing applicable accesses independently of the object's SACL. Check the source computer's effective policy and scope. Turning on auditing now does not recover earlier events.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/windows-removable-storage-en.svg' | relative_url }}" alt="Connect a PnP instance to file access through the disk, volume and mount mapping for the same host and time.">
  <figcaption>The drive mapping links the device instance to the file path. Preserve its source and observation period.</figcaption>
</figure>

## 2. Follow a normal approved export

In a fictional case, WS-17 recognizes a storage-related instance at 09:00 UTC. Independent inventory links this device through a disk and volume to `E:` while the export runs. At 09:02 a 4663 success event names the export process and `E:\export.txt` with mask `0x82`. If the object is confirmed to be a regular file, the `0x2` bit supports use of a data-write right. The `0x80` bit describes reading attributes. A filter for the exact value `0x2` misses this combined mask.

| Bit | Regular file | Directory |
| --- | --- | --- |
| `0x1` | Read data | List directory |
| `0x2` | Write data | Add a file |
| `0x4` | Append data | Add a subdirectory |
| `0x80` / `0x100` | Read / write attributes | Read / write attributes |

Treat writes outside a sanctioned export process as potentially significant. An unauthorized transfer, a legitimate backup and media provisioning can leave similar records. 4663 supplies no source filename, byte count, whole-copy completion status or evidence of physical removal. The 6416 subject does not identify the person who inserted a device. A file write after the letter is reassigned belongs to the later mapping if the evidence supports it.

## 3. Collect, detect and respond

1. **Record collection coverage.** Preserve original EVTX or event XML, including source computer, provider, channel, record ID and UTC time. Check effective audit policy, log retention, clock skew and forwarding filters for the interval. Compare local and forwarded records when permitted. Capture PnP `DeviceId` and class.
2. **Build the historical volume map.** Collect approved inventory or endpoint telemetry linking PnP instance, disk, volume identity and mount path. Keep its observation times. A current listing can explain current access. For an earlier event, use evidence for the earlier assignment and document gaps or overlapping candidates. The same drive letter on a different host describes a separate mapping.
3. **Link the process and operation.** Inspect object context and mask bits. A directory creation can use the same bit as a file-data action. For 4656 and 4663, compare host, narrow time window, event-data PID and nonzero `HandleId`, checking `SubjectLogonId` when available. PIDs and handles are reused, so verify process lifetime. 4688 process creation and 4624 logon can provide corroboration if auditing and collection were active. A process or token is evidence for technical attribution, while identifying a person needs further support.
4. **Prioritize and preserve.** Flag data-write rights used on media mapped at the event time when the process, account, data sensitivity, host role or export window is unexpected. Preserve mapping and file evidence before containment alters live state. Compare approved change or export records and authorized metadata, hashes, application records or DLP findings. A device policy verdict gives a different observation from a recorded file right. For Microsoft Defender for Endpoint Device Control, check onboarding, policy scope and reporting limits before interpreting a missing event.

Run this read-only query in Windows PowerShell on an authorized source machine with permission to read Security. It returns record locators. Export XML or EVTX separately for field analysis.

~~~powershell
Get-WinEvent -FilterHashtable @{
  LogName = 'Security'
  ProviderName = 'Microsoft-Windows-Security-Auditing'
  Id = 6416, 4656, 4663
  StartTime = (Get-Date).AddMinutes(-15)
} | Select-Object TimeCreated, MachineName, Id, RecordId
~~~

For an approved isolated Windows test, record effective policy and build, capture a disposable drive's volume mapping, and write a new non-sensitive file through the normal test workflow. Check recognition and access records independently. If one is missing, check device classification, enabled subcategories, collection window and source log before changing policy. Windows and Defender steps here were reviewed against documentation.

## 4. Offline lab · eleven synthetic records

Save <a href="{{ '/assets/labs/windows-removable-storage/review_removable.py' | relative_url }}" download>review_removable.py</a> and <a href="{{ '/assets/labs/windows-removable-storage/removable-timeline.json' | relative_url }}" download>removable-timeline.json</a> together. Run with Python 3.8 or later. The lab reads only synthetic JSON and needs no network or Windows host. Minutes are offsets from 09:00 UTC. Object kind and mount intervals are independent normalized context, outside the native event schema.

~~~bash
python3 review_removable.py removable-timeline.json
~~~

| Fixture rows | Expected result |
| --- | --- |
| `recognized` / `denied` | `recognition-only` / `request-failure` |
| `combined` / `reused` / `other-host` | `write-right-used` for MEDIA-A, MEDIA-B and MEDIA-Z respectively |
| `read` / `metadata` / `directory` | `read-right-used` / `no-data-write-bit` / `not-regular-file` |
| `gap` / `ambiguous` / `unmapped` | `unresolved-volume` / `ambiguous-volume` / `unresolved-volume` |

Intervals include their start and exclude their end. `gap` lands exactly at the first mapping's end. An unresolved volume includes any path without supported inventory, regardless of drive letter. Check the filenames and current folder if the command cannot find a file. The lab processes drive-letter paths only. All eleven outcomes were executed and checked with cloud Linux and Python 3.12.16.

## 5. Check your reasoning

- **What can 6416 establish by itself?** Recognition of an instance by Windows. Establish the mounted volume or user attribution separately.
- **Why test `mask & 0x6` for a regular file?** It identifies either the write-data or append-data bit, even alongside other rights. The same bits have different meanings for directories.
- **Could a denied 4656 matter without 4663?** Yes. It records a request and its failure. Preserve it when reconstructing a blocked-access timeline.
- **What would support completion of an export?** A contemporaneous destination mapping and independent evidence of the intended data and completion, such as an authenticated export manifest and corroborating file evidence.

**Completion criterion.** Classify the eleven records, justify both ambiguous and unresolved device joins, and write two sentences distinguishing the strongest observation from an unknown.

[Previous · Windows and Linux security logs]({{ '/wiki/windows-logs/' | relative_url }}) · [Continue · Windows log continuity]({{ '/wiki/windows-log-continuity/' | relative_url }})

## Official references

Reviewed December 3, 2026. The Windows 10 event references describe fields and masks. Verify collection behavior on the deployed Windows release. Microsoft Defender guidance covers its managed service.

- Microsoft Learn, [Audit PNP Activity](https://learn.microsoft.com/windows/security/threat-protection/auditing/audit-pnp-activity) and [6416](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-6416).
- Microsoft Learn, [Audit Removable Storage](https://learn.microsoft.com/windows/security/threat-protection/auditing/audit-removable-storage), [Audit File System](https://learn.microsoft.com/windows/security/threat-protection/auditing/audit-file-system), [4656](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4656) and [4663](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4663).
- Microsoft Learn, [Get-WinEvent for Windows PowerShell 5.1](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-5.1) and [Defender for Endpoint Device Control reporting](https://learn.microsoft.com/en-us/defender-endpoint/device-control-report).
