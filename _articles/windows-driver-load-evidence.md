---
title: "Windows Kernel Driver Evidence · Registration, Policy and Load"
description: "Read Sysmon Event 6 alongside Code Integrity and driver inventory, and practice eight offline evidence decisions."
category: blue-team
tags: [Windows, Sysmon, App Control, Endpoint Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-08"
translation_url: /ko/wiki/windows-driver-load-evidence/
---

**Learning path** · [Sysmon investigation]({{ '/wiki/sysmon-investigation/' | relative_url }}) → kernel driver load evidence → [App Control policy decisions]({{ '/wiki/app-control-evidence/' | relative_url }}).

A driver is code that helps Windows work with a device or provide a system function. A **kernel-mode driver** runs with privileges inside the operating system's kernel. Storage, networking and endpoint security products can all use kernel drivers. When a new driver appears during an investigation, ask four separate questions. Was it registered? What did policy decide about the attempt? Was the driver observed loading? What is running now?

## Follow the evidence from configuration to runtime

A driver service registration describes how Windows should start a driver. An installer can create an entry before the driver is ever loaded, and it can leave the entry after a failed start. When Windows evaluates a driver, Code Integrity can record App Control policy decisions. When Sysmon captures a driver load, its Event 6 describes the historical load and the image. A live inventory gives you a separate point-in-time view.

<figure>
  <img src="{{ '/assets/diagrams/windows-driver-load-en.svg' | relative_url }}" alt="Driver registration records configuration. Code Integrity shows whether policy would block or did block an attempt. Sysmon Event 6 records an observed driver load. A separate inventory shows state at query time.">
  <figcaption>Each source answers a different question. Use host, time, image identity and attempt context to connect the records.</figcaption>
</figure>

| Source | What it supports | What to check next |
|---|---|---|
| Service entry or `Win32_SystemDriver` configuration | A driver service is registered with settings such as path and start mode | Check recent install or change records. Registration alone does not establish a start. |
| `Microsoft-Windows-CodeIntegrity/Operational`, 3076 | The App Control policy would block the evaluated file if enforced | Confirm the policy mode and ID. Seek separate load evidence. |
| Same channel, 3077 | Enforcement blocked the evaluated attempt | Match file, policy and attempt. Another attempt on the same host could have a different result. |
| Same channel, 3089 | Signature details attached to an audit or block event, potentially multiple records | Join within Code Integrity using `System/Correlation/@ActivityID` when present. A signature is neither a load nor a safety assessment. |
| `Microsoft-Windows-Sysmon/Operational`, Event 6 | Sysmon observed the driver load. It can record configured hashes and signature information. | Preserve raw event XML and check the configured algorithms and filters. Signature data is gathered asynchronously. |
| `Win32_SystemDriver` state | Windows reported a driver service's state when queried | Keep the collection time. This snapshot does not establish when the driver started or explain a historical gap. |

Sysmon Event 7 concerns images loaded into a process. For a kernel driver investigation, begin with Event 6. A missing Event 6 only supports a negative conclusion when the relevant host, time, version, configuration and collection path have sufficient coverage. Even then, report the limits of that coverage.

## Walk through two fictional attempts

At 09:02 UTC on `LAB-WIN-03`, an approved device update registers `ExampleSensor.sys`. At 09:04 a pilot App Control policy logs **3076**. The **3089** events with the same Code Integrity activity ID describe the file signatures. Sysmon then records **6** on the same host for the matching driver image. The driver was observed loading and the pilot policy would have blocked its evaluated attempt if enforced. A current inventory at 09:12 that lists the service as running corroborates state at that later time.

If another attempt after a policy change produces **3077**, keep the later block separate from the earlier observed load. Do not merge records only because the filenames match. Confirm the host, boot or observation window, policy ID, full image path, and digest semantics. A file at the same path may have been replaced. A file-wide hash and an Authenticode hash can cover different bytes, even when both use SHA-256. Use the name only as a starting point and preserve a record of which matches are exact and which remain tentative.

## Investigate unusual loads and review protection

1. **Collect provenance and coverage.** Preserve raw Sysmon and Code Integrity records, event UTC and ingestion times, provider, channel, record ID, host, policy mode and ID where present, and signature or digest fields with their original names. Correlate with package or change records, driver service inventory, and endpoint telemetry. Check installed Sysmon build and filters, local retention and forwarder health. Correlation ActivityID joins relevant Code Integrity events. Do not assume it also links to Sysmon.
2. **Triage deviations.** Compare the reported version and compatible digest to approved packages for the host role. Check for first-seen images, unexpected paths, loads outside the maintenance window, and endpoint or policy changes around the same time. Compare with peer hosts and allow for legitimate vendor updates. A single signer or name does not establish origin or intent.
3. **Understand signed-driver abuse.** A legitimate signature can coexist with a vulnerability. Misuse of a vulnerable driver can allow privileged kernel operations. Review the active Microsoft vulnerable driver blocklist or App Control policy and confirm actual load outcomes. Microsoft distinguishes controls: an applicable Defender attack surface reduction (ASR) rule can prevent an app from writing an exploited vulnerable signed driver to disk, while a load policy can block an existing driver from loading. For each system, check Windows release, patch level and applied policy before assuming coverage.
4. **Respond with evidence.** If an unapproved driver load is corroborated, preserve available artifacts and coordinate containment and vendor-supported remediation. Consider dependent storage, network and endpoint components when investigating or replacing drivers. Confirm that the deployment still works after change and that the intended load is rejected when tested with a vendor-approved control in an authorized environment.

## Optional read-only collection on an authorized host

Run from Windows PowerShell with permission to read both logs and local CIM. Use the time window appropriate to your case. These queries sample records and inventory without changing drivers or policies. Check query errors and channel availability separately from a successful query with zero records. The 40-record cap means this is triage rather than a complete export.

```powershell
$since = (Get-Date).AddHours(-4)
Get-WinEvent -FilterHashtable @{
  LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 6; StartTime = $since
} -MaxEvents 40 | ForEach-Object { $_.ToXml() }

Get-WinEvent -FilterHashtable @{
  LogName = 'Microsoft-Windows-CodeIntegrity/Operational'; Id = 3076,3077,3089; StartTime = $since
} -MaxEvents 40 | ForEach-Object { $_.ToXml() }

Get-CimInstance -ClassName Win32_SystemDriver |
  Select-Object Name, PathName, StartMode, Started, State
```

## Offline lab · eight synthetic evidence sets

Download [review-driver.py]({{ '/assets/labs/windows-driver-load-evidence/review-driver.py' | relative_url }}){: download="review-driver.py"} into a training directory. Run it with Python 3.8+. The inputs are synthetic facts for evidence already scoped to an image and host. The program never starts or queries a driver, reads logs, or connects to a host.

```sh
python3 review-driver.py
```

| Cases | Expected reasoning |
|---|---|
| `registration`, `inventory` | A registered path and a live running state answer different questions. |
| `audit`, `enforcement`, `load-after-audit` | Separate a hypothetical block, a real block and a load observed independently of audit. |
| `missing-forwarder` | Coverage is unknown while the relevant feed is missing. |
| `different-or-unlinked-attempts`, `purported-same-attempt` | Keep unlinked records separate. Investigate the correlation if a load and block appear tied to one attempt. |

Expect eight output lines and exit status zero. The program exits nonzero with a comparison if an expected result is changed. To test this, edit a copy so that `audit` expects `historical-load-observed`. If the command does not start, check the filename, directory and Python version. **Validation scope** · The offline cases and failure control ran on cloud Linux with Python 3.12. The Windows-specific query and product behavior were reviewed against documentation.

## Knowledge check

1. **Can 3076 substitute for Event 6?** No. A 3076 records an audit-mode policy decision. Event 6 supplies independent load evidence when collected.
2. **What allows you to join a 3089 to a Code Integrity decision?** Match the host and the Code Integrity activity ID, then check the time and policy context. Multiple signatures may be logged.
3. **Can you report a driver as still running based only on last night's Event 6?** No. Add a timestamped current state check. Preserve the earlier load evidence separately.

Finish when you can explain all eight labels and write a timeline with the registration, policy decision, observed load and current inventory sourced and timestamped separately.

## Official references

Reviewed **2026-12-08**. The Sysinternals page covered standalone Sysmon v15.22 (September 2026). Confirm the schema on your installed or built-in Sysmon and use the App Control guidance for your deployed Windows release.

- [Microsoft Sysinternals · Sysmon and Event 6](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-6-driver-loaded)
- [Microsoft Learn · App Control event IDs and signature correlation](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/operations/event-id-explanations)
- [Microsoft Learn · recommended driver block rules and ASR scope](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules)
- [Microsoft Learn · Win32_SystemDriver](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-systemdriver)
- [Microsoft Learn · Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent)
