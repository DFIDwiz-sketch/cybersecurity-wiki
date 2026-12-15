---
title: "Introduction to Windows Security Event Analysis"
description: "Learn to correlate authentication and process events when investigating Windows security incidents."
category: dfir
tags: [DFIR, Blue Team, Windows, Event Logs]
level: Beginner
updated: "2026-10-17"
translation_url: /ko/wiki/windows-logs/
---
## Important event IDs
- **4624:** Successful logon
- **4625:** Failed logon
- **4688:** Process creation (requires the appropriate auditing policy)
- **4769:** Kerberos service ticket request

Whether an event is recorded depends on the system's audit policy. Avoid drawing conclusions from a single event without corroborating evidence.

## Linux authentication investigation

[SSH, PAM and sudo logs with an offline timeline]({{ '/wiki/linux-auth-evidence/' | relative_url }})

## Verify Windows Event Forwarding Delivery

[Distinguish source, subscription, collector and SIEM gaps]({{ '/wiki/wef-delivery-evidence/' | relative_url }})

## Investigate Windows Security Group Changes

[Compare membership, logon and resource evidence without joining unrelated hosts]({{ '/wiki/ad-group-membership-evidence/' | relative_url }})

## Distinguish Share Checks from NTFS File Evidence

[Use eight synthetic cases to distinguish the share check from the access right used.]({{ '/wiki/smb-file-audit-evidence/' | relative_url }})

## Investigate Windows App Control Events

[Distinguish audit decisions, enforced blocks and related signature records.]({{ '/wiki/app-control-evidence/' | relative_url }})

## Investigate missing Windows events

[Windows Security log gaps]({{ '/wiki/windows-log-continuity/' | relative_url }}) · Distinguish clearing, retention, policy changes and delivery gaps.

## Reconstruct an RDP Session

Follow [RDP session evidence]({{ '/wiki/rdp-session-evidence/' | relative_url }}) to distinguish a disconnect, reconnect and logoff.

## Investigate Active Directory Account Lockouts

[Trace account lockout evidence]({{ '/wiki/ad-account-lockout-evidence/' | relative_url }}) · Correlate 4740 with earlier authentication failures and later locked-account rejections.

## Verify Windows service runtime

Follow [Windows Service Runtime]({{ '/wiki/windows-service-runtime-evidence/' | relative_url }}) to distinguish installation, startup state, process evidence and workload health.

## Investigate PowerShell script blocks

[PowerShell Script Block Evidence]({{ '/wiki/powershell-script-block-evidence/' | relative_url }}) explains how to reconstruct 4104 fragments and connect the text to process and outcome evidence.

## Trace a privileged logon

Use [Windows privileged logon evidence]({{ '/wiki/windows-privileged-logon-evidence/' | relative_url }}) to distinguish assignment, process token and audited use on the original host and boot.

## Investigate Windows WFP connection audits

[Investigate Windows WFP Connection Decisions]({{ '/wiki/windows-wfp-connection-evidence/' | relative_url }}) traces local 5156 and 5157 decisions alongside process and service evidence.

[Related · Investigate process creation with 4688 and 4689]({{ '/wiki/windows-process-creation-evidence/' | relative_url }})

## Follow Defender Antivirus detection and remediation

[Defender Antivirus detection and remediation evidence]({{ '/wiki/windows-defender-remediation-evidence/' | relative_url }}) explains how to find each resource outcome and verify whether the endpoint still needs investigation.

[Investigate the lifecycle of an AD user account]({{ '/wiki/ad-user-account-lifecycle-evidence/' | relative_url }})

## Investigate removable storage

[Trace device recognition to file access]({{ '/wiki/windows-removable-storage-evidence/' | relative_url }}) to distinguish 6416, 4656 and 4663 and recover the drive mapping that applied at the time.

[Correlate cached domain logon with account state]({{ '/wiki/windows-cached-domain-logon-evidence/' | relative_url }})

[Investigate NTFS file permission changes with Security event 4670]({{ '/wiki/windows-file-permission-change-evidence/' | relative_url }})

Continue with [Windows Event 4648 evidence]({{ '/wiki/windows-explicit-credential-evidence/' | relative_url }}) to distinguish explicit credential attempts from destination logons.

For Security 4689, [Windows process termination evidence]({{ '/wiki/windows-process-termination-evidence/' | relative_url }}) explains how to corroborate an exit value with crash and workload records.

## Compare screen lock and unlock events

Follow events 4800–4803 and distinguish a desktop lock, screen saver activity and missing telemetry. [Windows lock and unlock evidence]({{ '/wiki/windows-lock-unlock-evidence/' | relative_url }})

[Trace Windows VSS and recovery evidence]({{ '/wiki/windows-vss-evidence/' | relative_url }}) to compare process records with observed snapshot and repository changes.

[Reassemble Windows 4627 group membership fragments]({{ '/wiki/windows-4627-group-evidence/' | relative_url }})
