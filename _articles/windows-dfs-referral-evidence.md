---
title: "Windows DFS Referrals · Find the File Server That Handled the Request"
description: "Follow a logical Windows DFS path through a referral and the SMB connection to file-server audit evidence."
category: blue-team
tags: [DFSN, SMB, Windows Security, File Auditing, Blue Team, DFIR]
level: Beginner
updated: "2026-12-17"
translation_url: /ko/wiki/windows-dfs-referral-evidence/
---

The user opened `\\corp.example\Files\Finance\Q4\summary.txt`. The administrator sees two configured targets. Which file server should the blue team search for evidence? Use the client connection and the destination server's file evidence to answer that question.

## 1. Understand what the path names

A **Universal Naming Convention (UNC) path** names a network resource. A **DFS namespace (DFSN)** presents one logical UNC path even when shared folders live on different servers. The **namespace root** is the top-level share name, here `Files`. A **folder with targets**, here `Finance`, maps to one or more target UNC paths. A **referral** supplies an ordered list of candidates for a root or folder. A client can use a cached referral until its configured lifetime or refresh behavior calls for another query.

DFSN organizes access paths. **DFS Replication (DFSR)** is a separate optional service for synchronizing content. A pair of folder targets can exist without replication. Even when DFSR is used, a referral says nothing about whether the copies are up to date.

| Evidence | Question it answers | Boundary |
| --- | --- | --- |
| Namespace configuration | Which targets are configured now? | A snapshot cannot recover the client's candidate list at incident time. |
| Client referral or cache | What destinations could the client consider? | A listed target might be offline, lower priority, or never contacted. |
| Client SMB connection or destination flow | Which server and share were connected, when available? | A flow gives endpoints; a share-level connection does not identify which file was opened. |
| Destination file audit | Which access right was checked or used on the target? | A recorded file read is evidence at the server. Exact bytes and delivery require further evidence. |

## 2. Follow one normal file read

**Synthetic example.** A domain-joined client opens the Finance namespace path above. On a cache miss, Windows obtains the root and link information as needed. The folder referral contains `\\fs-east.corp.example\Finance$` first and `\\fs-west.corp.example\Finance$` second. Windows cannot connect to East in this example, so it connects to West. The relative suffix `Q4\summary.txt` follows the chosen mapping. With a warm cache, the same situation may leave no new referral exchange at the network sensor.

1. On the client, record the requested namespace path, time, and corresponding SMB destination. On West, confirm the share root and whether the suffix maps to `D:\Shares\Finance\Q4\summary.txt`. Capture the actual mapping for the investigated time, including any additional target subdirectory or filesystem redirection.
2. At **West**, find the share check for `Q4\summary.txt`. Event 5145 requires **Audit Detailed File Share**. Preserve the event computer, `ShareName`, `RelativeTargetName`, account, source address and logon ID. A success shows the share-level access check. A share-level failure can be audited, while an NTFS denial does not produce a 5145 failure for that denial.
3. On the same target, check Event 4663 for the resolved file object and actual use of the corresponding right, such as `ReadData` on the regular file. This requires **Audit File System** with a matching audit entry in the object's SACL (system access control list). Match the server, account or SID, logon ID within that server and boot, path, and time. Do not equate a 4663 timestamp with EOF or the amount delivered to the client.

| Synthetic UTC time | Observation | Interpretation |
| --- | --- | --- |
| 10:04:01 | East connection attempt fails | East was attempted. |
| 10:04:02 | West SMB connection is established | West is the connected candidate. |
| 10:04:03 | West reports 5145, then 4663 with `ReadData` on the matching file | The destination permitted the share check and recorded use of the read right. |

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/windows-dfs-referral-evidence.en.svg' | relative_url }}" width="360" height="382" style="max-width:100%;height:auto" alt="A client opens a logical DFS path. The referral or cache supplies candidates. An SMB connection selects a share, and the file server supplies audit evidence.">
  <figcaption>Start at the namespace and finish at the server that recorded the file access.</figcaption>
</figure>

## 3. Interpret unexpected destinations

A server outside today's approved roster may reflect a recent migration, stale cached data, a different AD site, name resolution differences, or an unauthorized change. Referral routing can put same-site targets first, order by site cost or exclude out-of-site targets, depending on policy. Microsoft's Windows Server documentation gives defaults of **300 seconds** for root referrals and **1,800 seconds** for folder referrals. Use actual policy and the incident-time cache. A target can change during retry or failback, and equal-looking paths may refer to different files on different servers.

An unauthorized change to a namespace target can direct users to a different share. Investigate the approved target inventory, namespace administration and change records, and the client-to-server connection. A novel host alone cannot distinguish a malicious change from a legitimate rollout, and namespace metadata alone cannot demonstrate disclosure.

## 4. Collect and confirm evidence

- **Client and network.** Collect the client identifier, timestamps, logical path, cache snapshot, active SMB connections, and relevant flow endpoints. Snapshot before opening another file, changing client state or resetting caches. For encrypted SMB traffic, use client and server evidence for referral or file details that the capture cannot decode.
- **Namespace.** Preserve the target list, lookup time, AD site, ordering and cache policy with configuration history if available. Domain-based namespace metadata can differ temporarily as updates converge. Use change history and client evidence to establish what was effective in the incident window.
- **Target server.** Confirm file auditing prerequisites and retention. Compare source address, account, server boot/session context, normalized local path and precise time. Where multiple reads or connections overlap, retain competing candidates. Restrict access to raw logs because paths and account data can be sensitive.
- **Triage and response.** Start with connections to new target shares and changes to approved mappings. Verify the change owner, time and expected site behavior. If unauthorized redirection is corroborated, preserve the evidence, coordinate restoring the intended mapping and contain traffic to the unexpected share through the incident process. Verify the client now connects to the expected target, then scope any file operations separately.

These read-only commands collect current state on authorized Windows systems. `dfsutil` requires DFS Namespaces management tools. Run the first two commands on the affected client with the necessary access. The last command requires the DFSN module and access to namespace configuration. A current SMB connection can be reused or absent after the event, and its entry reports no per-file history. A current namespace listing is useful for comparison with incident records. These product commands were reviewed in documentation.

~~~powershell
# From the affected Windows client
dfsutil /pktinfo
Get-SmbConnection | Select-Object ServerName, ShareName, UserName, Dialect

# From a management workstation with the DFSN module and read access
Get-DfsnFolderTarget -Path '\\corp.example\Files\Finance'
~~~

## 5. Offline exercise · classify 12 synthetic evidence sets

[Download the Python lab]({{ '/assets/labs/windows-dfs-referral-evidence.py' | relative_url }}). From a controlled directory with Python 3.10 or later, run:

~~~bash
python3 windows-dfs-referral-evidence.py
~~~

The built-in records use a bounded synthetic time window, a client, an account, a target share, and an exact relative path. The audit rows already contain normalized client and share information, illustrative of analyst-enriched records. Windows 4663 does not directly provide those normalized fields. In actual logs derive them using corroborating same-server session records and share-to-file path mapping. The lab conservatively leaves the file outcome unresolved when two destination connections remain possible.

- `candidate-list-only` means the supplied data contains a list and no matching successful connection. `share-check-only` means only a share check matched the destination.
- `connected-outside-snapshot` establishes a disagreement with the supplied list. Compare the list's age, policy, and authoritative change records.
- `server-read-evidence` means a matching server read was supplied. The lab does not infer complete delivery or attribution.

Expect **`12/12 matched`**. Verify the first-target timeout case still resolves to West. Then compare the cases involving a different directory, server, or account. If Python cannot open the script, change to the directory containing the download. The twelve cases were executed with Python 3.12. Live Windows/AD, referral packets and audit generation were reviewed in documentation.

## 6. Check your understanding

1. **East appears first in a referral, and West logged a read. Which one handled the observed file access?** If West's record matches the client, server session, file and time, the observed read belongs to West. The referral provides possible destinations.
2. **No new referral appears in a capture, yet the client connects to a file server. What should you check?** Examine the client's referral cache and capture vantage point. The client might be using a prior referral or the exchange may be encrypted or outside the capture.
3. **Event 5145 succeeds, but there is no 4663. What can you report?** Report the share access check. Actual right usage remains unconfirmed. Verify the target server, audit policy, SACL, time window and log availability.

**Completion.** Reproduce all twelve cases and explain the difference between a configured share, a cached candidate, an established connection and an observed file access. State the evidence needed to support a claim about file delivery.

## 7. Official references

Reviewed **17 December 2026**. DFS management coverage here is Windows Server 2016–2025, with cmdlet syntax checked against Windows Server 2025 documentation. The Windows event field pages describe earlier schema examples and are used here with the supported audit-policy documentation.

- Referral stages, cache and path resolution. [MS-DFSC overview](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dfsc/7186a5d0-5482-4b1d-b23d-211363b8cde2) · [MS-DFSC UNC I/O](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dfsc/1ff7d611-ba19-49fb-95f4-7c5358b86834)
- Referral duration, priority and client troubleshooting. [Cache referrals](https://learn.microsoft.com/en-us/windows-server/storage/dfs-namespaces/change-the-amount-of-time-that-clients-cache-referrals) · [Target ordering](https://learn.microsoft.com/en-us/windows-server/storage/dfs-namespaces/set-the-ordering-method-for-targets-in-referrals) · [DFSN troubleshooting](https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/dfsn-access-failures)
- Collection commands. [Get-SmbConnection](https://learn.microsoft.com/en-us/powershell/module/smbshare/get-smbconnection?view=windowsserver2025-ps) · [Get-DfsnFolderTarget](https://learn.microsoft.com/en-us/powershell/module/dfsn/get-dfsnfoldertarget?view=windowsserver2025-ps)
- Audit prerequisites and event fields. [Advanced audit policy](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration) · [5145](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5145) · [4663](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4663)

[Previous · SMB security]({{ '/wiki/smb-security/' | relative_url }}) · [Next · File share auditing]({{ '/wiki/smb-file-audit-evidence/' | relative_url }}) · [Related · SMB 3 encryption evidence]({{ '/wiki/smb3-encryption-evidence/' | relative_url }})
