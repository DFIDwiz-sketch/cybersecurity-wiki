---
title: "Windows SMB Signing · Verify What the Connection Used"
description: "Separate Windows SMB signing policy, active connection state, packet observations and peer capability audits with thirteen offline cases."
category: network
tags: [SMB, Windows, Network Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-08"
translation_url: /ko/wiki/windows-smb-signing-evidence/
---

**Learning path** · [SMB security fundamentals]({{ '/wiki/smb-security/' | relative_url }}) → Windows SMB signing evidence → [SMB 3 encryption evidence]({{ '/wiki/smb3-encryption-evidence/' | relative_url }}).

## 1. Policy, connection and packet evidence answer different questions

**SMB signing** protects the integrity of messages exchanged over Server Message Block. After authentication, Windows SMB uses session key material to create a keyed integrity value. The peer verifies that value for messages where signing is required. **Dialect** means the SMB protocol revision negotiated by the client and server. The signing mechanism depends on the dialect and algorithm negotiation. SMB 2.02 and 2.1 use HMAC-SHA-256, SMB 3.0 and 3.0.2 use AES-CMAC, and SMB 3.1.1 supports negotiated signing algorithms. Signed plaintext remains readable on a visible network path. SMB 3 authenticated encryption separately provides confidentiality and integrity for encrypted records.

On SMB 2.x and 3.x, `RequireSecuritySignature` indicates whether the local endpoint requires signing in its role. The SMB **client** setting covers outbound connections and the SMB **server** setting covers inbound connections. A single Windows host can play both roles. A client or server requirement can enforce signing on an eligible connection even if the other endpoint does not require it. A setting of False establishes only that the local role does not impose that requirement. The historical `EnableSecuritySignature` registry setting does not determine modern SMB signing requirements.

<figure>
  <img src="{{ '/assets/diagrams/windows-smb-signing-evidence-en.svg' | relative_url }}" alt="Join the SMB client and server role policies with the active connection, then compare post-authentication packet evidence and the peer capability audit on the correct host and time window.">
  <figcaption>Confirm the host role and connection before interpreting a packet flag or audit event.</figcaption>
</figure>

## 2. Read the evidence in order

| Observation | What it supports | Limit |
|---|---|---|
| Client or server `RequireSecuritySignature=True` | The sampled role is configured to require signing. | Policy measured now cannot prove what a historical connection used. |
| `Get-SmbConnection` shows `Signed=True`, `Encrypted=False` | The client reports signing for this established share connection. | Match the server, share, user or credential and collection time. |
| `Encrypted=True`, `Signed=False` | The client reports SMB authenticated encryption. Microsoft's provider documents this combination. | Do not classify this row as an unsigned, unprotected session. |
| `SMB2_FLAGS_SIGNED` in a decoded, unencrypted post-authentication message | The sender marked that message as signed. | The flag alone does not prove successful receiver-side cryptographic validation or the policy of every share. |
| An SMB encryption transform frame | The observed frame uses the encryption format. | Without suitable decryption, the inner operation and SMB2 header may be unavailable. |
| SMBClient/Audit **31998** or SMBServer/Audit **3021** | Respectively, a client-side report about a peer server or a server-side report about a peer client lacking signing support. | This is a capability report. Check the connection outcome separately. |

**Example using fictional values.** An administrator checks an outbound connection from `desk-07` to `files.example.test` for the authenticated `Reports` share. Client policy requires signing, and the established connection reports dialect 3.1.1, `Signed=True` and `Encrypted=False`. A matching capture shows a visible SMB2 READ request with the signed flag set after session setup. The matched row and messages indicate a signed connection and a signed request. To determine whether a read succeeded, the analyst still checks the SMB response or endpoint audit evidence. In a second capture from an encrypted share, the outer transform header appears where the unencrypted READ had been visible. The client reports `Encrypted=True` and can show `Signed=False`.

**Why defenders require signing.** A target that accepts unsigned SMB traffic lacks the same assurance that protected messages came from a peer with the session key. Enforced signing helps protect the SMB target against in-transit alteration and ordinary relay into a session for which the intermediary cannot sign. It does not protect a different protocol or establish that an authenticated account is behaving legitimately. Investigate anomalous use with authentication, access, execution and business context.

## 3. Account for Windows edition, role and audit coverage

Microsoft's edition-specific signing guidance lists both directions as required by default for Windows 11 24H2 Enterprise, Pro and Education, neither by default for 24H2 Home, and outbound only by default for Windows Server 2025. Domain controller roles and explicit configuration can change requirements. Product summaries sometimes group releases together. Collect the actual edition, build, effective setting and role rather than inferring inbound policy from a release label.

Use these **read-only** commands on authorized Windows hosts with the SmbShare PowerShell module and permission to inspect the relevant logon context and event channels. Run the client commands where the connection originated and the server commands at the actual share host. Use a collection interval appropriate to the incident. The example uses the host's current time and the preceding hour.

```powershell
# On the SMB client
Get-SmbClientConfiguration | Select-Object RequireSecuritySignature, AuditServerDoesNotSupportSigning
Get-SmbConnection | Select-Object ServerName, ShareName, UserName, Credential, Dialect, Signed, Encrypted
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-SMBClient/Audit'
    Id = 31998
    StartTime = (Get-Date).AddHours(-1)
}

# On the SMB server
Get-SmbServerConfiguration | Select-Object RequireSecuritySignature, AuditClientDoesNotSupportSigning
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-SMBServer/Audit'
    Id = 3021
    StartTime = (Get-Date).AddHours(-1)
}
```

1. **Confirm audit prerequisites.** Use builds with the peer capability audit feature, such as Windows 11 24H2 and Windows Server 2025, and confirm the role-specific audit policy, enabled channel, collection/forwarding and retention. Missing fields, a missing channel and an empty query are different observations. Verify the raw event provider, channel, event ID and peer fields before using a forwarded event. An event number without a channel is ambiguous.
2. **Anchor scope.** Record the querying host, role and UTC time. Compare server, share, logon context and credential identity for the connection row. A row describes a connection visible at collection time. Capture on the correct TCP leg with sufficient reassembly and inspect post-authentication unencrypted SMB2 messages. For those messages only, Wireshark's display filter `smb2.flags.signature == 1` selects the marked headers. Absence of a hit does not establish that a peer sent unsigned messages. In particular, a NEGOTIATE request does not carry this signature.
3. **Investigate and respond.** Compare unexpected evidence with approved SMB policy and inventory. For a capability failure or `STATUS_INVALID_SIGNATURE`, establish the failing host, operation and outcome before assigning a cause. An unsupported peer, a signature failure, and an unrelated share access denial have different explanations. Remediate unsupported servers through approved configuration, upgrade or replacement. Use a fresh authorized test session to validate after remediation and preserve earlier evidence.

## 4. Offline exercise · Thirteen synthetic snapshots

Download [review-smb-signing.py]({{ '/assets/labs/windows-smb-signing-evidence/review-smb-signing.py' | relative_url }}){: download="review-smb-signing.py"} to an authorized training folder. It requires Python 3.10 or later. The script reads normalized fictional observations embedded in the file. It uses no SMB sockets or Windows configuration.

```sh
python3 review-smb-signing.py
python3 review-smb-signing.py --negative-control
```

| Cases | Expected conclusion |
|---|---|
| `policy-only`, `negotiate-only`, `missing-provider-property` | The supplied evidence does not establish protection. |
| `signed-share`, `encrypted-share`, `transform-only` | Distinguish signed plaintext, endpoint-reported authenticated encryption and a transform frame observed in isolation. |
| `midstream-unsigned-request`, `unsigned-connection-row` | One decoded request warrants review. An endpoint row provides a separate current-state observation. |
| `support-audit-on-client`, `support-audit-on-server`, `wrong-event-channel` | Identify the peer role and reject an event from an unrelated channel. |
| `different-share`, `same-request-conflict` | Distinguish different scope from an apparent contradiction in evidence claimed to cover the same request. |

The first command prints thirteen outcomes and exits 0. The second intentionally changes the expected result for `policy-only`, prints a mismatch and exits 1. If it fails to start, check Python version, working directory and filename. Both commands were run on cloud Linux with Python 3.12. The PowerShell commands, event mappings and Wireshark field were verified against documentation. A live Windows SMB network and capture were outside this lab.

## 5. Check your understanding

1. **Does client policy False prove a clear, unsigned connection?** No. The server can require signing and the share may be encrypted. Read the matching established connection.
2. **Does a 3021 record establish that an SMB file was opened?** No. It reports a peer capability from the server perspective. Use operation or access audit evidence for the file.
3. **What should you report when encryption is True and signing is False in the same connection row?** Report the provider's encryption state and its documented reporting behavior. Do not turn the signing column by itself into a loss-of-integrity finding.

Finish when you can write a finding that names the roles, share, source and collection time, distinguishes requirement and observed protection, and states which operation or outcome still needs evidence.

## Official references

Reviewed **2026-12-08**. Default-policy examples describe Windows 11 24H2 and Windows Server 2025. The provider schema is older, and the audit examples document the 2024 introduction of the feature.

- Microsoft Learn. [Edition- and role-specific signing behavior](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing) · [Signing and capability auditing](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing-overview)
- Microsoft, protocol Open Specifications. [Verifying an SMB2 signature](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/5b570c0b-0854-4324-8fb5-d410692dde3e) · [Authenticated SMB encryption](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/24d74c0c-3de1-40d9-a949-d169ad84361d)
- Microsoft, Windows Server 2025 and client provider schema. [Get-SmbConnection](https://learn.microsoft.com/en-us/powershell/module/smbshare/get-smbconnection?view=windowsserver2025-ps) · [MSFT_SmbConnection](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/smb/msft-smbconnection)
- Microsoft technical analysis and Wireshark field reference. [Signing audit examples](https://techcommunity.microsoft.com/blog/coreinfrastructureandsecurityblog/active-directory-hardening-series---part-6-%E2%80%93-enforcing-smb-signing/4272168) · [SMB2 display fields](https://www.wireshark.org/docs/dfref/s/smb2.html)
