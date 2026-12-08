---
title: "SMB 3 Encryption Evidence · What the Network Can See"
description: "Separate negotiated dialect, encryption policy, and protection observed on file operations using SMB headers and endpoint records."
category: network
tags: [SMB, SMB Encryption, Windows Security, Packet Capture, Blue Team, DFIR]
level: Beginner
updated: "2026-12-02"
translation_url: /ko/wiki/smb3-encryption-evidence/
---

A network sensor shows a large SMB flow after a workstation accesses a shared folder. The file server requires encryption for the share and the sensor sees no file names. What can you report? Start with three independently scoped facts: the version the peers selected, the policy that applied, and the format of the messages you actually captured. For the connection sequence, start with [SMB security fundamentals]({{ '/wiki/smb-security/' | relative_url }}).

## 1. Recognize the layers of protection

SMB, or Server Message Block, carries operations such as opening and reading a file on a shared network resource. A **dialect** is the protocol version that the two peers select. A **session** is an authenticated context. A **tree connection** joins that session to a particular share. Encryption can be required at different scopes, including the server or individual share. Windows also supports client-side requirements. Record the scope because more than one share can use a session.

| Mechanism | What it protects | What you can infer |
|---|---|---|
| Dialect negotiation | Selects a version and, where applicable, capabilities such as an encryption cipher. | SMB 3.1.1 identifies a dialect. To assert encryption, examine the applicable policy and the operation itself. |
| SMB 3.1.1 preauthentication integrity | Binds the negotiation and session setup transcript to key derivation. | Supports detection of handshake tampering. Initial negotiation messages can still be visible. |
| SMB message signing | Detects in-transit modifications using session-derived key material. | Ordinary signed SMB messages can be decoded on a visible TCP path. Signing supplies integrity. |
| SMB 3 encryption | Authenticated encryption protects the inner SMB header and message body in transit. | A decoded encryption transform is evidence about the observed message. Its outer session ID is visible on direct TCP, while inner command and file data require endpoint evidence or authorized decryption. |
| SMB over QUIC | A TLS 1.3-protected QUIC transport carries SMB, ordinarily over UDP 443. | A passive capture at the tunnel boundary cannot show the inner SMB protection state. Verify the SMB transport at the endpoint because UDP 443 is also used by other protocols. |

**Compression** reduces size. It can be used with encryption, in which case the sender compresses first. An outer compression header by itself supplies no confidentiality. SMB encryption protects data on the wire. File permissions, endpoint protection and encryption at rest are separate controls.

## 2. Follow one encrypted file read

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/smb3-encryption-evidence.svg' | relative_url }}" width="360" height="302" alt="SMB peers first negotiate and establish a session. A passive TCP capture can see the outer encryption transform and session ID of a protected message. File operation details are checked at the endpoints.">
  <figcaption>Direct SMB over TCP. The initial handshake, encrypted operation and endpoint evidence each answer a different question.</figcaption>
</figure>

In a fictional lab, workstation `WS-LAB` negotiates SMB 3.1.1 with `FS-LAB` over TCP 445 and authenticates. It connects to the `Reports` share, where the server requires encryption. During a read of an approved practice file, the client snapshot reports `Encrypted=True` for that share. In the relevant reassembled TCP stream, the sensor sees an encryption transform whose first SMB bytes are `FD 53 4D 42`. The inner command, tree identifier and read data are encrypted. The transform still exposes an outer session ID and original message size. Size and timing can help correlate observations, but do not identify a file or measure its exact transferred bytes. Inspect authorized host records for the share and file activity.

Three leading identifiers are useful at the **start of the decoded SMB message**, after transport framing, rather than at an arbitrary offset in a packet: `FE 53 4D 42` for an ordinary SMB2 header, `FD 53 4D 42` for the SMB 3 encryption transform, and `FC 53 4D 42` for an SMB 3.1.1 compression transform. Treat them as structural clues within a reassembled protocol decode. An isolated byte match or an ordinary setup message on the same connection does not settle how a later file operation was protected.

## 3. Collect, detect and respond

1. **Scope the expected policy.** Record server and client builds, share and server settings, effective client policy or UNC path requirements, and the time the settings applied. Older Windows releases support server/share encryption, and Windows 11 24H2 and Windows Server 2025 introduce a global client requirement administrators can enforce. Read the effective setting for the host and time in question. An approved legacy peer that lacks support can fail when encryption is required.
2. **Collect the right flow.** Preserve both directions on the relevant segment with enough snapshot length and TCP reassembly. Record UTC, capture loss, observed points, client and server addresses and ports, plus stream and session context. SMB Multichannel can carry one session over multiple connections. Account for additional interfaces, and check transport before comparing TCP with QUIC or RDMA. In Wireshark, `tcp.port == 445 && smb2.header.transform.flags.encrypted == 1` locates decoded flagged transforms on default-port TCP. The field is documented for versions 3.4.0–4.6.10. Clear the transform filter to review setup and surrounding traffic. A negative result only describes the capture and decoder.
3. **Test the policy with matched evidence.** One decoded unencrypted file operation on a path believed to require encryption deserves a check of host identity, share scope, capture time, policy deployment and which peer served the request. Exposure is possible when a connection uses unencrypted SMB across a segment readable by others, including when messages are signed. An encrypted transfer can still carry misuse by a valid account. Correlate SMB flows with approved server inventory and endpoint logs. If authorized-use questions remain, consult the server's [Windows file-share audit evidence]({{ '/wiki/smb-file-audit-evidence/' | relative_url }}), identity logs and endpoint records. A 5145 event requires applicable Detailed File Share auditing and indicates an access check. Bytes on the wire and that event together still do not prove a named file was copied.
4. **Respond based on the verified failure.** Preserve the configuration and traffic evidence first. Review unprotected segments and incompatible peers with service owners. Test enforcement on an approved client/share pair before rolling it out broadly. If account or file misuse is corroborated, scope affected sessions and coordinate access containment while retaining the endpoint and audit records.

For an authorized read-only snapshot, run the client command on the Windows SMB client in the relevant user/logon context while the connection is active. Run the server command on the file server with rights to query the share. The example share name is fictional. Record the query time separately and check server-wide settings even if a share-level flag is false.

```powershell
Get-SmbConnection |
    Select-Object ServerName, ShareName, UserName, Dialect, Encrypted

Get-SmbShare -Name 'Reports' |
    Select-Object Name, ScopeName, EncryptData
```

On a supported Windows 11 24H2 or Windows Server 2025 client, `Get-SmbClientConfiguration | Format-List -Property RequireEncryption` reads the global setting. A snapshot taken after an incident cannot reconstruct a closed connection. Blank property output should prompt a check of the build, cmdlet schema and collection context.

## 4. Offline practice · Classify seven evidence sets

Download <a href="{{ '/assets/labs/smb3-encryption-evidence/smb-observations.csv' | relative_url }}" download>smb-observations.csv</a> to an authorized environment with Python 3. Each fictional row summarizes already correlated observations for one case. The selected case G has optional server policy and observed encryption. In F the endpoint says encryption was active, but the operation did not appear in the capture. The columns for dialect and client state are retained for analyst context. The script deliberately bases its network verdict on transport, phase and observed PDU identifier, using server policy only to flag a possible mismatch. It does not parse packets, validate cryptography or infer a file outcome.

Save this code as `review_smb.py` alongside the CSV. Run `python3 review_smb.py smb-observations.csv`.

```python
import csv
import sys


def classify(row):
    if row["transport"] == "quic":
        return "check-inner-smb-at-endpoint"
    if row["transport"] != "tcp445":
        raise ValueError("unsupported transport")
    if row["phase"] == "setup":
        return "setup-outside-operation-sample"
    if row["phase"] != "operation":
        raise ValueError("unsupported phase")
    if row["pdu_id"] == "fd534d42":
        return "smb-encryption-observed"
    if row["pdu_id"] in {"fe534d42", "fc534d42"}:
        if row["server_policy"] == "required":
            return "review-policy-and-correlation"
        return "operation-without-smb-encryption"
    if not row["pdu_id"]:
        return "operation-not-observed"
    raise ValueError("unexpected SMB identifier")


def main(path):
    with open(path, newline="", encoding="utf-8") as file:
        decisions = [(row["case"], classify(row))
                     for row in csv.DictReader(file)]
    for case, decision in decisions:
        print(case, decision)


if __name__ == "__main__":
    main(sys.argv[1])
```

| Case | Expected label | Reason |
|---|---|---|
| A | `setup-outside-operation-sample` | Setup does not establish file protection. |
| B, G | `smb-encryption-observed` | The decoded operation has an outer encryption transform. Policy is separate. |
| C | `review-policy-and-correlation` | The observed operation conflicts with the claimed requirement. |
| D | `operation-without-smb-encryption` | The outer transform is compression on this direct TCP sample. |
| E | `check-inner-smb-at-endpoint` | The outer QUIC transport leaves the inner format unobserved. |
| F | `operation-not-observed` | The missing PDU is a gap in capture evidence. |

If B and G disagree, trace how you used `server_policy`. If A is classified as unencrypted file traffic, check `phase`. For a control, change case B’s `pdu_id` to `zz` in a separate copy and run again. The script rejects an unexpected identifier before printing verdicts. The published dataset and this invalid-identifier control were tested with Python. Windows commands and Wireshark fields were checked against official documentation.

## 5. Review questions and completion

1. **You see SMB 3.1.1 and a visible SESSION_SETUP message. Is encryption broken?** Neither establishes the form of later file messages. Locate a relevant decoded operation or obtain contemporaneous endpoint evidence.
2. **The capture shows an encryption transform and 40 MB in the flow. Which file was copied?** The capture alone cannot identify a particular file. Compare endpoint evidence for the action and path, and account for concurrent traffic and protocol overhead.
3. **The share requires encryption but a decoded READ on TCP shows an ordinary header. Is that proof a control was bypassed?** It proves what the sensor decoded at that point, conditional on a correct stream decode. Verify the share mapping, server identity, transport and effective policy at that time before concluding the control failed.

Finish by reproducing the seven labels and the invalid-identifier rejection. For cases C and F, name one additional source that could resolve the uncertainty. Continue with [Windows File Share Auditing]({{ '/wiki/smb-file-audit-evidence/' | relative_url }}).

## Official references

Reviewed December 2, 2026. Dates and versions indicate the applicable specification or product documentation.

- SMB 3.x encryption transform format and construction. Header section updated February 2023, encryption procedure updated March 2024. [MS-SMB2 §2.2.41](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/d6ce2327-a4c9-4793-be66-7b5bad2175fa), [§3.1.4.3](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/24d74c0c-3de1-40d9-a949-d169ad84361d)
- SMB 3.1.1 unchained compression header. [MS-SMB2 §2.2.42.1](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/793db6bb-25b4-4469-be49-a8d7045ba3a6)
- Windows SMB protection and the global encryption requirement supported on Windows 11 24H2 and Windows Server 2025 or later. [Interception defenses](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-interception-defense), [Client encryption requirement](https://learn.microsoft.com/en-us/windows-server/storage/file-server/configure-smb-client-require-encryption)
- Windows Server 2025 SMB PowerShell module and current Windows SMB over QUIC documentation. [Get-SmbConnection](https://learn.microsoft.com/en-us/powershell/module/smbshare/get-smbconnection?view=windowsserver2025-ps), [Get-SmbShare](https://learn.microsoft.com/en-us/powershell/module/smbshare/get-smbshare?view=windowsserver2025-ps), [SMB over QUIC](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-over-quic)
- SMB2 display fields and their availability by release. [Wireshark display-filter reference](https://www.wireshark.org/docs/dfref/s/smb2.html)

[Compare Windows SMB signing policy with active connection evidence]({{ '/wiki/windows-smb-signing-evidence/' | relative_url }}).
