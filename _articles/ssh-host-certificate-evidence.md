---
title: "OpenSSH Host Certificates · Verify the Server Name, CA and Validity"
description: "Trace OpenSSH host certificate trust and reproduce five server verification outcomes without opening a network listener."
category: network
tags: [SSH, OpenSSH, Cryptography, Certificates, Network Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-04"
translation_url: /ko/wiki/ssh-host-certificate-evidence/
---

**Learning goal.** Explain which public key and host name an OpenSSH certificate binds, how the client decides to trust the server, and which record shows any later user authentication. Start with [SSH host key evidence]({{ '/wiki/ssh-host-key-evidence/' | relative_url }}) and compare [SSH user certificates]({{ '/wiki/ssh-user-certificate-evidence/' | relative_url }}).

## 1. Why certify a host key?

An SSH server proves possession of its **host private key** during key exchange. With raw-key pinning the client keeps a particular **host public key** in `known_hosts`. In a fleet of hosts, distributing each replacement key can be cumbersome. An OpenSSH **host certificate** binds a host public key to names and other attributes in a statement signed by a **host CA**. Clients that already trust the CA within the relevant scope can authenticate a newly certified key without enrolling that raw key individually. OpenSSH defines its own certificate format.

| Item | Held or checked by | Job in the decision |
| --- | --- | --- |
| Host private key | Server | Proves the server controls the certified public key |
| Host certificate | Issued by the CA, presented by the server | Contains the public key, host principals, serial, key ID, validity and signature |
| Host CA private key | Issuing system | Signs certificates. It should remain off ordinary hosts |
| CA trust entry | Client's `known_hosts` | An `@cert-authority` line associates a CA public key with a host pattern |
| User credential | Client, evaluated by server | Used separately when deciding whether the user may log in |

A **principal** is an identity named in the certificate. For host certificates it is a host name or permitted pattern, subject to the client's match rules. A key ID is a label supplied at signing. Use the CA identity and serial together when investigating issuance, and preserve the exact principal and validity interval. OpenSSH clients can validate against a `HostKeyAlias` if configured. Check that value separately from the address the transport reached.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/ssh-host-certificate-evidence-en.svg' | relative_url }}" alt="A host CA signs a host public key and allowed names. The server presents the certificate and proves key possession. The client checks CA, name, validity and applicable revocation before user authentication.">
  <figcaption>Certification establishes which host names a key may represent. The live exchange supplies proof that the peer holds that key.</figcaption>
</figure>

## 2. Trace a normal connection

Imagine clients are meant to reach `backup.lab.example`. The server configures a private `HostKey` and a matching public `HostCertificate`. The certificate is a host certificate, is valid for the current time and identifies `backup.lab.example`. The client already has a scoped `@cert-authority` entry with the approved host CA public key. That trust anchor was distributed through an approved channel.

During key exchange the client receives the certificate and a signature made with the host private key. It evaluates the relevant CA trust entry, certificate signature, host name, validity and configured revocation information. Its policy also governs algorithm selection. When the checks succeed, it can continue to user authentication. A missing or refused user credential can still cause the SSH connection to fail at that later stage.

| Symptom | Check first | What remains open |
| --- | --- | --- |
| No matching CA | Client's effective trust files, host pattern and observed signing-key fingerprint | Wrong CA and correct CA outside the pattern can look the same |
| Name is not a listed principal | Effective host name or `HostKeyAlias` and the presented certificate's principals | An approved alias change or the wrong certificate can explain a mismatch |
| Expired or not yet valid | Client clock and the signed validity interval | Check time zone and verified time evidence before attributing a bad issuance |
| Host accepted, user denied | Whether the trace reached user authentication after the host checks | Account or credential authorization still needs its own investigation |

A verbose message that a CA key was found is intermediate evidence. In the lab, the wrong-principal and expired cases can show that message before rejection. General deployments can have other configured trust mechanisms, including separately enrolled plain host keys. Verify the mechanism that actually succeeded.

## 3. Collect evidence and respond

1. **Identify the client trust decision.** Record the requested name, effective host key alias, destination and port, expected CA and UTC time. Preserve the negotiated host-key algorithm, presented leaf fingerprint, signing CA fingerprint, serial, key ID and final outcome. Debug logs may include usernames and internal names. Keep them within the approved collection scope.
2. **Compare with issuance and server inventory.** Correlate the observed certificate against the protected CA issuance record and configuration rollout. On an authorized host, use the public certificate inventory and verify the pairing of `HostKey` and `HostCertificate`. Renewals and rebuilt servers can change the certificate or leaf key as part of normal operations. A signature from an unapproved issuer or an unexpectedly broad trust scope needs separate verification.
3. **Detect discrepancies in the right place.** Compare issuance with approved host names, CA fingerprint and validity policy. Correlate client verification failures by service, expected name and rollout time. A wrong destination, expired certificate, stale trust bundle or unauthorized issue can share symptoms. A trusted issuer allowed to sign too broadly widens the effect of an issuance error or compromised signing key.
4. **Handle a corroborated incident.** Preserve the presented certificate, client policy and issuance history. Investigate whether the leaf or CA key is affected. Coordinate certificate or key rotation and client trust changes under the incident procedure. Verify propagation and, where configured, effective revocation. Avoid replacing trust entries based solely on an unexpected server presentation.

To inspect a public certificate file obtained through an approved source, run:

```bash
ssh-keygen -L -f host-cert.pub
```

Check certificate type, signing CA fingerprint, principals, serial and validity. Use OpenSSH with certificate support and the actual path of the exported public certificate. Listing the object does not demonstrate that a particular client accepted a live server.

## 4. Isolated lab · five host decisions

Download <a href="{{ '/assets/labs/ssh-host-certificate-evidence/host-certificate-lab.py' | relative_url }}" download>host-certificate-lab.py</a> to an environment you control. Use Python 3.8 or later, a writable Linux `/tmp`, and OpenSSH `ssh`, `ssh-keygen` and `sshd` in PATH. The server package must be able to run in inetd mode (`sshd -i`) under the lab account. Package prerequisites for running sshd can differ.

```bash
python3 host-certificate-lab.py --trace
```

The script creates short-lived lab keys, certificates and trust files in a temporary directory. The client talks to an sshd subprocess over standard I/O through its lab-specific proxy configuration. It opens no listening port, resolves no external host name, uses no user credentials, and permits only the certificate host-key algorithm in these test connections. It does not modify the system SSH service or trust store. The server then denies user authentication on purpose.

| Case | Expected host result | What distinguishes it |
| --- | --- | --- |
| `matching-ca-and-name` | Accepted | Client reaches user authentication, then shows permission denied |
| `different-ca` | Rejected | Trusted public key differs from the real signing key |
| `outside-ca-scope` | Rejected | Correct CA exists in the test file under a different host name |
| `wrong-principal` | Rejected | Correct CA is found, then principal validation fails |
| `expired` | Rejected | Correct CA is found, then validity validation fails |

All five processes return failure to the shell in this exercise. The script checks **where** the failure happened. If a package cannot start sshd, read the startup diagnostic and use a supported lab environment. If the trace text differs by release, compare the stage manually. Check the system clock for validity errors. Temporary keys are only for the exercise.

**Verification scope.** OpenSSH 10.0p2 on Linux executed all five host checks and `ssh-keygen -L` against a generated public certificate. The stdio test verifies client host authentication decisions. A production TCP service, a successful user login and revocation distribution are outside the executed lab.

## 5. Check your reasoning

1. **The CA key is found. Has the host passed validation?** Check the final host decision and whether the client proceeded to user authentication. Name and validity checks can still reject it.
2. **The certificate is valid for `other.lab.example`. Will it work for the backup name?** Verify the effective client name and principal match, along with the CA pattern. An approved host alias is a policy choice to verify independently.
3. **The client accepts the host but the user gets permission denied. What should you inspect?** Preserve the successful host check and investigate user policy and authentication logs separately.

**Completion criteria.** Reproduce the five cases and explain the difference between CA trust, host-name validity and user authorization. Write an investigation note containing the expected name, observed principal, CA fingerprint, validity and the last verified stage.

## Official references

Reviewed 2026-12-04 against the published OpenSSH manuals. Execution used portable OpenSSH 10.0p2 as packaged by Debian.

- OpenSSH certificate issuance and public certificate display. [ssh-keygen(1)](https://man.openbsd.org/ssh-keygen)
- Client host name, `HostKeyAlias` and host key policy. [ssh_config(5)](https://man.openbsd.org/ssh_config)
- Server `HostKey` and `HostCertificate`, inetd mode and `known_hosts` markers. [sshd_config(5)](https://man.openbsd.org/sshd_config) · [sshd(8)](https://man.openbsd.org/sshd.8#SSH_KNOWN_HOSTS_FILE_FORMAT)

## Continue learning

[OpenSSH Agent Forwarding Evidence]({{ '/wiki/ssh-agent-forwarding-evidence/' | relative_url }}) explains how to connect intermediate-host socket evidence with authentication at the destination.
