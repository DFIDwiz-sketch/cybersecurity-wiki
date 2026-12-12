---
title: "OpenSSH Agent Forwarding · From Socket to Authentication Evidence"
description: "Distinguish client intent, a reachable agent and actual credential use. Evaluate OpenSSH settings and investigate six fictional cases offline."
category: blue-team
tags: [SSH, OpenSSH, Authentication, Audit Logs, Blue Team, DFIR]
level: Beginner
updated: "2026-12-12"
translation_url: /ko/wiki/ssh-agent-forwarding-evidence/
---

A destination records a successful SSH public-key login shortly after an engineer signs in to a jump host. Did the jump host use the engineer's forwarded agent? To answer, separate what the client requested, what the first hop made available and what the destination actually accepted.

[Previous · SSH host identity]({{ '/wiki/ssh-host-certificate-evidence/' | relative_url }}) · [Next · SSH user certificates and revocation]({{ '/wiki/ssh-user-certificate-evidence/' | relative_url }})

## 1. What an SSH agent does

An **agent** holds or mediates access to loaded signing identities, for example a software key or one backed by a hardware device. SSH programs find the agent through a **Unix-domain socket**, a local interprocess endpoint identified by `SSH_AUTH_SOCK`. A **fingerprint** identifies a public key. During user authentication the SSH client can ask its agent to produce a signature that proves control of the corresponding identity.

**Forwarding** extends access to the origin agent over an established SSH connection. If the client requests forwarding and the first server permits it for that session, the first hop exposes a session socket. Requests sent to that endpoint go through SSH to the origin agent. The remote host receives access to operations the agent permits. Forwarding itself does not copy private-key material to that host.

| Mechanism | What it changes | Evidence to look for |
| --- | --- | --- |
| Local agent | A local client can ask an agent for signing operations. | Local process and socket context. |
| Agent forwarding | A first-hop session can reach the origin agent through an SSH channel. | Effective settings, session or channel evidence and the socket's owner and lifetime. |
| `ProxyJump` | Relays the connection to the destination through a jump host. The initiating client authenticates to the destination. | The jump path and the end-to-end SSH client evidence. It does not by itself enable agent forwarding. |
| Direct key-file or hardware use | An SSH client uses a key file or supported signing provider directly. | Host and client context, where collected. A destination fingerprint can match even without an agent. |

<figure>
  <img src="{{ '/assets/diagrams/ssh-agent-forwarding-en.svg' | relative_url }}" alt="A jump-host session sends a signing request through its forwarded socket to the origin agent. The destination verifies the signature while the key remains at the origin.">
  <figcaption>The origin agent performs the signing operation. For the destination, the result is public-key authentication. <a href="{{ '/assets/diagrams/ssh-agent-forwarding-en.svg' | relative_url }}">Open the full-size diagram</a>.</figcaption>
</figure>

## 2. Follow a normal session

In this fictional incident review, an engineer's approved change window starts at 07:00 UTC. A workstation opens an SSH session to `bastion.example` at 07:01. The workstation's effective configuration requests agent forwarding for that host and the bastion's session policy permits it. The bastion exposes a socket for that session.

At 07:02, a process on the bastion initiates a connection to `deploy.example`. If its client uses the forwarded agent, a signature request traverses the first connection and a signature comes back. The destination validates the user and key under its own policy. A destination record of the accepted public-key fingerprint, if logged, supports use of that credential. To attribute the operation to the forwarded socket, an investigator still needs a contemporaneous client, socket or channel observation tied to that session.

A successful SSH login can also be followed by a failed command or no commands. Answer questions about subsequent activity with independently collected command, process, subsystem or application records.

## 3. Risk and control points

A process that can reach a forwarded socket may be able to ask the origin agent to authenticate with loaded identities. This risk matters on shared or compromised intermediaries, including where a sufficiently privileged process can reach another session's socket. The agent's own confirmation, lifetime or destination restrictions may constrain requests. An identity listing alone does not demonstrate that a later signing request would be allowed.

- The OpenSSH client defaults to `ForwardAgent no`. Review effective per-host settings. A broad rule placed early can win because the first value obtained for a directive applies.
- On an OpenSSH server, `AllowAgentForwarding no` can block the built-in channel. The upstream default is `yes`. Review effective configuration for the account and connection, including any matching rules and applicable key restrictions. This control alone cannot remove a shell user's ability to establish independent relays.
- Where you only need a transport hop, evaluate `ProxyJump` without granting the intermediary access to the origin agent. OpenSSH 8.9 added destination constraints for agent keys. For constraints over a forwarded channel, confirm compatible support in the relevant remote SSH client and server. Constraints limit permitted use of the key and still require a trusted deployment.

## 4. Collect, detect and respond

| Observation | What you can say | What to collect next |
| --- | --- | --- |
| `ssh -G` prints `forwardagent yes`. | The reviewed client configuration requests it for that host. | Retrieve the invocation and effective configuration from the relevant time, and check server policy for the session. |
| `SSH_AUTH_SOCK` was set. | The observed process had a path in its environment. | Collect socket type, owner and lifetime, then identify the serving process or SSH channel. Paths can be stale or belong to a locally started agent. |
| `ssh-add -l` returned fingerprints. | The process could query an agent at that time. | Use approved scope and record the diagnostic's time, exit code and output. Check which session owns the endpoint and whether a destination saw an accepted credential. |
| A destination accepted fingerprint F. | The destination reports authentication using that credential. | Correlate the destination account, bastion session and process, and the agent channel. Consider other copies, providers and locally loaded keys. |
| The variable or a log is absent. | The collector lacks that observation at that time. | Check collection scope, permissions, log settings and session cleanup before concluding the channel was unavailable. |

For a hunt, start with bastion-origin public-key logins outside approved access, maintenance or key-use patterns. Collect destination authentication outcomes with timestamp, account, source IP and fingerprint when the implementation, logging and parser provide it. Add first-hop session and process/network evidence with host identity, time and process identity. Compare time zones and clock offsets. NAT, shared jump hosts and overlapping sessions weaken an IP-and-time join. Prefer compatible session or process identifiers and documented socket or channel telemetry. Stock authentication logs can record acceptance without recording how a signature was produced. A version string or an unfamiliar key on its own cannot establish abuse.

Preserve relevant records under incident-handling procedures. Avoid exporting entire process environments when the socket path and selected metadata suffice. If evidence supports unauthorized use, coordinate closure of affected forwarded sessions, targeted credential restriction, and a review of downstream authenticated sessions. Unloading a key or closing a first-hop connection does not retroactively undo actions already taken at the destination. Record which sessions and destinations were actually confirmed.

## 5. Offline validation

Run the [Python lab file]({{ '/assets/labs/ssh-agent-evidence-lab.py' | relative_url }}){: download="ssh-agent-evidence-lab.py" } in a workstation or sandbox you control. It requires Python 3.10 or newer and an OpenSSH client on PATH. It calls `ssh -F` with a temporary controlled configuration and `-G` to print effective options. It opens no SSH connection, starts no agent, and uses no usable credentials. The six socket and destination records are fictional and are never accessed.

```bash
python3 ssh-agent-evidence-lab.py
```

The cloud run used Debian OpenSSH 10.0p2 and Python 3.12.16 and returned `8/8 checks matched (2 configuration, 6 fictional).` One alias resolved to `yes`, the other to `no`. Changing only the first alias's setting to `no` produced a deliberate mismatch and exit 1. If your output differs, check that `ssh` is OpenSSH, that the lab uses its generated file, and that the specific entry comes before the catch-all entry. In ordinary configurations, examine any Included files or Match directives before running a config check.

The fixture with exit 1 includes a stipulated empty-agent reply. In real output, exit 1 means the `ssh-add` command failed and also has other possible causes. Exit 2 indicates the tool could not contact the agent. Record stderr as well as the exit code when interpreting an approved listing. Live agent socket reachability, SSH channel forwarding and destination authentication were reviewed from the OpenSSH documentation.

## 6. Check your understanding

1. **An alias resolves to `forwardagent yes`, but the server blocks forwarding. Was the origin agent exposed by that built-in channel?** No. The client setting describes intent. Server permission and an established channel matter.
2. **What does an existing socket path plus exit 2 establish?** There was a path value, but the query did not reach an agent. Check the path's lifetime, access permissions and session context.
3. **A destination accepted a fingerprint that was also present in a bastion agent listing. Does this identify the signing path?** It gives a correlation lead. Join independent session and socket or channel records and consider other legitimate ways the key can be used.

**Completion criterion.** Pass all eight checks, explain the deliberate failure, and name the missing evidence needed to promote a fictional key-use match to an agent-forwarding finding.

## Official references

Reviewed 2026-12-12. The references describe current upstream OpenSSH manuals and destination constraints introduced in OpenSSH 8.9 (2022). The executed settings checks used Debian OpenSSH 10.0p2.

- [OpenSSH ssh_config · ForwardAgent, configuration ordering and ProxyJump](https://man.openbsd.org/ssh_config)
- [OpenSSH sshd_config · AllowAgentForwarding and session policy](https://man.openbsd.org/sshd_config)
- [OpenSSH ssh-agent · socket and forwarded requests](https://man.openbsd.org/ssh-agent)
- [OpenSSH ssh-add · listing, constraints and exit status](https://man.openbsd.org/ssh-add)
- [OpenSSH agent restriction design and protocol limitations](https://www.openssh.org/agent-restrict.html)
