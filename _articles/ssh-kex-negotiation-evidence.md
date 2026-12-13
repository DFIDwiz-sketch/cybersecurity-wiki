---
title: "SSH Key Exchange Negotiation · Verify the Chosen Algorithm"
description: "Distinguish supported, configured and negotiated SSH algorithms, then verify hybrid and classical exchange in an isolated OpenSSH lab."
category: network
tags: [SSH, OpenSSH, Cryptography, Network Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-13"
translation_url: /ko/wiki/ssh-kex-negotiation-evidence/
---

One SSH client shows a post-quantum warning. Another client says it has no matching key exchange method. An inventory report lists a hybrid algorithm on both machines. Each observation describes a different part of the connection. This chapter shows how to identify the algorithm actually selected and the stage at which a connection stopped. Read [SSH host key evidence]({{ '/wiki/ssh-host-key-evidence/' | relative_url }}) first if you need the distinction between the server identity and a user's login credential.

## 1. Separate the four decisions

**Key exchange** (KEX) establishes shared secret material and binds it to the handshake. The resulting session keys protect traffic. **Host authentication** lets the server sign the handshake and prove control of its host key. The client must also check that this key or certificate belongs to the intended server. **Transport encryption and integrity** use derived keys for the byte stream. **User authentication** takes place after transport setup and determines whether the client can log in as the requested account.

| Decision | OpenSSH evidence | What the evidence does not establish |
| --- | --- | --- |
| Key exchange method | `KexAlgorithms`, runtime `kex: algorithm:` | Host identity or account access |
| Server host signature | `HostKeyAlgorithms`, runtime `kex: host key algorithm:` | That the signing key is trusted for this host |
| Encryption and integrity | Negotiated ciphers and, depending on cipher, separate MACs or integrated authenticated encryption | Whether user authentication succeeded |
| User authentication | Successful or failed authentication and session records, effective `PubkeyAcceptedAlgorithms` when public keys are used | A successful login alone does not demonstrate that commands ran. |

**Hybrid KEX** combines two key-agreement components, for example ML-KEM and X25519 in `mlkem768x25519-sha256`. It is designed to protect the agreed secret if one component's security assumptions fail and the combination still holds. SSH key exchange and signatures have separate algorithm choices. A hybrid KEX with an Ed25519 host signature is possible and does not establish use of a post-quantum signature. Conversely, a classical KEX can still provide a valid authenticated connection under the site's policy.

## 2. Follow the negotiation

<figure>
  <img src="{{ '/assets/diagrams/ssh-kex-negotiation-evidence-en.svg' | relative_url }}" alt="Client and server propose algorithms, choose key exchange and a server signature, verify the server identity, and only then proceed to user authentication." width="460" height="390">
  <figcaption>Figure 1. A join across key exchange and host identity is needed before interpreting login evidence.</figcaption>
</figure>

After protocol identification, both peers send `SSH_MSG_KEXINIT` with ordered name lists. In the ordinary host-authenticated exchange in this lesson, the client preference determines the first shared KEX choice that also satisfies the method's host-key requirements. The host-key algorithm and directional transport choices are negotiated separately. The peers derive keys, verify the exchange and switch to them. The server identity must be validated before user credentials are offered. A failure to find any common KEX stops the connection before an account login can be evaluated.

A test client's ordered list is `mlkem768x25519-sha256,curve25519-sha256`. The server offers both and provides an Ed25519 host key. The client selects the hybrid and verifies the known host key. Now reverse the **client** list and keep the server list unchanged. Both still support the hybrid, but the client selects the classical method. If the client offers only the hybrid while the server offers only the classical method, the two lists do not overlap. The lab below measures those three outcomes directly.

| Observation | Question it can answer | Where to look next |
| --- | --- | --- |
| `ssh -Q kex` | Which methods the installed client binary recognizes | Effective client policy and target |
| `ssh -G -F /dev/null kex-lab.invalid` | What the client prints for an isolated configuration using built-in settings | Actual client configuration, package defaults and destination-specific options |
| `sshd -T` with the deployed configuration and applicable connection context | Effective server configuration recognized by that binary | Host-key availability, running instance and startup arguments |
| A fresh session's debug output | What was proposed and selected for this attempt, or why it stopped | Host trust, user authentication and service-side logs for the same connection |

The client commands can run without connecting to a server. For the fixture, `-F /dev/null` omits production configuration and its conditional directives. To investigate the running server, use authorized read access and the service's actual configuration path. Where `Match` rules are applicable, OpenSSH's test mode can evaluate supplied connection parameters with `-C`. Reusing a multiplexed session can skip a fresh negotiation and does not test the current KEX path.

## 3. Investigate unexpected choices without changing trust

OpenSSH enabled hybrid post-quantum key exchange by default in 9.0, introduced `mlkem768x25519-sha256` in 9.9, and made it the preferred default in 10.0. OpenSSH 10.1 introduced a default warning when a classical key exchange is selected. Those are upstream release milestones. Distribution policy, version and explicit settings determine a particular system's effective lists. A warning indicates the selected KEX property, not a failed host identity check or proof of an interception. Long-lived confidential traffic may warrant investigating a classical selection because traffic captured now could be targeted for future decryption.

- **Preserve the evidence.** Record client version, server version as corroborated by host inventory, destination and route, UTC time, offered and chosen algorithms, host fingerprint, and authentication result where available. Capture verbose client output on a fresh authorized test attempt. Restrict it because it can reveal usernames, internal paths and endpoint names.
- **Compare with the expected endpoint.** Verify the host key with independent provisioning or CA evidence and check whether there is a jump host, proxy or alternate IP. A configured client list does not prove that an expected endpoint answered. An inventory supported-algorithm report does not prove what the running peer offered.
- **Investigate deviations.** Correlate new classical choices or no-common-method errors with an approved rollout, package change, config drift or wrong routing. A passive trace of the initial unencrypted `KEXINIT` can show proposals if both directions are captured and prior encapsulation permits inspection. It does not show later user-authentication outcomes or encrypted rekey proposals.
- **Respond through the configuration owner.** Preserve old and new effective policy, update peers on the supported path, and test a fresh connection alongside a known-good control. Use approved host trust throughout. Changing host verification or relaxing algorithms to make a test pass changes what the result can show.

## 4. Isolated lab · Three actual OpenSSH handshakes

Use an authorized Linux test environment with Python 3.9 or later and OpenSSH client and server tools. Both OpenSSH binaries must support the two selected methods, as in OpenSSH 10.0. The package's normal runtime prerequisites for `sshd` must be in place. Download the <a href="{{ '/assets/labs/ssh-kex-negotiation-evidence.py' | relative_url }}" download>Python lab file</a> and run it from its folder.

```sh
python3 ssh-kex-negotiation-evidence.py
```

The script creates a throwaway host key and a separate known-hosts file in a temporary directory. It launches a local `sshd -i` through pipes using `ProxyCommand`. It opens no network listener, needs no external host, and offers no user credentials. The host key is checked strictly against the lab file. The command string at the end of the client request does not run because user authentication is never granted.

| Case | Evidence expected |
| --- | --- |
| Both offer hybrid first | `mlkem768x25519-sha256`, Ed25519 host signature, host key matches, then a deliberate login denial |
| Client offers classical first; server list unchanged | `curve25519-sha256`, the same host signature and trust check, then a deliberate login denial |
| Client offers hybrid only; server classical only | No shared key exchange, before host identity or user authentication can be checked |

Expect `3 isolated SSH handshake checks matched`. The client exits with a failure status by design in all cases. The script distinguishes handshake success followed by authentication refusal from a KEX failure. For a control, change the client argument of the second `handshake(...)` call in a copy to `offered` while keeping its expected result `CLASSICAL`. That case must report a mismatch. If startup fails, inspect the test daemon's error, installed paths and package runtime setup. If only the KEX case fails, compare the effective lists and algorithm availability. This was executed with Debian OpenSSH 10.0p2 and Python 3.12.16. Other packages' daemon setup and the 10.1 warning were reviewed from documentation.

## 5. Check your reasoning

1. **Both binaries support the hybrid, but a session uses X25519. How can that happen?** The effective lists and order control the choice. Compare client order and what the running server offered.
2. **The trace selected a hybrid and validated the known Ed25519 host key. Did the user log in?** Those observations concern transport and host identity. Check the subsequent authentication and session records.
3. **No common method is reported. Does editing the known-hosts file address that stage?** The peer lists failed before host identity was checked. Diagnose algorithm scoping and version compatibility first.

You have completed this chapter when you can explain the three handshake outcomes, reproduce the changed control, and identify which evidence would prove an actual user login. Continue with [OpenSSH user certificate evidence]({{ '/wiki/ssh-user-certificate-evidence/' | relative_url }}).

## Official references

Reviewed December 13, 2026. RFC 4253 (January 2006) describes the transport handshake. RFC 9142 (January 2022) updates key-exchange recommendations. OpenSSH's upstream manuals and release notes describe version-specific defaults and controls.

- IETF SSH transport and key-exchange guidance. [RFC 4253 §7.1](https://datatracker.ietf.org/doc/html/rfc4253#section-7.1) · [RFC 9142](https://www.rfc-editor.org/rfc/rfc9142.html)
- OpenSSH post-quantum rollout and release details. [OpenSSH post-quantum cryptography](https://www.openssh.org/pq.html) · [Release notes](https://www.openssh.org/releasenotes.html)
- Official OpenSSH manuals for capability queries, configuration and connection-specific test mode. [ssh](https://man.openbsd.org/ssh) · [ssh_config](https://man.openbsd.org/ssh_config) · [sshd](https://man.openbsd.org/sshd)
