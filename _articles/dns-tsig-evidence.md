---
title: "DNS TSIG · Trace Authentication and Zone Transfer Decisions"
description: "Distinguish a key lookup failure, MAC mismatch, clock problem and transfer policy denial using DNS evidence and nine offline controls."
category: network
tags: [DNS, DNS TSIG, Network Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-14"
translation_url: /ko/wiki/dns-tsig-evidence/
---

**Learning path** · [SOA serials and zone convergence]({{ '/wiki/dns-soa-serial-evidence/' | relative_url }}) → TSIG transaction authentication · [DNSSEC answer validation]({{ '/wiki/dnssec-validation-evidence/' | relative_url }}).

For write operations, continue with [DNS Dynamic Update and published records]({{ '/wiki/dns-dynamic-update-evidence/' | relative_url }}).

An authorized secondary stopped updating after a key rotation. The primary recorded `NOTAUTH`, and a capture shows a TSIG resource record. The request might have named a retired key, failed integrity checks or fallen outside the permitted time window. Start with the specific authentication result, then verify authorization, transfer completion and the revision served by the secondary.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/dns-tsig-evidence.en.svg' | relative_url }}" width="600" height="420" style="max-width:100%;height:auto" alt="The server checks the TSIG key, MAC, time and MAC length policy before applying zone authorization. When allowed, the receiver checks transfer completion and the revision loaded.">
  <figcaption>Authentication, authorization and completed transfer are separate checkpoints.</figcaption>
</figure>

## What the shared key proves

**TSIG** authenticates individual DNS transactions between systems that share a secret. A **MAC**, or message authentication code, is a value derived from the secret and the authenticated input. Both peers can compute it. A valid MAC indicates that someone holding the secret produced the authenticated input. Attributing it to a specific host or operator also requires knowing where the key was deployed and correlating other records.

A **key name** identifies which secret to use, and the **algorithm** tells the peer how to check the MAC. The TSIG record carries metadata such as `Time Signed` and `Fudge`, the permitted time tolerance in seconds. The record belongs at the end of the additional section. The secret is provisioned out of band and stays off the wire. TSIG supplies no encryption. DNSSEC signatures support public-key validation of DNS data independently of this peer-to-peer transaction authentication. When transfer confidentiality is required, use an approved encrypted transport and verify how both peers are authenticated. A TLS connection authenticating only the server does not authenticate the transfer client.

## Follow a normal transfer

1. The approved secondary needs an incremental update for fictional `training.example.`. It sends an IXFR request using its configured key. The TSIG MAC covers the DNS request and protocol-defined TSIG variables.
2. The receiving primary checks the key name and algorithm, then the MAC, then the time fields, then the permitted truncation policy. The result establishes transaction authentication, after which the primary applies the effective zone and view policy.
3. If allowed, the primary answers. The first signed response binds back to the request by including the request MAC in the authenticated input. A TCP transfer can span several DNS messages. RFC 8945 requires senders to put TSIG on each response message. For legacy compatibility verifiers accept up to 99 intermediate unsigned messages and require TSIG on the first and last. Running authentication covers the sequence, including unsigned messages between signed checkpoints.
4. The secondary verifies and processes the complete transfer, then loads and serves the new revision. A successful first response shows progress. Confirm the transfer outcome and active SOA serial on the intended secondary and view.

For example, the secondary serves serial 41, requests an update, and its inbound log later records a complete transfer. A targeted authoritative comparison then shows serial 42 from both ends. If the secondary still serves 41, investigate acceptance and zone loading with its own logs. The primary's outbound transfer record alone cannot establish the revision the secondary serves.

## Read the error at the right layer

The table describes requests received by a server that handles them itself. A packet can show a DNS header result and a different TSIG error field. Read both.

| Observation | Interpretation | Evidence to check next |
|---|---|---|
| `NOTAUTH` and TSIG `BADKEY` (17) | Unrecognized key or algorithm, or algorithm not implemented. The error response is unsigned. | Check the expected key name, active configuration, destination view and rotation timing. |
| `NOTAUTH` and TSIG `BADSIG` (16) | MAC verification failed. The error response is unsigned. | Check key versions and the matched peer's own validation log. A matching name can point to different key material on the two peers. |
| `NOTAUTH` and TSIG `BADTIME` (18) | A verified request MAC can still fail the time checks. The server signs the error with the request key. | Verify the error and correlate clock and time-source evidence. `Other Data` carries the server's time. A receiver can also reject an earlier signed time when tracking ordering for a key. |
| `NOTAUTH` and TSIG `BADTRUNC` (22) | The MAC length can be valid under the protocol yet shorter than local policy allows. | Check the configured algorithm and truncation policy. Malformed lengths can instead produce `FORMERR`. |
| Verified TSIG and transfer refused | A key can authenticate successfully while the peer lacks transfer permission for the zone or view. | Check effective policy and denial logs before rotating the key or changing clocks. |

An unsigned error in a trace is a diagnostic clue. It cannot by itself authenticate the endpoint that generated the error. A TSIG record being present likewise does not establish that a verifier accepted its MAC. Distinguish captured fields from endpoint-confirmed outcomes.

## Collect, detect and respond

- Preserve the client and server roles, peer endpoints, UTC times, operation, zone, view, reported key identifier, algorithm, DNS RCODE, TSIG error and transfer outcome where available. Use a connection or request context to correlate events. A DNS message ID alone can be reused. For TCP captures, reassemble the transfer and check the first and last DNS messages. When transfer is encrypted, use authorized endpoint logs for the inner DNS view.
- In BIND 9.20.31, check the effective `allow-transfer` at the relevant view and zone. Review the `security`, `xfer-in` and `xfer-out` categories on the appropriate peers where logging is configured and retained. Names, content and verbosity depend on the server and configuration. Preserve sanitized policy and rollout metadata. Exclude shared secret values from captures of configuration, tickets and course material.
- For unexpected `BADKEY` spikes, compare effective key names and policy rollout order. For `BADSIG`, confirm secret-version parity through the authorized provisioning system. For verified `BADTIME`, check clock offset and possible out-of-order arrivals. For a permission denial after authentication, review the zone and policy scope. Avoid widening transfer permissions to diagnose a signing issue.
- A surge in failed requests can reflect stale provisioning or probing. A successful transfer to an unapproved peer is stronger evidence of exposure. Confirm which messages were sent, what the receiver accepted where that evidence exists, and what configuration applied. If compromise is corroborated, coordinate scoped revocation and rotation, preserve records and compare subsequent successful transfers against the approved peer list.

## Authorized offline exercise

[Download the Python exercise]({{ '/assets/labs/dns-tsig-evidence.py' | relative_url }}). Run it with Python 3.10 or later in a directory you control.

```sh
python3 dns-tsig-evidence.py
```

The script computes real HMAC-SHA-256 over fictional JSON with fresh, in-memory secrets. It models key lookup, MAC validation, a time window and zone policy. It sends no DNS traffic and does not implement TSIG wire encoding, truncation, replay tracking or multi-message responses. Nine controls passed in the cloud. Review these three contrasts before changing the inputs.

| Exercise case | Expected result | Reason |
|---|---|---|
| `bad MAC and time` | `BADSIG` | The MAC check precedes time validation. |
| `time at window edge` | Authenticated and allowed | The modeled tolerance includes its endpoint. |
| `valid MAC for unapproved zone` | Authenticated and denied | The authorization result is independent of the MAC. |

If the program cannot be found, verify the download and working directory. If a changed case fails, check which fields are covered by the MAC and whether you recomputed it. The output validates the model only. BIND operation, actual transfer, encrypted transport and wire-level verification were reviewed in documentation.

## Check your understanding

1. **The only clue is `NOTAUTH`. Should you correct time synchronization first?** Find the TSIG error and peer log. Key lookup, MAC, time and policy can fail at different points.
2. **A reply names a real key and says `BADKEY`. Did the reply authenticate the server?** No. Corroborate the unsigned error with trusted endpoint evidence.
3. **The secondary used a valid key and the server logged an outbound transfer. Did serial 42 go live?** Review the receiver's transfer and load result, then verify the served serial for that view.
4. **Can a signed but unencrypted transfer reveal zone contents to an observer?** Yes. TSIG verifies transaction integrity and access still depends on policy. Encryption is a separate transport property.

You have completed the chapter when you can name the earliest evidenced failure, distinguish authentication from authorization and say which source would prove the revision was served.

## Official references

Reviewed 2026-12-14. RFC 8945 replaced the older RFC 2845 and RFC 4635 TSIG specifications. The logging and policy examples are scoped to BIND 9.20.31.

- IETF, RFC 8945 (November 2020), TSIG validation, errors and TCP response chaining. [Protocol details, §5](https://www.rfc-editor.org/rfc/rfc8945.html#section-5)
- IETF, RFC 9103 (August 2021), transfer over TLS and confidentiality. [DNS Zone Transfer over TLS](https://www.rfc-editor.org/rfc/rfc9103.html)
- ISC, BIND 9.20.31, logging categories, transfer policy and view/zone scope. [Configuration Reference](https://bind9.readthedocs.io/en/v9.20.31/reference.html)
