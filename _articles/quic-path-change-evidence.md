---
title: "QUIC Path Changes · Verify Connection Continuity"
description: "Distinguish migration, NAT rebinding and new connections using packet observations, endpoint traces and an offline evidence exercise."
category: network
tags: [QUIC, HTTP3, Network Security, Packet Analysis, Blue Team, DFIR]
level: Beginner
updated: "2026-12-07"
translation_url: /ko/wiki/quic-path-change-evidence/
---

**Learning path** · [QUIC and HTTP/3 evidence]({{ '/wiki/quic-http3-evidence/' | relative_url }}) → QUIC path changes → [Community ID and network correlation]({{ '/wiki/community-id-evidence/' | relative_url }}).

A sensor observes UDP/443 traffic first from `192.0.2.20:54123` and then from `198.51.100.72:60001`. A new source address could mean a new connection. QUIC can also keep an existing connection when a client changes access networks, or when a NAT changes its external address or port. Start by describing the observed change, then determine what each source can verify.

## The connection and the network path

A **five-tuple** is the source and destination IP addresses and ports plus the transport protocol. It describes traffic at a particular observation point. A QUIC **connection ID (CID)** is an endpoint-issued value that helps packets find the right transport state. For packets sent toward a server, the destination CID (**DCID**) tells the server which of its issued identifiers is being used. CIDs can rotate during the same connection, and the two directions may use different IDs. A **path** is a route between a pair of local and peer addresses as seen by an endpoint. The tuple is the visible address-and-port part of that observation.

| Evidence | What it supports | Limit |
|---|---|---|
| IP/UDP tuple and time | A sensor saw packets with these addresses and ports | It cannot determine transport continuity or distinguish an access-network switch from NAT rebinding. |
| QUIC DCID in one observed direction | A possible association when it is consistently decoded and the identifier, destination and capture context agree | CIDs can change or be absent. A matching value is a lead, and changed values can still belong to one connection. |
| Trusted endpoint connection trace | The endpoint attributes observations to a specific connection within that trace scope | A connection label from a different listener, process or trace namespace needs a separate mapping. |
| Endpoint path-validation result | The endpoint checked reachability on the candidate path | It does not record who used the device, why the path changed, or whether application requests continued. |
| Application access or trace log | Requests or streams tied to an application outcome | Establish the application-to-connection mapping. A transport ID is not a request ID. |

The short QUIC header does not encode a DCID length field. A parser needs valid context to identify the boundary. Long headers carry explicit lengths. Record the protocol version, direction and capture coverage. Do not treat undecodable bytes, a zero-length CID, or a missing packet as a CID change.

<figure>
  <img src="{{ '/assets/diagrams/quic-path-change-en.svg' | relative_url }}" alt="One QUIC endpoint trace links an original tuple and a candidate tuple. The endpoint records path validation separately; the analyst verifies application activity as independent evidence.">
  <figcaption>The endpoint can link two paths to one connection while reporting reachability for each path separately.</figcaption>
</figure>

## What happens when a path changes

1. QUIC v1 permits active migration after the handshake is confirmed, subject to transport parameters and peer behavior. **Active migration** is an endpoint choosing a new local address, such as a phone moving from Wi-Fi to cellular. **NAT rebinding** occurs when a network device changes the external mapping. It can change just the port, or the IP address as well. The `disable_active_migration` parameter restricts deliberate address changes in the documented scope. NAT mappings can still change.
2. When an endpoint detects a changed peer address, it validates that address unless already validated. It can send a `PATH_CHALLENGE` and check that a matching `PATH_RESPONSE` is returned. The response is sent on the path on which the challenge arrived. Follow the endpoint’s actual validation decision and its connection lifecycle. A probe failure may leave the old path usable. A positive validation result establishes reachability; it does not on its own prove that application traffic moved.
3. QUIC protects these frames in normal post-handshake packets. A passive header-only sensor cannot read the reachability decision from ciphertext. For transport visibility use authorized endpoint instrumentation and consult its version-specific field definitions. `qlog` is a structured tracing format under IETF development. Instrumentation availability and field names differ across implementations and versions.

In one fictional mobile transition, a server trace records both the Wi-Fi tuple and the cellular tuple under connection `edge-a/conn-7`. The DCID changes from the lab label `cid-a` to `cid-b`; the server records a validated path, and an application trace confirms that a response finishes on that connection. A second example shows only a source-port change and a repeated DCID. That is compatible with NAT rebinding, but without endpoint telemetry it is a candidate association. To confirm *why* the tuple changed, look for an independently recorded client network transition or NAT mapping event.

## Collect, detect and respond

- **Collect paired evidence.** Keep client/server address and port, timestamps, direction, capture span and loss counters. On the server or QUIC load balancer, keep the scoped connection ID or connection mapping, old/new path, validation outcome, and implementation version. At the application layer, keep a request or stream outcome where an explicit correlation is available. Request trace fields or CID labels only where authorized, with scope and retention appropriate to network identifiers.
- **Separate continuity from success.** Group by authorized endpoint and stable connection-record ID, with a time window compatible with the trace lifecycle. Count path attempts and validation failures separately from new connection openings. Use application latency and failed requests to assess impact. If using Zeek, its QUIC analyzer can produce `quic.log` when it recognizes supported observed traffic. A sensor record and a transport endpoint’s state are distinct sources.
- **Investigate failures before attributing cause.** A burst can follow a radio handoff, address translation changes, packet loss or backend routing drift. Scoped spoofing or unwanted traffic can also create new-address observations. Compare service errors, old-path status, load-balancer backend selection and independently observed network changes. A valid CID has no user identity meaning. QUIC’s path validation and anti-amplification limits help constrain traffic toward unverified addresses; a monitor should not treat an unvalidated source as trusted on the strength of the header.
- **Respond to the evidence you have.** On an owned service, reproduce a planned network handoff with authorized client/server telemetry and compare path validation and application outcomes. Scope and preserve uncertain cases instead of counting each source-port change as a fresh intrusion or blocking a broad set of clients.

## Offline lab · review two observations at a time

Download [review-paths.py]({{ '/assets/labs/quic-path-change-evidence/review-paths.py' | relative_url }}){: download="review-paths.py"} and [path-cases.csv]({{ '/assets/labs/quic-path-change-evidence/path-cases.csv' | relative_url }}){: download="path-cases.csv"} into the same authorized training directory. Run with Python 3.8 or later. Every row is synthetic: it combines two one-direction passive observations and, when available, a normalized endpoint trace reference and an endpoint-reported outcome for the candidate path. These columns are not Zeek or qlog fields. The script opens no sockets and reads no packets.

```sh
python3 review-paths.py path-cases.csv
```

| Cases | Expected verdict | Interpretation |
|---|---|---|
| wifi-to-cell / nat-candidate | `same-connection-path-validated` | One endpoint trace links both tuples and validates the new path. The result does not assign a cause. |
| unknown-path-result / unsuccessful-probe | `same-connection-path-unresolved` / `same-connection-path-failed` | Continuity evidence is present. The outcome of the candidate path is unknown or failed. |
| distinct-connections | `distinct-endpoint-connections` | The same logger attributes these observations to separate connections despite a reused tuple. |
| passive-match | `passive-candidate-only` | Matching DCID on changed tuples suggests an association only. |
| passive-changed / passive-reused-tuple | `continuity-unresolved` | A changed CID or unchanged tuple does not settle continuity. |
| other-logger | `different-logger-scopes` | The same local label can refer to different things across loggers. |

If the parser reports an error, verify the filenames, CSV columns and the `logger/connection` format. Blank trace references mean absent evidence. Duplicate the input into a second file and blank both trace references and the validation outcome in the Wi-Fi case, writing `unknown` in the validation column. The result should downgrade to `continuity-unresolved` because both the tuple and the CID changed. Matching path events in a production deployment requires known logger scopes, field semantics, and capture timing.

**Validation scope** · The original nine cases and the edited Wi-Fi control ran in Python 3.12 on cloud Linux. Protocol behavior and sensor fields were checked in published specifications and documentation. No QUIC connection, Zeek sensor or deployment was run for this lab.

## Check your reasoning

1. **A source port changes and the same DCID appears. What do you know?** You observed a tuple change and have a candidate association. An endpoint trace can confirm continuity; separate NAT or client records can support the cause.
2. **Can one connection continue after a failed candidate path?** Yes. Confirm whether the endpoint retained the old path or closed the connection.
3. **A new path validates. Did an HTTP request succeed?** Verify application evidence correlated to that transport instance. Validation answers a reachability question.

Finish when you can label five-tuple, DCID and endpoint connection scope, explain each verdict, and name the minimum independent evidence for continuity, cause and user-visible outcome.

## Primary references

Reviewed December 7, 2026. RFC 9000 and 9001 describe QUIC v1 (May 2021). RFC 9312 is informational guidance for network observation (September 2022). Zeek behavior refers to the linked 9.0-series documentation. The qlog event definitions cited here were an Internet-Draft, version 14 of November 2026.

- Connection IDs, address validation and migration, especially sections 5.1, 8 and 9. [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000.html)
- Packet protection and network-side visibility. [RFC 9001](https://www.rfc-editor.org/rfc/rfc9001.html) · [RFC 9312, section 3.5](https://www.rfc-editor.org/rfc/rfc9312.html#section-3.5)
- Endpoint event schema and passive sensor documentation. [IETF qlog QUIC events draft -14](https://datatracker.ietf.org/doc/html/draft-ietf-quic-qlog-quic-events-14) · [Zeek QUIC analyzer](https://docs.zeek.org/en/current/scripts/base/protocols/quic/main.zeek.html)
