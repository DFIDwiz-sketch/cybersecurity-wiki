---
title: "IPv4 and IPv6 Connection Selection · Read Happy Eyeballs Evidence"
description: "Separate DNS candidates, TCP attempts and the application request, then observe curl selecting a working loopback address."
category: network
tags: [IPv6, IPv4, TCP, DNS, Network Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-04"
translation_url: /ko/wiki/happy-eyeballs-connection-evidence/
---

**Learning goal.** Explain why one visit can produce both IPv4 and IPv6 connection attempts. Determine which peer carried a TCP-based HTTP request and identify what a sensor can establish about the other path. Review [DNS evidence]({{ '/wiki/dns-investigation/' | relative_url }}) and [TCP connection evidence]({{ '/wiki/tcp-evidence/' | relative_url }}) for the underlying records.

## 1. From one name to several candidates

A **dual-stack client** can use IPv4 and IPv6. A DNS **A record** provides an IPv4 address and an **AAAA record** provides an IPv6 address. A service name can have several addresses in one family or both. DNS gives the client candidates. The application and operating system can sort them using local source addresses and destination policy, and each attempted destination has its own transport connection. RFC 6724 describes default address selection. Specific applications can make their own choices.

**Happy Eyeballs v2** describes a way to limit waiting when one candidate or address family is slow. A client may start DNS queries close together, select a first connection candidate, and start another connection after a delay while the first is pending. When one connection succeeds, the other pending attempts should be canceled. RFC 8305 describes this for typical TCP connection establishment. The exact schedule can vary by implementation, usable addresses and previous network observations. Connection reuse or a configured proxy can change the visible flow. This chapter uses TCP and HTTP/1.x. A browser using QUIC requires UDP and QUIC evidence.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/happy-eyeballs-connection-evidence-en.svg' | relative_url }}" alt="After obtaining IPv6 and IPv4 candidates, a client starts IPv6 and then starts IPv4 while IPv6 is pending. IPv4 completes first and carries the request in this example.">
  <figcaption>One illustrative outcome. The connection that starts first and the one that carries the request can differ.</figcaption>
</figure>

## 2. Read a normal example in order

An employee opens a fictional internal portal at `portal.example`. A client-side trace and sensor observing the relevant interface show the following **illustrative timeline**, using documentation-only IP addresses. The times are an example, independent of the loopback lab below.

| Time relative to lookup | Observation | What it establishes |
| --- | --- | --- |
| +0 ms | Resolver returns AAAA `2001:db8::80` and A `192.0.2.80` for the name | The client had two address candidates if it used these answers |
| +8 ms | Client sends IPv6 SYN toward port 443 | A TCP attempt starts on the IPv6 path |
| +258 ms | Client sends IPv4 SYN toward port 443 | The pending IPv6 attempt overlaps the IPv4 attempt |
| +270 ms | IPv4 handshake completes | IPv4 TCP is established |
| +298 ms | Client transport trace and portal request log correlate the request to the IPv4 session | The application request used the IPv4 connection |

The IPv6 capture has no reply. If client tracing confirms cancellation after IPv4 connects, record that reason. Without that evidence, say the sensor saw an IPv6 attempt without a reply. Possible causes include routing, filtering, packet loss, asymmetric visibility or cancellation before a reply was observed. A canceled candidate can generate connection telemetry with little or no application data. TCP success and a completed HTTP request are separate milestones. An HTTPS scenario also requires checking TLS and name verification.

## 3. Choose evidence for each question

| Evidence | Fields or identifiers to preserve | Limits |
| --- | --- | --- |
| Resolver response or client resolver trace | Name, A/AAAA answers, resolver, response time, TTL and cache context | Client caching or encrypted DNS can remove visible queries at a network sensor |
| PCAP, firewall or Zeek `conn.log` | Observation point, UTC, protocol, source and destination IPs and ports, TCP flags or state, Zeek UID | The IPv4 and IPv6 attempts have different flow tuples. A Zeek UID tracks one connection and does not group both attempts into an application request |
| Client application trace | Process, local and remote tuple, connection or request ID, attempt outcome and time | A proxy peer may be the next hop while the origin is elsewhere |
| Server or reverse proxy request log | Request ID, peer, authority or host, HTTP status and time | Proxy and origin see different peers. A TCP handshake can complete without an HTTP request |

On a Zeek sensor with usable bidirectional TCP visibility, `conn_state=S0` means it saw an attempt and no reply. `SF` denotes an observed normal establishment and termination. Conditions such as capture loss or observing only one direction limit state interpretation. Correlate the client and server with trace context, host identity and UTC. Similar timestamps and destination ports make a candidate pair, but several tabs or processes could be active simultaneously.

## 4. Investigate imbalance and misuse

IPv4 fallback can keep a service apparently healthy while IPv6 routing, filtering or monitoring is broken. A change to DNS or a proxy can also send a client toward an unapproved destination. Investigate possible misconfiguration or unauthorized change by comparing the observed address and route with approved DNS, proxy and deployment records. The two attempts alone are common behavior. A single failed SYN, address-family change or User-Agent value does not establish malicious activity.

1. **Confirm coverage.** Identify which endpoint, tap, firewall, resolver and proxy handled the request. Verify that IPv6 traffic is visible at the relevant capture point. Keep the capture interval, VLAN/interface scope and sensor loss indicators.
2. **Check each path.** Compare candidate records with the destination and source tuples, SYN/SYN-ACK timing and the matching endpoint or proxy trace. Check both directions before treating an absent reply as a drop. Compare another authorized client in the same segment when distinguishing client policy from a shared path issue.
3. **Detect a change from baseline.** For a known service, watch for sustained growth in unsuccessful IPv6 attempts together with successful IPv4 requests, or an unexpected destination for the exact name. Use a client trace or controlled health probe with visibility into both families. Segment the observations by site, client type and known service. Resolver, address, request and capture evidence should support any escalation.
4. **Respond to the proven issue.** For a routing or filter fault, preserve the two path timelines and send the affected segment and tuple to its owner. If a DNS or proxy change is unauthorized, preserve the change history, compare it with policy, and scope affected requests before following the incident process.

## 5. Local lab · compare three listener states

Use an environment you control with Python 3, listening access to IPv4 and IPv6 loopback, and an IPv6-enabled curl supporting multiple addresses in `--resolve` (added in curl 7.59.0). Download <a href="{{ '/assets/labs/happy-eyeballs-connection-evidence/dual-stack-loopback.py' | relative_url }}" download>dual-stack-loopback.py</a>.

```bash
python3 dual-stack-loopback.py --trace
```

The program starts short-lived HTTP servers on `127.0.0.1` and/or `::1` using an OS-selected high port per case. It reserves both loopback sockets and listens only on the enabled family. It injects those two addresses for `dual.test` into curl's per-invocation resolver cache. A fresh curl process bypasses proxies for this test URL and sends the request over loopback. Global DNS and network settings are not changed.

| Case | Expected | What to check in the output |
| --- | --- | --- |
| `dual` | Either listening address can serve the request. The checked run selected IPv6 | The reported peer matches the server's family printed in the HTTP body |
| `ipv4-only` | `IPv4, peer=127.0.0.1` | The checked trace shows an IPv6 connection refusal followed by IPv4 success |
| `ipv6-only` | `IPv6, peer=::1` | IPv6 can serve the request without an IPv4 listener |

If there is no `curl` executable, verify its availability and `curl --version`. If binding to `::1` fails, use an IPv6-enabled environment. A port binding collision can be transient, so rerun once. A timeout warrants checking local loopback permissions or restrictions. An immediate refusal in this lab is different from waiting on a path that silently drops packets. The lab verifies the selected peer and response. It does not simulate the DNS race, measure a production fallback timer, or validate Zeek and browser behavior.

**Execution record.** With Python 3.12.16 and curl 8.14.1, the three cases selected IPv6, IPv4 and IPv6 respectively. The verbose trace showed `Trying [::1]`, `Connection refused` and `Trying 127.0.0.1` in the IPv4-only case. Zeek field meanings and client algorithm details were reviewed against documentation.

## 6. Check your reasoning

1. **An AAAA answer precedes an A answer. Which address served the request?** The DNS answers provide candidates. Identify the actual peer in a client request trace and corroborate it with server or proxy evidence.
2. **An IPv6 SYN is visible and an IPv4 connection completes. Is the IPv6 firewall dropping traffic?** The stated observations cannot identify that cause. Check sensor visibility and the client attempt outcome, then correlate firewall evidence for the exact flow.
3. **Can two similar Zeek lines be treated as the same request?** Preserve the distinct connection UIDs. Link them at the client or application level before asserting that they were alternatives for the same request.

**Completion criteria.** Reproduce the two single-family outcomes and identify the selected peer in the dual case. Write a short note separating DNS candidates, TCP attempts, request completion and any unresolved cause for the alternate path.

## Official references

Reviewed 2026-12-04.

- IETF published December 2017, Happy Eyeballs v2, especially §§3–5 on resolution, address ordering and connection attempts. [RFC 8305](https://www.rfc-editor.org/rfc/rfc8305.html)
- IETF published September 2012, default IPv6 address selection and its relationship with IPv4. [RFC 6724](https://www.rfc-editor.org/rfc/rfc6724.html)
- IETF working group revision dated 2026-11-26. Version 3 was an active Internet-Draft on the review date. Use its status to distinguish proposed changes from the published v2 specification. [Happy Eyeballs v3 draft](https://datatracker.ietf.org/doc/html/draft-ietf-happy-happyeyeballs-v3-06)
- curl manual, flags `--resolve`, `--noproxy` and `--write-out`, reviewed against published documentation and tested with curl 8.14.1. [curl man page](https://curl.se/docs/manpage.html)
- Zeek 9.0.2 documentation for connection fields and TCP states. [Conn::Info](https://docs.zeek.org/en/v9.0.2/scripts/base/protocols/conn/main.zeek.html)

[Trace IPv6 ULA address selection and connection paths]({{ '/wiki/ipv6-ula-selection-evidence/' | relative_url }})
