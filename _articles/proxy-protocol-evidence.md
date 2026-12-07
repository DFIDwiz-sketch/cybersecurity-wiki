---
title: "PROXY Protocol Evidence · Who Connected to the Backend?"
description: "Compare the actual TCP peer, address reported by PROXY protocol, and independent load-balancer records before attributing a connection."
category: network
tags: [PROXY Protocol, Reverse Proxy, TCP, Network Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-07"
translation_url: /ko/wiki/proxy-protocol-evidence/
---

**Learning path** · [Firewall and NAT evidence]({{ '/wiki/firewall-nat-evidence/' | relative_url }}) → PROXY protocol → [HTTP proxy response evidence]({{ '/wiki/http-proxy-response-evidence/' | relative_url }}).

A backend capture shows a connection from a load balancer at `10.0.4.10`. An access log lists `198.51.100.24`. Both can be accurate. A TCP proxy often terminates the client connection and opens a separate connection to the backend. The **socket peer** is the remote endpoint on that second connection. **PROXY protocol** is a prefix sent at the beginning of the backend stream to carry information about the original connection, including source and destination addresses and ports when available. It helps the backend log the client-side tuple even when the packet headers on that segment only show the proxy.

## Follow the two TCP connections

1. The client opens a connection to a load balancer. The front listener observes a source and destination. If an earlier NAT or intermediary changed the address, this is the endpoint as observed at the load balancer.
2. The proxy opens a backend connection. On a listener specifically configured for PROXY protocol, the receiver reads the prefix before processing the next protocol. For example, the prefix occurs before the TLS ClientHello on a backend leg carrying TLS inside the TCP stream. Backend packet headers still report the socket peer, subject to the deployment's forwarding mode and observation point.
3. The receiver validates the prefix, and the operator checks whether its sender is authorized on that listener. Investigators compare the announced original tuple with an independent edge observation. These are separate checks. A decodable prefix has no inherent sender authentication.

<figure>
  <img src="{{ '/assets/diagrams/proxy-protocol-evidence-en.svg' | relative_url }}" alt="The client connects to the load balancer; the load balancer opens a second connection carrying a PROXY prefix and then TLS or application bytes. The backend observes the load balancer as its TCP peer.">
  <figcaption>Capture points face different TCP connections. The PROXY prefix describes the edge-side tuple and precedes application processing on the backend.</figcaption>
</figure>

| Evidence | Scope and format | What it can tell you |
|---|---|---|
| TCP peer and local socket | One TCP hop, from packet headers or socket metadata | Who connected to that listener from this observation point |
| PROXY v1 | Connection prefix, ASCII line ending in CRLF. `TCP4` and `TCP6` carry endpoints. `UNKNOWN` does not provide usable original endpoints. | What the transmitting proxy reports for this connection |
| PROXY v2 | Binary prefix with signature, version/command, family/transport, and a declared length. Address fields and optional type-length-value (TLV) metadata depend on the header. | A `PROXY` command with supported addresses can report original endpoints. `LOCAL` uses the real connection endpoints instead. |
| HTTP `Forwarded` / `X-Forwarded-For` | HTTP request fields, subject to the HTTP proxy’s sanitization and trust policy | What the HTTP layer reports about a request, which can differ across requests on one reused connection |

In v2, the declared length describes the bytes following the first 16 bytes, before the carried data. Decode the complete header before moving to the payload. A TLV groups a type identifier, length and value. Even vendor-specific metadata or a checksum does not authenticate the sender. Unlike per-request HTTP fields, a PROXY prefix describes a connection. An application-layer proxy sharing a backend connection among clients should carry per-request provenance at its application layer.

## Walk through a normal record

In this fictional example, the load balancer observes `198.51.100.24:51540` connecting to its listener at `203.0.113.20:443`. Its separate backend connection is `10.0.4.10:39212` to `10.0.7.8:8443`. The backend sensor observes the second tuple. The decoded prefix presents the first tuple. The edge’s record associates both legs with one connection. To report the originating address, preserve both tuples, the observation point and the record used to link them. A match supports that client's address at the observed edge. Identifying an account or person requires separate evidence.

## Collect, detect and respond

| Finding | What to collect | What to do |
|---|---|---|
| Actual backend peer outside approved paths | Listener binding, observed peer and local tuple, network policy and approved proxy inventory | Treat the advertised source as untrusted. Check whether the protected listener is reachable through an unexpected path and restrict it to approved senders. |
| Known peer but edge tuple differs or matches multiple candidates | Both endpoint pairs, relevant time windows and clock offsets, connection mappings from the proxy, deployment mode | Check retry/reuse, NAT and port reuse, time skew, and configuration drift before attributing the connection. |
| Missing, truncated or unexpected prefix | Reassembled start of the backend stream, capture loss and snap length, receiver error, per-listener and health-check settings | Differentiate a capture that missed bytes from a receiver that rejected a connection. Check sender and receiver mode together after changes. |
| No client tuple on a health or local connection | Health-check schedule, target health logs and parsed command/type | Treat it as a candidate control connection. Confirm with health or proxy telemetry. Investigate guest traffic separately. |

Log the pre-rewrite peer and local address/port, parsed address and port, header status if available, listener name, and UTC time. At the edge, preserve original and backend tuples or a stable connection identifier that is explicitly mapped across observation points. Record which listener and proxy policy were effective at the time. If the only join is by time, document precision, clock skew and ambiguity. Scope alerts to endpoints expected to require PROXY protocol and look for repeated receiver parse failures by listener or unexpected observed peers. Correlate with deployment changes and backend health before declaring a failure malicious. A public client able to reach an attribution listener can present address metadata that belongs to another system. Network-level access restrictions and explicit trust in managed peers are essential for source-based audit and rate limits.

For **NGINX HTTP**, the core `$proxy_protocol_addr` reflects the address from the prefix. When the HTTP real-IP module rewrites the address, `$realip_remote_addr` and `$realip_remote_port` preserve the pre-rewrite values. Check that the relevant module and logging fields are present, and audit `set_real_ip_from` and the listener's PROXY setting together. A peer address can also depend on load-balancer mode. **AWS Network Load Balancer** documentation says that enabling v2 adds a header to health-check connections without client connection information. TCP listeners prepend their own header while preserving received data, so additional leading headers can occur. Use the documented listener behavior and independently observed path to interpret the boundary. Do not infer a particular v2 command solely from a health-check label.

## Offline lab · review normalized observations

Use Python 3.9+ in an authorized training directory. Download [review-proxy.py]({{ '/assets/labs/proxy-protocol-evidence/review-proxy.py' | relative_url }}){: download="review-proxy.py"} and [observations.csv]({{ '/assets/labs/proxy-protocol-evidence/observations.csv' | relative_url }}){: download="observations.csv"} to the same directory. The CSV contains synthetic observations already normalized as if decoded and joined into candidate records. In `edge_observations`, a vertical bar separates multiple possible edge sources. The script reviews records locally. It does not decode wire bytes or contact any target.

```sh
python3 review-proxy.py observations.csv --approved-network 10.0.4.10/32
```

| Case | Expected output | Why |
|---|---|---|
| normal-v1 / normal-v2 | `corroborated` | Approved peer and one matching edge source, for IPv4 and IPv6 respectively |
| unapproved-peer | `unapproved-peer` | A matching value cannot confer trust on the actual sender |
| local-control / v1-unknown | `no-forwarded-address` | The recorded control type contributes no usable client tuple |
| truncated-prefix | `prefix-needs-review` | Insufficient evidence to treat this as a decoded address |
| edge-conflict / missing-edge / ambiguous-join | `edge-mismatch` / `edge-missing` / `edge-ambiguous` | Conflicting, absent, and multiple candidate edge records require different follow-up |

If the command fails, check the files and Python version. Keep the CSV header, use canonical IPv4 or bracketed canonical IPv6 followed by a port, and supply the exact training CIDR. Re-run with `10.0.4.11/32` as the sole approved peer. All nine records should become `unapproved-peer`. Restore the original CIDR and compare the missing-edge and ambiguous-join rows. Both prevent corroboration for distinct reasons.

**Validation scope** · The two runs used synthetic CSV and Python 3.12 in Linux. Wire parsing, NGINX listener settings and AWS forwarding behavior were reviewed through official documentation. They were outside the executed lab.

## Check your reasoning

1. **The peer is approved, but there is no edge record. What can you say?** The approved peer asserted an address. Mark it as uncorroborated and look for a collection gap or a better join.
2. **The same IP appears in a PROXY prefix and in an application log. Is that independent evidence?** Check field lineage. If the application copied its value from that prefix, both values rest on one assertion.
3. **A v2 header appears on a health check. Is it the client’s connection?** A health check can carry a header without client connection information. Check the command, listener policy and health telemetry before interpreting it.

Finish when you can label the two tuples on the diagram, explain all nine verdicts, and specify which independent source would verify an uncertain address.

## Primary references

Reviewed December 7, 2026. The stable wire formats come from the 2020 v1/v2 specification. Product details refer to the current linked NGINX HTTP and AWS NLB documentation and are specific to the documented conditions.

- Wire framing and security boundary, sections 2 and 7. [HAProxy PROXY protocol specification](https://www.haproxy.org/download/2.9/doc/proxy-protocol.txt)
- HTTP request provenance and security considerations, sections 5 and 8. [IETF RFC 7239 (June 2014)](https://www.rfc-editor.org/rfc/rfc7239.html)
- Prefix variable and pre-rewrite address variables. [NGINX HTTP core](https://nginx.org/en/docs/http/ngx_http_core_module.html#var_proxy_protocol_addr) · [NGINX HTTP real-IP module](https://nginx.org/en/docs/http/ngx_http_realip_module.html)
- Target group attributes, v2 and health-check behavior. [AWS Network Load Balancer](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/edit-target-group-attributes.html#proxy-protocol)
