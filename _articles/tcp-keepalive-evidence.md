---
title: "TCP Keepalive Evidence · Distinguish Socket Health from Request Timeouts"
description: "Identify the timer that expired and reproduce a read timeout while a loopback TCP socket can still carry data."
category: network
tags: [TCP, Linux, Network Monitoring, Blue Team, DFIR]
level: Beginner
updated: "2026-12-09"
translation_url: /ko/wiki/tcp-keepalive-evidence/
---

**Learning path** · [TCP connection evidence]({{ '/wiki/tcp-evidence/' | relative_url }}) → keepalive and timers → [HTTP proxy response evidence]({{ '/wiki/http-proxy-response-evidence/' | relative_url }}). Use [TCP half-close evidence]({{ '/wiki/tcp-half-close-evidence/' | relative_url }}) to interpret a FIN and the application’s end-of-stream.

A proxy reports an upstream read timeout, but the socket was configured for keepalive. That setting does not guarantee a timely response. Find the timer that expired, the endpoint that owned it and the evidence that the requested operation did or did not complete.

## 1. Which layer is waiting for what?

A **TCP keepalive** is an optional transport probe used to test reachability of an idle TCP peer. The local kernel sends it on a socket where the feature is enabled. A TCP acknowledgment can come from the peer kernel while the peer application is blocked. An **application deadline** is the time an application allows for an operation, such as one read or a complete request. An **idle timeout** closes unused state after a policy-defined period. Each device decides which traffic counts as activity for its own timer.

| Mechanism | What it measures | Evidence to look for |
| --- | --- | --- |
| TCP keepalive | Whether a TCP peer answers probes after transport-level inactivity. | Effective socket options, timer snapshot, probe and response on that TCP leg. |
| Retransmission or Linux `TCP_USER_TIMEOUT` | Outstanding data, or with user timeout also buffered data stalled by a zero window. | Sequence/ACK progress, advertised window, retransmission state, endpoint error and policy. |
| Application read or request deadline | Whether the expected data or work finishes within a configured budget. | Per-phase logs, response bytes or completion record, app timer settings. |
| HTTP persistence | Whether a connection can carry subsequent HTTP messages. | Request and response framing, connection identifiers and pool state. HTTP/1.1 supports persistence by default. |
| Proxy, firewall or NAT idle policy | Whether a device keeps its own flow or socket state without qualifying traffic. | Logs and effective timer policy at the device, and observations on both sides. |

RFC 9293 specifies keepalive as opt-in by default and forbids treating one unanswered probe as proof of a dead connection. Linux uses `SO_KEEPALIVE` to enable it, `TCP_KEEPIDLE` for the initial idle interval in seconds, `TCP_KEEPINTVL` for probe spacing in seconds, and `TCP_KEEPCNT` for the probe limit. Linux `TCP_USER_TIMEOUT` is in milliseconds and can also govern when the stack closes on keepalive failure when both are enabled. It does not schedule probes or retransmissions. Check settings on the actual socket. Defaults and explicit overrides can differ.

<figure style="margin-left:0;margin-right:0">
  <img src="{{ '/assets/diagrams/tcp-keepalive-en.svg' | relative_url }}" alt="The proxy has separate client-facing and upstream TCP connections. An upstream TCP acknowledgment shows transport activity, while the proxy’s read deadline tests for application response bytes." width="440" height="340">
  <figcaption>Figure 1. Identify the connection leg and the layer of the timer before interpreting silence.</figcaption>
</figure>

## 2. Follow one request through a proxy

In a fictional deployment, the proxy sends an upstream report request at 12:00:00 UTC. The upstream TCP stack acknowledges request bytes, but the application worker is waiting on storage. The proxy expects some application response bytes within four seconds and reaches its read deadline. The upstream socket’s keepalive idle interval is 30 seconds in this example. The application's deadline can expire before any keepalive is due. A successful probe, if observed during an idle interval, would still answer only the transport question.

A proxy terminates one TCP connection and opens another independently. The client-facing connection can be healthy while the upstream attempt fails. A reset or timeout on one leg does not specify the state of the other. As a concrete configuration example, NGINX documents `proxy_socket_keepalive` for outgoing upstream sockets and `proxy_read_timeout` for the wait between successive upstream reads. The latter is measured between reads, so check whether a product’s “timeout” is an inactivity timer or a whole-request budget.

## 3. Collect, detect and respond

1. **Scope the leg.** Record source and destination addresses and ports, protocol, host or network namespace, direction, and UTC interval. On a terminating proxy, correlate the two legs with its request and upstream-attempt identifiers. Preserve operation, byte counts, phase-specific timing and application result.
2. **Check effective settings and timing.** Identify the application deadline and any kernel or intermediary timers. Where authorized, use a bounded Linux socket snapshot while the connection exists. Repeated samples, captured sequence/ACK and window progress, and endpoint timestamps are stronger than a lone `ESTAB` row. A keepalive timer in a snapshot says it is scheduled. Verify observed probes and returns with capture on the relevant leg.
3. **Separate normal load from possible abuse.** Many long-held, low-activity connections can consume resources, but total count alone cannot distinguish pooling, slow clients, legitimate long-lived streams or resource exhaustion. Compare connection age, workload and request rates, worker and file-descriptor pressure, close reasons and deployment changes. For a suspected outage, preserve timeout and flow telemetry and coordinate recovery at the layer that is failing. Check request side effects before retries.

On an authorized Linux host with iproute2, run the read-only example below in the relevant network namespace. Replace port 443 with the verified service port. Compare only matching endpoints and note the capture time.

```bash
ss -nto state established '( sport = :443 or dport = :443 )'
```

`ss -o` can show `keepalive`, an `on` timer for one of the retransmission-related timers, or `persist` for zero-window probing. A filtered snapshot can miss a socket that moved to another state or left before the query. For transient failures use already authorized packet and endpoint evidence. Do not export payloads beyond the investigation scope.

## 4. Authorized loopback exercise

Download [tcp-keepalive-lab.py]({{ '/assets/labs/tcp-keepalive-lab.py' | relative_url }}){: download="tcp-keepalive-lab.py"} and run in your own Linux workspace with Python 3.8 or newer and the documented Linux keepalive socket options. The script binds only IPv4 loopback using an ephemeral port.

```bash
python3 tcp-keepalive-lab.py
```

The peer waits silently until the 150 ms client read times out, then sends one byte. The client receives it on the same socket. The script repeats the test with keepalive off and on. The 10-second idle interval is deliberately longer than the application wait. Expect both timeout/recovery lines and `PASS 2/2 loopback timeout controls`. If the script cannot establish the pair, check IPv4 loopback access. If setting an option fails, check Linux/Python support and local sandbox policy. Timing varies with scheduling. A later byte in this controlled example demonstrates an intact socket, not authorization to retry an operation in production.

**Validation scope.** Both controls ran with Python 3.12.16 on Linux 6.18.64. A separate port-scoped `ss -nto` check on an owned loopback pair showed a scheduled keepalive timer. Probe traffic, unacknowledged-data expiry, production proxies and NGINX behavior were not exercised. Product behavior was reviewed in the supplier documentation.

## 5. Check your understanding

1. **Does a TCP ACK mean the report was accepted?** An ACK confirms TCP sequence progress at that peer. Check the application or receiver result for acceptance.
2. **Can an HTTP persistent connection have a short read deadline?** Yes. Persistence concerns reuse, and a deadline limits a particular wait.
3. **Does a single empty `ss` result prove the peer closed the connection?** No. Confirm namespace, filter and observation time, then corroborate with endpoint or capture evidence.

Finish when both controls pass and you can name which timer fired in the example, which endpoint owned it, and what evidence would confirm the report result.

## Official references

Reviewed 2026-12-09. RFC 9293 and RFC 9112 were published in 2022. Linux and NGINX examples are scoped to the documented implementations. Check installed versions and effective settings.

- [IETF RFC 9293 · TCP keepalives](https://www.rfc-editor.org/rfc/rfc9293.html#section-3.8.4) and [IETF RFC 9112 · HTTP/1.1 persistence](https://www.rfc-editor.org/rfc/rfc9112.html#section-9.3)
- Linux man-pages/iproute2 · [tcp(7)](https://man7.org/linux/man-pages/man7/tcp.7.html) and [ss(8)](https://man7.org/linux/man-pages/man8/ss.8.html)
- NGINX · [upstream read timeout](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_read_timeout) and [upstream socket keepalive](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_socket_keepalive)
- [Python 3.12 socket timeout API](https://docs.python.org/3.12/library/socket.html#socket.socket.settimeout)
