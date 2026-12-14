---
title: "TCP Half-Close Evidence · Follow FIN, EOF and Reset"
description: "Read TCP close states by direction, distinguish EOF from reset, and verify four outcomes on Linux loopback."
category: network
tags: [TCP, TCP Half-Close, Wireshark, Network Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-03"
translation_url: /ko/wiki/tcp-half-close-evidence/
---

A server logs EOF from a client and then sends a response. A second flow ends with a reset and the client reports an error. Both flows ended, but the application could use the first one to finish exchanging data. Track which direction closed, who still had bytes to send, and what the application observed.

## 1. Read the two directions independently

A TCP connection carries two ordered **byte streams**, one in each direction. A **FIN** says the sender has no more bytes for that direction. TCP delivers earlier bytes before signaling an orderly end to the reader. **EOF** means end of stream. In a plain socket API, a read of a nonzero requested length returning zero bytes on a connected stream is the orderly receive-side end. A **RST** resets a TCP connection, conveying an abort for an established flow when accepted by the peer.

| Observation | What it tells you | What needs more evidence |
| --- | --- | --- |
| FIN from client | The client's sending direction is closing | The server may still send. Look for its payload and FIN. |
| Server reads data, then EOF | The server application read those bytes and the client direction ended, in a plain socket | Whether the server handled the request successfully and sent its response |
| RST in an established trace | A reset was observed at that capture point | Whether the peer accepted it, which system produced it and what was delivered |
| Application reports `ECONNRESET` | The local application received a reset error | The source and cause of the reset and any previous completed operation |

An ACK is TCP state, so it can acknowledge a FIN without proving that the peer application consumed any data. For an overview of TCP sequence numbers and flags, start with [TCP connections and packet evidence]({{ '/wiki/tcp-evidence/' | relative_url }}).

## 2. Work through a normal half-close

An example status client sends `status?` and uses `shutdown(SHUT_WR)` to tell the server the request is complete. The server reads the request and then EOF. It can still send `ready` back on the open stream. The client reads the reply and later sees the server's EOF. This is a fictional application protocol. Real application protocols may frame requests differently.

<figure>
  <img src="{{ '/assets/diagrams/tcp-half-close-en.svg' | relative_url }}" alt="Client sends request and FIN, and server acknowledges. The server reads EOF and can still send a response. The server later sends its own FIN and the client acknowledges.">
  <figcaption>The first FIN closes only the client-to-server direction. The reverse direction stays available for a reply. ACKs may be combined with data rather than arriving as separate packets.</figcaption>
</figure>

The side sending the first FIN generally enters **FIN-WAIT-1**, then **FIN-WAIT-2** when its FIN is acknowledged and it has not received the peer's FIN. The receiving side can sit in **CLOSE-WAIT** until its local application closes its sending direction. When it sends its own FIN in this normal sequence, it waits in **LAST-ACK** for confirmation. The first closer can enter **TIME-WAIT** after receiving and acknowledging the second FIN. Fast transitions, simultaneous closes and resets can produce other observations or hide intermediate states in a snapshot.

## 3. Collect, detect and respond

| View | What to gather | How to use it |
| --- | --- | --- |
| Packet capture | Connection tuple, direction, observation point, capture start/end, last bytes, FIN/ACK or RST | Establish which direction closed and whether the other continued. Verify capture coverage and peer behavior. |
| Linux socket snapshot | UTC time, network namespace, process context, repeated state snapshots | Relate recurring states to the correct endpoint or service. A single state does not tell you how long it lasted. |
| Application and proxy | Read result, prior request or response bytes if safe, local error, connection/request ID, deployment and timeout context | Distinguish normal EOF, truncation, reset and an app that already completed its work. |

On an authorized Linux host in the correct network namespace, `ss -tanp state close-wait` and `ss -tanp state fin-wait-2` can provide snapshots if socket diagnostics are available. The process column depends on permissions. In Wireshark, isolate the relevant conversation, then use `tcp.flags.fin == 1 || tcp.flags.reset == 1` to locate close signals. Return to the full conversation to inspect ACKs and reverse data. A Wireshark stream number is assigned within one capture. When comparing locations, correlate tuples, sequence space and time, taking NAT and proxy termination into account.

A persistent rise in CLOSE-WAIT per service can indicate a process is slow to close its remaining direction. Connection duration and repeated snapshots distinguish stable traffic from accumulating states. An abrupt rise in resets can come from an ordinary restart, a timeout boundary or an application abort. A middlebox may also originate a reset. Compare both connection legs, approved change windows and timeout/error logs. Harmful interference or deliberate early closure can disrupt service, but neither a TCP flag nor the source address establishes intent or endpoint attribution without corroboration.

If the issue appears after a release, preserve a small authorized trace and the relevant socket and application records, compare with a known-good instance, and trace the change that coincided with the failure. Scope impact by incomplete app operations or lost responses. For TLS 1.3, assess the application or TLS library's closure evidence too. A TCP FIN is not evidence that the library received a TLS `close_notify`.

## 4. Run four loopback controls

Download [tcp_half_close_lab.py]({{ '/assets/labs/tcp_half_close_lab.py' | relative_url }}). Use Python 3 on an authorized Linux host with IPv4 loopback and socket-level `TCP_INFO`. The script creates temporary TCP endpoints on an OS-assigned loopback port. It uses no external host and changes only its own demo socket options.

```sh
python3 tcp_half_close_lab.py
```

| Control | Expected observation |
| --- | --- |
| Client closes its write direction | Server reads the entire demo request and then EOF. |
| Snapshot before reverse response | Client reaches FIN-WAIT-2 and server remains in CLOSE-WAIT. |
| Server writes after observing EOF | Client reads the complete reverse response and then EOF. |
| Separate Linux abortive-close control | The client read reports `ECONNRESET`, instead of ordinary EOF. |

Expect `4 controls passed.` If binding fails, check loopback permissions. If a state assertion fails, confirm Linux and `TCP_INFO` support and inspect the printed error. The reset control uses the Linux socket API on a disposable connection. It does not model resets initiated by a middlebox. The exercise ran with Python 3.12.16 on Linux 6.18.64, using application reads and the kernel's reported state. The `ss` and Wireshark instructions were reviewed in documentation. The test environment restricted netlink-based `ss` collection. Packet capture and TLS shutdown were outside the executed lab.

## 5. Check your understanding

1. **The server read EOF. Can it still send a reply?** Yes, if its sending direction remains open. The first EOF describes only the peer's sending direction.
2. **The server is in CLOSE-WAIT. Which peer sent the first FIN in the normal example?** The client. The server is waiting for its own application to finish closing.
3. **Can you attribute a reset from a sensor's packet alone?** It locates a signal in that capture. Compare receiving endpoint errors, both legs and middlebox logs to establish its origin and effect.

Finish when you can predict the four controls, label the sender of each FIN, and explain which evidence would prove a complete response or a reset in your environment.

## Official references

Reviewed 2026-12-03. The IETF references describe TCP and TLS. Linux and Wireshark references document their separate diagnostic views.

- IETF, August 2022. [RFC 9293 TCP closing and half-closed connections](https://www.rfc-editor.org/rfc/rfc9293.html#section-3.6).
- IETF, August 2018. [RFC 8446 TLS 1.3 closure alerts](https://www.rfc-editor.org/rfc/rfc8446.html#section-6.1).
- Linux [shutdown(2)](https://man7.org/linux/man-pages/man2/shutdown.2.html) · [recv(2)](https://man7.org/linux/man-pages/man2/recv.2.html) · [ss(8)](https://man7.org/linux/man-pages/man8/ss.8.html).
- Wireshark [TCP display filter reference](https://www.wireshark.org/docs/dfref/t/tcp.html).

Previous · [TCP connections and packet evidence]({{ '/wiki/tcp-evidence/' | relative_url }})  
Next · [Read Zeek connection summaries]({{ '/wiki/zeek-conn-evidence/' | relative_url }})

Continue with [TLS 1.3 closure and HTTP message completion]({{ '/wiki/tls-close-notify-evidence/' | relative_url }}) to distinguish TCP FIN, the TLS shutdown alert and the HTTP body boundary.
