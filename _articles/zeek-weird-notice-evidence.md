---
title: "Zeek weird.log and notice.log · Read the Evidence Behind a Signal"
description: "Distinguish analyzer observations from policy notices, correlate an event with its connection, and interpret suppressed or missing records."
category: network
tags: [Zeek, Network Monitoring, Blue Team, DFIR, Detection Engineering]
level: Beginner
updated: "2026-12-09"
translation_url: /ko/wiki/zeek-weird-notice-evidence/
---

A sensor reports `data_after_reset` and a certificate validation notice with the same connection UID. Is the network broken? Did a sensor policy block the connection? Start with what each record can establish, then confirm what the endpoint, the sensor and the reporting pipeline each saw.

**Learning path** · [Read Zeek connection summaries]({{ '/wiki/zeek-conn-evidence/' | relative_url }}) → Interpret weirds and notices → [Investigate capture gaps]({{ '/wiki/capture-visibility/' | relative_url }}) · [Correlate TLS certificate evidence]({{ '/wiki/zeek-tls-certificate-evidence/' | relative_url }})

## 1. Follow a packet observation to a log

**Zeek** is a network security monitor that turns traffic observations into structured records. An **analyzer** interprets traffic as a protocol such as TCP or TLS. A **weird** is an unexpected or exceptional observation raised by the event engine or, in some cases, a script. A **notice** is an observation that a Zeek analysis script or package flags for possible action. Local policy determines what happens to it. A **peer** is a Zeek process or reported source in the deployment, such as a worker.

| Evidence | Read first | What it can establish |
| --- | --- | --- |
| `weird.log` | `name`, `ts`, and when available `uid`, `id`, `addl`, `source`, `peer` and `notice` | The named exceptional condition was recorded. `notice` indicates whether this weird also became a notice |
| `notice.log` | `note`, `msg`, `ts`, and when available `uid`, `peer_descr`, `actions`, `suppress_for` | A policy or script flagged a condition and logged it. Check the producing script and actual action before interpreting it |
| `conn.log` and protocol logs | Observation scope, `uid`, endpoints, protocol and session time | The traffic Zeek could reconstruct. The summary and protocol record add context, but may be absent or delayed |
| PCAP, capture health and endpoint records | Time, capture point, direction, application outcome | Independent checks on what reached the sensor, what appeared on the wire and what the endpoint did |

1. Zeek receives a packet or packet copy. Visibility depends on the sensor’s point in the network, available directions, capture length, filters and load.
2. An analyzer may raise an unexpected event. The weird framework can log it, ignore it, or raise a notice according to the configured action. Logging can be scoped to a connection or originator. The framework can also filter repeats.
3. Separately, analysis scripts can call the Notice framework on their own. Logging, other actions and duplicate suppression depend on the active notice policy. A central collector can further filter or lose records.

<figure>
  <img src="{{ '/assets/diagrams/zeek-weird-notice-en.svg' | relative_url }}" width="440" height="360" alt="Protocol observations flow to weird.log and script findings flow to notice.log. A weird can also raise a notice under policy. Conn.log and packet evidence add context.">
  <figcaption>Both streams describe the sensor’s view. A shared connection UID can link the context without making one observation the cause of the other.</figcaption>
</figure>

## 2. Work through approved service traffic

In this synthetic example, traffic from a managed inventory job to `stage.internal.example` is expected. The server has an internal certificate that the inventory client trusts. The sensor’s validation trust store does not contain that internal authority. The recorded traffic and validation context in the example are sufficient for the sensor to evaluate the certificate.

| Time UTC | Record in the lab scenario | Interpretation |
| --- | --- | --- |
| 09:01:07 | `notice.log`: `SSL::Invalid_Server_Cert`, UID `Cdemo1`, message reports an issuer trust failure, `actions` includes `Notice::ACTION_LOG` | The sensor’s validation policy logged this condition. This record does not report the client’s trust decision |
| 09:01:10 | `weird.log`: `data_after_reset`, UID `Cdemo1`, `notice=false` | Zeek recorded data after a reset in its view of the connection. This weird did not itself become a notice |
| 09:01:12 | Collected connection summary for `Cdemo1` and the inventory job’s success record | The session and job agree with the expected destination. Packet timing and direction can help explain the TCP observation |

The certificate notice and weird concern the same connection. The type and message of the certificate notice describe a certificate validation finding, and `notice=false` on the weird does not exclude it. In this case compare the certificate chain and the sensor’s and client’s trust settings, then check the job output. If you want to explain the reset, use a synchronized capture from the relevant point and look for the reset and subsequent data. The records alone do not establish why the sender continued briefly or whether the reset was part of normal shutdown. For a real incident verify certificate visibility and analyzer configuration before applying this example.

## 3. Distinguish suppression from missing coverage

The Notice framework can suppress repeats with the same notice type (`note`) and script-provided `identifier` for a configured interval. The identifier is optional and is not a default `notice.log` output field. `suppress_for`, where present, reports an interval and does not count suppressed events. Review the producer’s code or approved configuration to determine what a repeat means. The analyzer path has its own controls, so neither log is a count of every packet or every triggering event. A record with `Notice::ACTION_LOG` establishes a logging action. Verify an inline device or firewall decision separately before saying traffic was blocked.

| What you found | Where to check next |
| --- | --- |
| Weird with no connection UID | Use capture interface, peer, time and any available endpoint fields as leads. Keep attribution tentative |
| Weird with a UID but no connection row | Check collection scope, incomplete transfers and the record’s write time. A connection that has not ended may not yet have a summary |
| Notice in sensor output but missing in the collector | Trace the original file, parser, forwarding queue and central filter over the same time window |
| Expected notice absent at both points | Verify analyzer and policy loading, visibility, the detector’s prerequisites, and suppression behavior. Silence alone does not establish no activity |

## 4. Collect, detect and respond

- **Match provenance before joining.** Keep the raw rows, UTC times, deployment or replay identity, peer, interface or mirrored segment, and Zeek and policy versions. Join only on a present connection UID within a known shared observation scope. On a cluster, collector routing and worker provenance can differ across streams. Preserve that provenance and all related rows. Do not join independent sensors or replays on UID or an address alone.
- **Compare to a baseline.** Group observations by sensor, weird name or notice type, and time window. An abrupt rise in weirds across unrelated destinations on one sensor is a reason to review capture loss, mirroring and host instrumentation. A service-specific notice with independent server logs, a policy change, and unexplained client activity warrants deeper review. A malformed or unexpected protocol message can come from an incompatible client, partial capture, or deliberate misuse. Classify using corroborating evidence.
- **Trace downstream effects.** For a possible compromise, preserve the packet slice if available and correlate service outcomes and endpoint process or identity records. For visibility problems, identify the stage with the first observable break and verify recovery at both sensor and collector. Compare results after any tuning using an approved control with known traffic. Track the count and time range as observations rather than claims about how often the underlying behavior occurred.

## 5. Run the offline lab

In your own or explicitly approved workspace, download <a href="{{ '/assets/labs/zeek-weird-notice-review.py' | relative_url }}" download>zeek-weird-notice-review.py</a> and run it with Python 3.8 or newer. The script reads embedded synthetic rows and demonstrates a simple, ordered suppression model. It sends no packets, parses no live logs, and does not reproduce Zeek’s cluster or analyzer behavior.

```bash
python3 --version
python3 zeek-weird-notice-review.py
```

| Controls | Expected output |
| --- | --- |
| `same scope and UID`, `preserve separate detections` | Link the connection and notice in the correct scope. Retain the original notice type |
| `missing UID`, `missing scope`, `no notice collected` | Avoid weak joins or leave the notice unobserved |
| `same note and identifier` | Log the simulated candidates at seconds 10 and 75. The matching candidate at second 30 falls within the first 60-second interval |
| `identifiers absent`, `same identifier different note`, `same note different identifier` | The model retains both candidates |

All nine synthetic checks passed with cloud Python 3.12.16. The cloud did not run a Zeek sensor. Product behavior was reviewed against Zeek documentation. If Python cannot find the file, check the current directory and the download name. After modifying a fixture, check scope, UID, type and identifier before changing the expected output.

## 6. Check your reasoning

1. **Does `notice=false` exclude other notices for the same session?** It refers to that weird only. Read any linked notice’s own type and source.
2. **Why do five matching network observations sometimes produce one notice?** A producer may assign one identifier to related occurrences, and the Notice framework can suppress repeats of the same type within an interval. Confirm the actual policy before claiming suppression.
3. **Can an invalid certificate notice prove the client aborted or that an attack occurred?** Establish client behavior from client-side or service evidence. Compare certificate, sensor trust configuration and context.
4. **What if there is no UID?** Keep the event as a lead based on time and provenance. Avoid a definitive connection join until independent evidence supports it.

Complete the chapter when you can describe the two reporting paths, explain one legitimate cause of missing output, and name the evidence that would establish an application outcome.

## Official references

Reviewed 2026-12-09. Field descriptions and behavior are based on Zeek 9.0.2 LTS, released 2026-12-02. Older deployments and the project’s historical examples may have different scripts, packaging or field availability. Check the installed version and loaded policy.

- Roles of both logs. [Book of Zeek · weird.log and notice.log](https://docs.zeek.org/en/v9.0.2/reference/logs/weird-and-notice.html)
- Weird fields and configurable actions. [Zeek 9.0.2 · Weird framework](https://docs.zeek.org/en/v9.0.2/scripts/base/frameworks/notice/weird.zeek.html)
- Notice policy, type, identifier and suppression. [Zeek 9.0.2 · Notice Framework](https://docs.zeek.org/en/v9.0.2/frameworks/notice.html) · [Notice record fields](https://docs.zeek.org/en/v9.0.2/scripts/base/frameworks/notice/main.zeek.html)
- Version and release dates. [Zeek project releases](https://zeek.org/get-zeek/)
