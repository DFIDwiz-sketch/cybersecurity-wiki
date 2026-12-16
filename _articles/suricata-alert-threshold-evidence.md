---
title: "Suricata Alert Thresholding · Verify a Quiet Sensor"
description: "Separate packet visibility, rule matching, EVE alert output and IPS disposition. Compare a baseline, a per-source limit and a scoped suppression with an offline PCAP."
category: network
tags: [Suricata, EVE, Detection Engineering, Network Monitoring, Blue Team]
level: Beginner
updated: "2026-12-16"
translation_url: /ko/wiki/suricata-alert-threshold-evidence/
---

A sensor used to report many copies of a signature. After tuning, the SIEM shows one alert, even though the capture still contains repeated activity. Work out where the count changed before treating that change as visibility loss or evidence that the traffic stopped.

## 1. Four separate questions

A **signature** is a Suricata rule. Its header identifies the protocol and traffic direction, and its options describe conditions to evaluate. A **SID** identifies a signature within its generator context. Retain generator ID, SID and revision when comparing rule packages. The **threshold** controls how often a rule publishes alerts for a tracked group. A **suppression** can omit the alert for a signature, optionally scoped by address and direction. **EVE** is Suricata's event output. The collector and SIEM receive their own copies, potentially after filtering, loss or deduplication.

In a passive IDS deployment the sensor observes traffic at its capture point. An inline IPS can also apply a packet disposition. Alert frequency is a poor proxy for disposition. In the referenced 8.0.9 behavior, a rule using the `limit` threshold can still apply its drop action in IPS mode when an additional alert is limited. The action timing for other threshold types differs. EVE's `alert.action` describes the individual alert. If the final `verdict` is collected, read it separately because the same packet can match other rules. Verify live enforcement with evidence at the inline device and, where authorized, independently at the receiver.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/suricata-alert-threshold-evidence-en.svg' | relative_url }}" alt="Captured packets go through rule inspection. Matching traffic splits into an alert output branch and a separate disposition branch. EVE alerts are then forwarded to the SIEM.">
  <figcaption>Separate the stages during validation. Compare the input to the local EVE output, then check forwarding. Inline disposition needs evidence at the enforcement point.</figcaption>
</figure>

## 2. Read the settings in context

| Control | What changes | Evidence to preserve |
| --- | --- | --- |
| Baseline rule | No special alert limit on the tested SID in this fixture | Exact input, rule revision, configuration and local EVE |
| `threshold: type limit` | Limits alerts per tracked group over the configured interval | Tracking key, count, seconds and source timestamps |
| Address-scoped `suppress` | Omits the selected alert when an address matches the configured direction and scope | Generator and SID, address scope, direction and effective file |
| Collector deduplication | Changes how many copies are visible downstream | Local EVE records, shipper offsets or health, and downstream time and filters |

`track by_src` keeps distinct groups by source address. It does not identify individual users or machines behind a shared address. With `count 1, seconds 60` in the fixture below, the first alert per source is retained in each tested interval and additional matches within that interval are limited. Those settings are neither a measure of attempted connections nor a ratio for reconstructing true traffic volume. A suppression using `by_src` evaluates the source address; `by_dst` evaluates the destination. Global threshold settings, rule-local settings and suppression can coexist. Verify the effective configuration and version, and test one change at a time. Suppression does not undo rule state changes such as setting a flowbit.

## 3. A normal explanation and a coverage risk

In the fictional PCAP, five ICMP echo requests come from `192.0.2.10` and two from `192.0.2.20`. The destination `198.51.100.8` and both sources are documentation addresses. The first source has bursts at offsets 0–2 and 70–71 seconds. The second has one burst at offsets 3–4. The baseline packet rule should emit seven alerts. A one-per-source, 60-second limit should emit three. In a separate run with no rule-local limit and source suppression for `192.0.2.10`, only the two packets from `192.0.2.20` are expected to alert. The input remains identical.

A noisy source may be legitimately approved for a narrow exception. A shared NAT address, a broad source range or stale ownership can also cause unrelated events to disappear from the alert view. A quiet alert channel can have other causes: an inactive signature, missing packets, a mismatched protocol or direction, disabled EVE alert output, or a shipper/collector problem. Alert count alone cannot attribute activity or demonstrate that a network or application was compromised.

## 4. Triage a quiet signature

1. **Prove input coverage.** Record time range, interface, sensor identity, capture mode, direction and filters. Confirm the traffic or authorized control is visible in the PCAP or independent telemetry from the same point. Review sensor counters for the same process lifetime and look for capture or decoder errors. An upstream device's record cannot establish that every packet reached the sensor.
2. **Establish the effective rule.** Preserve engine version, configuration, loaded rule and threshold/suppression files, deployment time, and variables such as `HOME_NET` if the real signature uses them. Check the original SID/revision and required protocol context. Compare baseline with a single tuning change on approved input. Keep any exceptions bounded to a known owner and purpose, with a review date.
3. **Compare local and downstream output.** Require EVE `alert` output for this check. At minimum keep sensor identity, time, `src_ip`, `dest_ip`, protocol, `alert.gid`, `alert.signature_id` and `alert.rev`. Start with local output and then apply identical SID, sensor and time filters at the collector. Use additional transaction or flow evidence for correlation where available. Compare capture/event time as well as ingestion time because the two views may differ.
4. **Review impact and restore visibility.** If the local result changed unexpectedly, reproduce it with the deployed version and known input. For inline deployments, compare the final disposition with IDS/IPS mode and a receiver-side benign test where permitted. Keep evidence from before changing the rule or exception. After approved remediation, verify both a positive control that should alert and a negative control that should be limited or suppressed.

## 5. Offline lab · one capture, three comparisons

<a href="{{ '/assets/labs/suricata-alert-threshold-lab.py' | relative_url }}" download>Download the Python lab generator</a>

Run the following in an approved scratch directory with Python 3.10 or newer. The script writes a new `threshold-lab` directory and refuses to replace an existing directory. It generates a seven-frame Ethernet PCAP, two harmless ICMP alert rules, two threshold files and an optional EVE count checker. It opens no sockets. The PCAP writer and checker were executed in the cloud. Suricata replay commands were reviewed in the official documentation and were not executed for this chapter.

```sh
python3 suricata-alert-threshold-lab.py
cd threshold-lab
```

For the optional replay, use an approved Suricata 8.0.9 lab installation, a lab configuration with EVE alerts logging to `eve.json`, and fresh output directories. Replace `/path/to/suricata.yaml`. The exclusive rule option `-S` loads just the chosen rule file. `-r` reads the saved PCAP without sending traffic.

```sh
mkdir baseline limited suppressed
suricata -c /path/to/suricata.yaml -S baseline.rules -r traffic.pcap -l baseline --set "threshold-file=$PWD/empty.config"
suricata -c /path/to/suricata.yaml -S limited.rules -r traffic.pcap -l limited --set "threshold-file=$PWD/empty.config"
suricata -c /path/to/suricata.yaml -S baseline.rules -r traffic.pcap -l suppressed --set "threshold-file=$PWD/suppress.config"
python3 ../suricata-alert-threshold-lab.py --check .
```

The checker expects totals of **7 / 3 / 2** and checks both source counts, the rule revision and the destination. A missing EVE file calls for checking the configured output filename, process exit, rule-loading and file errors. A baseline mismatch calls for inspecting the PCAP, packet ordering and timestamp range, SID collisions, decoder and EVE settings. With a matching baseline, compare the effective per-rule options and suppression file before investigating the collector. Do not reuse output directories with appended event logs.

## 6. Check understanding

- **Seven packets and three alerts after tuning. Did the sensor lose four packets?** That conclusion needs capture evidence. In this fixture a per-source limit explains the difference on unchanged input.
- **A particular generator and SID no longer alerts for a source. Did the rule stop performing all work?** Suppression concerns alert output. State changes can still occur, and inline disposition needs its own evidence.
- **Local EVE has three alerts but the SIEM displays two. Where should you look first?** Compare the local event fields and timestamps with forwarding health, parsing, ingestion and query filters.

You are done when you can explain the three expected counts, specify the sensor and time for the comparison, and say what each record establishes about rule output and packet disposition. Review [Suricata sensor health]({{ '/wiki/suricata-sensor-health-evidence/' | relative_url }}) for input coverage and [EVE transaction correlation]({{ '/wiki/suricata-eve-transaction-evidence/' | relative_url }}) when you need application context.

## Official sources

Reviewed 2026-12-16. The rule and configuration scope is Suricata **8.0.9**, released on 2026-12-15. The EVE schema reference is the 8.0.1 guide from the same release series. Verify field availability and action semantics on the installed version.

- [OISF 8.0.9 release announcement](https://forum.suricata.io/t/suricata-8-0-9-released/6642)
- [8.0.9 rule thresholding](https://docs.suricata.io/en/suricata-8.0.9/rules/thresholding.html) and [global thresholding and suppression](https://docs.suricata.io/en/suricata-8.0.9/configuration/global-thresholds.html)
- [EVE JSON alert and verdict reference](https://docs.suricata.io/en/suricata-8.0.1/output/eve/eve-json-format.html#alert)
- [8.0.9 command-line options](https://docs.suricata.io/en/suricata-8.0.9/command-line-options.html)
