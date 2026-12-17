---
title: "Sysmon DNS Query Event 22 · Attribute a Lookup to a Windows Process"
description: "Connect a Sysmon DNS query to its process and compare resolver, packet and connection evidence with twelve offline controls."
category: blue-team
tags: [Sysmon, Windows, DNS, Blue Team, Detection Engineering, DFIR]
level: Beginner
updated: "2026-12-17"
translation_url: /ko/wiki/sysmon-dns-query-evidence/
---

**Learning path** · [Sysmon investigation]({{ '/wiki/sysmon-investigation/' | relative_url }}) → Process DNS evidence → [Zeek DNS transaction evidence]({{ '/wiki/zeek-dns-transaction-evidence/' | relative_url }}) and [Windows connection auditing]({{ '/wiki/windows-wfp-connection-evidence/' | relative_url }}).

A workstation queried a name that appears in an alert. Four questions help you interpret the evidence. Which Windows process made the lookup? What answer did it receive? Did the request leave the host? Did that process use an answer? Each question calls for a different observation.

## What Event 22 records

A **DNS lookup** asks for data by name, such as the IPv4 addresses in A records. The **Windows DNS client** can use cached data or ask a configured recursive resolver. A **recursive resolver** obtains and caches answers for clients. A **sensor** records traffic it can see at its capture point. Microsoft's Sysinternals documentation describes Sysmon Event 22 as process DNS query telemetry for successful, failed and cached queries. Coverage requires a supported Windows build, a query path visible to the telemetry source and an effective configuration that logs the event. A program's own resolver can have a different path.

| Event 22 field | How to use it | What to cross-check |
| --- | --- | --- |
| `Computer`, `UtcTime` | Identify the source device and source timestamp | Keep the original System XML computer and compare clocks across sources |
| `ProcessGuid`, `ProcessId`, `Image` | Identify the reported process instance, numeric PID and executable path | Join the source host and GUID to Sysmon Event 1. PIDs can be reused |
| `QueryName` | Preserve the name as recorded | For ordinary ASCII DNS names, compare case-insensitively and handle the final root dot. Preserve the raw value and distinguish aliases or search suffixes |
| `QueryStatus`, `QueryResults` | Read the reported client result status and data | Interpret the installed schema and raw values. Read the separately observed wire response code, record type and answers in DNS telemetry |

The Event 22 schema gives you no general join key to a DNS packet. A Zeek `uid` ties records to a Zeek connection, and DNS `trans_id` is a protocol value scoped by traffic context. Neither is the Sysmon process identifier. Preserve original DNS and Sysmon timestamps separately from forwarding and ingestion times.

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/sysmon-dns-query-evidence.en.svg' | relative_url }}" width="360" height="418" style="max-width:100%;height:auto" alt="Event 22 names the process and query. Join the source host and ProcessGuid to process creation. Independently check resolver or network evidence and then look for a connection or application activity.">
  <figcaption>Start with the host evidence. Add independent observations to determine which parts of the activity can be confirmed.</figcaption>
</figure>

## Follow a normal update check

1. At 09:00:00 UTC, fictional `ws-a.training.example` records a Sysmon Event 1 for the training update client. At 09:00:10, Event 22 uses the same process GUID for `updates.training.example.` and reports status `0` and result `192.0.2.22`. These values are synthetic. A status of zero here represents a successful client lookup.
2. In this example the interface sensor sees the endpoint ask its designated resolver for type A and receive `192.0.2.22`. A point-in-time IP-to-device mapping and clock comparison support a match. Another process on that same host could have asked for the same name close in time. If plausible candidates remain, retain all of them.
3. At 09:00:12 a Sysmon Event 3 from the same process GUID records a TCP connection to `192.0.2.22:443`. The returned address and times support an association. A connection to a shared address does not establish which site or request the process used. The client's application log confirming the update request and response supplies that context.

If the endpoint answers from its cache, a later Event 22 can appear without a new packet at the sensor. An endpoint-only observation can also reflect missing, filtered or encrypted traffic, a path outside the capture point, or incomplete retention. Investigate with a verified capture point and resolver logs before deciding which explanation applies.

## Distinguish the observation points

| Observation | Supports | Limit |
| --- | --- | --- |
| Event 22 paired with Event 1 | The reported process instance made an observed lookup | Executable path and lookup alone establish neither intent nor subsequent use |
| DNS request and matching reply at a sensor or resolver | A transaction and answer at the point of observation | Shared resolver, proxy, NAT or concurrent requests can obscure the caller |
| Same process GUID and destination from Event 3 | Connection telemetry linked to the process | This event is disabled by default in the Sysinternals documentation. An observed destination need not identify an application request |
| App or proxy request/response | Request details for that layer, subject to logging | Coverage can vary, especially across TLS termination and proxy paths |

For a failed lookup, inspect the client status and resolver answer separately. The status is a host result and should not be joined mechanically to the DNS packet RCODE. `QueryResults` can contain multiple entries. Keep the original string and validate your parser against representative records before extracting addresses. A short time window can reduce false joins and still miss genuine activity. Set it from clock skew, observed query latency and the capture point.

## Collect, detect and respond

1. **Validate coverage on the endpoint first.** Check that Sysmon is running on the Windows devices you investigate. Verify the effective DNS Query event filtering against a permitted lookup, then confirm the original event and its forwarded copy. Use the installed Sysmon's schema output (`-s` for the Sysinternals CLI) and raw event XML to verify names and types. The `DnsLookup` configuration entry controls reverse DNS lookup and has a separate purpose from the Event 22 filter. Preserve the source configuration, version, channel and retention details. Review Events 4, 16 or 255 when available for service state, configuration change or errors. Check forwarding filters and backlog independently.
2. **Pivot in a defensible order.** Start with source host, process GUID and event time. Verify the same process instance using Event 1 and add parent, command line, signer or hash evidence where collected. For cross-source DNS correlation, compare the original names, mapped client address and time, and when known, type, resolver, transport and answers. Keep the Zeek flow and DNS identifiers with their source scope. For later connections join the process GUID and source host and compare destination, port and timing. Record missing sources.
3. **Test alternatives before escalation.** A malicious program can use ordinary lookups for infrastructure discovery or periodic communication. Updaters, retries, prefetching, security scanners and shared infrastructure can produce similar patterns. A single domain, apparent periodicity or query result rarely identifies a compromise. Investigate a rare name together with unexpected process lineage and corroborating connection or app activity. Avoid inferring which person or component requested resolution when a shared application or system service intermediates.
4. **Preserve and scope before responding.** Retain original endpoint events and relevant resolver, proxy, network and process records with UTC bounds and integrity metadata. DNS names can contain internal hostnames or identifiers. Limit access and export to the case scope. Where multiple sources support unauthorized activity, use the approved containment process and recheck both endpoint behavior and network or application outcomes.

On an authorized Windows source with read access and Sysmon telemetry, this PowerShell example reads up to 20 of the most recent matching events in a 30-minute window. It displays raw XML, which may contain sensitive names and paths. Validate the installed product and time window before interpreting an empty result. This query was reviewed against PowerShell documentation.

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    ProviderName = 'Microsoft-Windows-Sysmon'
    Id = 22
    StartTime = (Get-Date).AddMinutes(-30)
} -MaxEvents 20 | ForEach-Object { $_.ToXml() }
```

## Offline exercise · compare twelve evidence cases

Download [the Python exercise]({{ '/assets/labs/sysmon-dns-query-evidence.py' | relative_url }}) and run it in an authorized training environment with Python 3.10 or later. The script builds original synthetic XML and compares fixture records in memory. It uses a five-second candidate window and a trusted fixture mapping from network client to endpoint. Production data requires its own clock and address validation. The fixture uses one plain IP address as the result and does not implement a general Sysmon result parser.

```bash
python3 sysmon-dns-query-evidence.py
```

Predict which linkage survives if the PID matches but the GUID changes, if the same name appears on another host, and if two wire candidates remain. Confirm the final line is `12/12 matched`. If you cannot open the file, confirm the filename and directory. If a modified case yields an unexpected result, inspect the provider, channel, ID, source host, GUID and time before widening the match. The cases were executed in Python 3.12.16. Live Sysmon, Zeek and PowerShell collection were reviewed from documentation and were outside that execution.

## Check your reasoning

1. **Can successful Event 22 prove that a packet left the device?** A cached result can be recorded too. Measure the intended interface or use an appropriate resolver log for wire evidence.
2. **Two clients share a translated address and queried the same name in one second. Which event belongs to the process?** Keep both candidates until a trusted attribution source and additional transaction context distinguish them.
3. **Event 22 returns two addresses. Event 3 uses one. Does this prove the HTTP request?** It provides a connection candidate. Use application or proxy records to verify what was requested.
4. **No Event 22 is found. Is DNS activity ruled out?** Check source query path, supported build, filter rules, channel retention and forwarding. Use an independent sensor or resolver if it covers the relevant path.

**Completion criteria** · Explain the four observation layers, reproduce all twelve results, and write a timeline that labels one confirmed source observation, one plausible join and one remaining coverage question.

## Official references

Reviewed 17 December 2026. Use the local event version and configuration to interpret installed builds.

- Microsoft [Sysinternals Sysmon v15.31](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon), 15 December 2026. Event 22 coverage, Event 3 defaults, configuration and schema inspection. The earlier Windows 8.1 introduction documents telemetry history.
- Microsoft [Sysmon events](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events) and [configuration](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-configuration-files), Windows 10/11 documentation. [SysmonCommon manifest](https://github.com/microsoft/SysmonCommon/blob/main/manifest.xml), source schema reviewed on the same date.
- Microsoft [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.6), PowerShell 7.6. Hashtable filters for the Windows event channel.
- Zeek [DNS::Info](https://docs.zeek.org/en/v9.0.1/scripts/base/protocols/dns/main.zeek.html), 9.0.1. Sensor-side transaction fields and scope.
