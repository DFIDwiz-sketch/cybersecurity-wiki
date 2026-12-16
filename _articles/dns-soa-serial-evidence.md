---
title: "DNS SOA Serial Evidence · Trace Authoritative Zone Convergence"
description: "Read serial wraparound, separate zone transfer from publication and caching, and classify eight offline evidence snapshots."
category: network
tags: [DNS, Network Security, DNS Monitoring, Blue Team, DFIR]
level: Beginner
updated: "2026-12-04"
translation_url: /ko/wiki/dns-soa-serial-evidence/
---

An approved DNS change moves an application to a new address. Some clients still see the old address. Start by asking whether the authoritative servers publish the same zone revision and record. Then examine what a recursive resolver retained. These are different clocks and different evidence sources.

Review [DNS Dynamic Update]({{ '/wiki/dns-dynamic-update-evidence/' | relative_url }}) for evidence that a write was accepted before tracking how the revision became visible.

## 1. What an SOA serial represents

A **zone** is a portion of DNS under one administrative authority. An **authoritative server** answers from that zone's data. A **primary** obtains the zone through its source of changes, such as a managed configuration or updates. A **secondary** obtains its copy by zone transfer. A hidden primary may be visible only to infrastructure that needs it. The topology in your inventory and transfer configuration is the best evidence of where a secondary actually obtains data.

The **Start of Authority (SOA)** record is at the zone apex. Its **SERIAL** is an unsigned 32-bit revision value used to compare versions. **REFRESH** gives the refresh interval, **RETRY** the interval after a failed refresh, and **EXPIRE** limits how long a secondary can remain authoritative without refreshing. These fields are in seconds. The SOA RR's own TTL and the SOA MINIMUM used in negative caching are separate from the refresh timing. Dates in serials, such as a team convention using YYYYMMDDnn, remain numbers on the same serial ring.

| Evidence | What it can establish | What still needs checking |
|---|---|---|
| Publisher change audit | Who made an approved change and what was intended | The revision and RRset actually loaded by each server |
| SOA observation with AA set | The reported serial from a particular authoritative vantage | The same zone, class, view and serving instance, and the target RRset |
| NOTIFY acknowledgement | A reply in the notification exchange | Whether a follow-up SOA check and any transfer occurred |
| Transfer completed at a secondary | That peer reports a completed transfer | Which revision was activated and what a direct authority probe received |
| Recursive reply and remaining TTL | What one resolver returned at that moment | Authority agreement, cache configuration, forwarding or stale serving |

## 2. Follow one approved publication

![An approved change is loaded by the primary. A notification prompts the secondary to compare SOA serials. A transfer may update the secondary, after which direct authority replies and recursive replies are checked independently.]({{ '/assets/diagrams/dns-soa-serial-evidence.svg' | relative_url }})

*The diagram shows a secondary's normal refresh path. A timer can initiate the check even when no notification is seen.*

In a fictional `training.example.` zone, the primary loads revision 101 and changes `api.training.example. A` from `192.0.2.10` to `192.0.2.20`. The primary sends NOTIFY. The secondary acknowledges. Seconds later a probe still observes 100 and the old address from that secondary. Once it checks SOA and detects 101, it can request the changes via **IXFR**. **AXFR** transfers the full zone. A response to an IXFR request may contain a full zone when the server cannot supply an incremental history.

After the transfer, a probe with recursion disabled checks the apex SOA and the changed A RRset directly at each approved authoritative endpoint. Keep the returned AA flag and RCODE together with the answer, and verify the peer and the serving view. Both now show serial 101 and `192.0.2.20`. A recursive resolver can still return the earlier address until its own cached data expires. A reduced TTL is useful context. It does not independently identify the resolver that stored the old address or prove its cache policy.

## 3. Compare the serials using the ring

Let `delta = (primary - secondary) mod 2^32`, with two authoritative observations from comparable views. A delta of zero means equal serials. A delta from 1 to 2,147,483,647 means that the primary serial is ahead of the secondary under RFC 1982. A delta greater than 2,147,483,648 gives the reverse ordering. At exactly 2,147,483,648, the comparison is undefined. Escalate that case using the known-good revision history.

For example, 0 is one step ahead of 4,294,967,295. Sorting the values as ordinary integers reverses this case. Avoid treating the calculation as global ordering across arbitrary revisions or as an elapsed-time counter. The advancing serial is a coordination signal. The exact target RRset is a second check because the same serial can appear in inconsistent answers after operational errors or across different views.

## 4. Collect and respond

1. **Establish comparable observations.** Record UTC, zone apex and DNS class, queried name and type, address and probe vantage, view or policy, AA, RCODE, SOA serial and target RRset. For anycast or load-balanced service, record the identified backend or note that it is unknown. Sample approved vantage points before generalizing. An AA bit is a claim in a DNS response. Use inventory and approved observation paths to establish which server supplied it.
2. **Follow notification, transfer and publication.** Gather notification send/receive events, SOA checks, transfer request and completion or refusal, loaded revision, and elapsed time against your service objectives. In BIND 9.20.31, the `notify`, `xfer-in` and `xfer-out` logging categories can help when routed to retained channels on the participating servers. Verify which version and configuration are deployed and which views and peers the events represent. A missing transfer log with logging disabled gives no evidence of absence. Check the peer's audit, connection telemetry and active-zone state.
3. **Investigate policy and integrity drift.** An unexpected transfer request could be misconfiguration or attempted disclosure of bulk zone data. A single request or refusal does not show that data left the server. Compare successful transfer records to approved peer identities, zone and view. Confirm the effective transfer ACL and transaction authentication requirements. TSIG uses a shared key to authenticate DNS transactions. Use an appropriately authenticated encrypted transport where confidentiality is required. In BIND 9.20.31, check effective `allow-transfer` and view/zone overrides. Its documented default is `none` when unspecified. Server-authenticated TLS alone does not authenticate the requesting peer. Preserve configuration and change history before restoring an approved revision through the authoritative publication process.
4. **Close the loop.** Verify the target RRset and serial across in-scope authority endpoints, then check the affected recursive path and user-facing service. Separate persistent drift from timing consistent with a cache; use [DNS negative caching]({{ '/wiki/dns-negative-cache-evidence/' | relative_url }}) if the stale result is a negative answer. Do not purge caches or change serials based on one mismatched probe.

## 5. Authorized offline exercise

Download <a href="{{ '/assets/labs/dns-soa-serial-evidence/zone-observations.json' | relative_url }}" download>zone-observations.json</a> and <a href="{{ '/assets/labs/dns-soa-serial-evidence/compare-zone-observations.py' | relative_url }}" download>compare-zone-observations.py</a> to one directory. They contain fictional, normalized probe observations from one intended zone and omit actual network exchanges. The script opens a local file, compares serials under RFC 1982, and evaluates a limited set of observations of complete, sorted A RRsets. It sends no DNS traffic. Values such as view and peer provenance have already been established in the exercise input.

~~~sh
python3 compare-zone-observations.py zone-observations.json
~~~

Classify the observing point and the next check for each case before reading the output.

| Case | Expected result | Next evidence |
|---|---|---|
| A | `authority-agreement` | Compare against the approved target; this pair alone says nothing about other secondaries. |
| B | `secondary-behind` | A NOTIFY reply is present. Look for refresh, transfer and activation. |
| C | `secondary-behind` | Primary serial 0 follows 4,294,967,295 on the ring. |
| D | `undefined-order` | Compare with revision history and publisher intent. |
| E | `same-serial-record-drift` | Compare zone contents and effective views with the approved source. |
| F | `different-context` | Collect from the same view before inferring lag. |
| G | `authority-unverified` | Confirm the unsuccessful observation and whether the endpoint serves the zone. |
| H | `recursive-difference` | The observed authoritative pair agrees. Inspect the resolver's cache and upstream routing. |

The Python 3.12 run verified all eight classifications. If the file cannot be opened, check the current working directory and downloaded filenames. If the JSON cannot be parsed, confirm it is the fixture rather than an HTML page. The lab verifies comparison and evidence interpretation. It does not exercise any real transfers, cache handling or BIND logging.

## 6. Check your reasoning

1. **Do equal serials prove the target record is correct?** Compare the actual RRset against the approved change. Case E has the same serial and different target data.
2. **The secondary replied to NOTIFY but still returns the old address. What next?** Find the follow-up SOA check, transfer outcome and activated revision for that peer and view.
3. **The authority pair agrees but the recursive resolver serves a different record. Is this proof of a poisoned cache?** Check the upstream selected by the resolver, its cache age and any forwarding or stale-answer settings. A mismatch alone cannot prove tampering.

**Completion criterion.** Classify A–H, calculate the modular delta in C and D, and write a handoff for H identifying the authority observations, the recursive gap and the next collection point. Use [DNS Investigation]({{ '/wiki/dns-investigation/' | relative_url }}) to continue with general DNS evidence.

## Official references

Reviewed 2026-12-04. Protocol references cover 1987–2024. BIND behavior is based on the 9.20.31 manual reviewed that day.

- [RFC 9499](https://www.rfc-editor.org/rfc/rfc9499.html) (2024) and [RFC 1035 §3.3.13](https://www.rfc-editor.org/rfc/rfc1035.html#section-3.3.13) (1987) · current terminology and SOA fields. For the modern negative-cache role of MINIMUM, see [RFC 2308](https://www.rfc-editor.org/rfc/rfc2308.html).
- [RFC 1982](https://www.rfc-editor.org/rfc/rfc1982.html), [RFC 1996](https://www.rfc-editor.org/rfc/rfc1996.html) and [RFC 1995](https://www.rfc-editor.org/rfc/rfc1995.html) (1996) · serial comparison, NOTIFY and incremental transfer. Some of these texts use historical primary/secondary terminology.
- [RFC 5936](https://www.rfc-editor.org/rfc/rfc5936.html) (2010), [RFC 8945](https://www.rfc-editor.org/rfc/rfc8945.html) (2020) and [RFC 9103](https://www.rfc-editor.org/rfc/rfc9103.html) (2021) · full transfer, current TSIG specification and transfer over TLS.
- [ISC BIND 9.20.31 configuration reference](https://bind9.readthedocs.io/en/v9.20.31/reference.html) · transfer controls and logging categories.

Continue with [DNS TSIG and zone transfer evidence]({{ '/wiki/dns-tsig-evidence/' | relative_url }}) to separate transaction authentication from transfer authorization and interpret key, MAC and time failures.
