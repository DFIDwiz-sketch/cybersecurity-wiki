---
title: "DNS Dynamic Update · Trace Write Authorization and Published Records"
description: "Follow RFC 2136 prerequisites, update policy and authoritative answers. Practice interpreting twelve synthetic evidence cases."
category: network
tags: [DNS, DNS Monitoring, DNS TSIG, Network Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-17"
translation_url: /ko/wiki/dns-dynamic-update-evidence/
---

**Learning path** · [DNS resolution]({{ '/wiki/dns-investigation/' | relative_url }}) → [TSIG transaction authentication]({{ '/wiki/dns-tsig-evidence/' | relative_url }}) → Dynamic Update → [SOA serials and zone convergence]({{ '/wiki/dns-soa-serial-evidence/' | relative_url }}).

A deployment controller changes the address for a service. The update client reports `NOERROR`, but a user still resolves the previous address. First establish what the write requested and which authoritative server handled it. Then verify what was served at each point between the primary and the user.

## What DNS UPDATE changes

An authoritative server serves records for an administrative portion of the DNS tree called a **zone**. An **RRset** is the set of records with the same owner name, class and type. For example, two IPv4 addresses at one IN A name form one RRset. RFC 2136 gives automation a way to add or delete records or sets through the **UPDATE** opcode. DHCP registration and controlled service migrations are examples of workflows that can use it. The protocol scopes one request to one zone. A forward A record and its reverse PTR record typically belong to separate zones and require separate transactions.

| Message section | Purpose | What to preserve |
| --- | --- | --- |
| Zone | Select the zone name and class. The zone section uses SOA as its type | Zone name, class, receiving server and selected view |
| Prerequisite | Require a name or RRset to exist or be absent, or require exact existing RRset values | Expected name, type, predicate and values where applicable |
| Update | Describe which records to add or delete | Each operation, owner, type, record data and TTL where relevant |
| Additional | Carry supplementary records, including TSIG if used | Authentication mechanism, key identifier and validation result. Keep secret material out of routine logs |

A value-dependent prerequisite compares the entire current RRset's record data. Order and TTL do not enter that comparison. If a request requires the A set to contain only one address and two are present, the check fails even if one is the expected address. The primary must process the request atomically with respect to concurrent updates and queries. A failed prerequisite leaves all changes from that request unapplied. Each secondary and cache has its own timing.

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/dns-dynamic-update-evidence.en.svg' | relative_url }}" width="360" height="418" style="max-width:100%;height:auto" alt="A write names one zone and conditions. The authority checks authentication, policy and prerequisites. Read the primary RRset, then check the secondary and the recursive resolver separately.">
  <figcaption>Use the request and authority logs to explain the decision, then inspect answers from each serving point.</figcaption>
</figure>

## A normal address change

1. The change record authorizes moving fictional `app.training.example.` from `192.0.2.10` to `192.0.2.20`. Both addresses are documentation examples. The controller expects the old address to be the complete A RRset and submits the deletion and addition in one request.
2. The primary validates the transaction's TSIG MAC. Its update policy grants the controller identity permission for the specific owner and A type in the intended view. Authentication identifies the credential used. Policy decides what it may change.
3. The authoritative data satisfies the prerequisite. The primary processes the change and returns `NOERROR`. The investigator then observes `192.0.2.20` in a direct authoritative answer from the primary and records its SOA serial.
4. A secondary later serves the new RRset. A recursive resolver may retain the earlier answer until its cached entry expires, subject to resolver policy. To compare observations, record the time, full name, type and class, server and vantage point, authority flag, response code, TTL and returned data. Ask for SOA at the zone apex, and for A at the record's owner name. Use the same intended view and query direct authorities with recursion disabled. A hidden primary may require an authorized management vantage point.

## Interpret the reply and the evidence

| Signal | Interpretation in UPDATE context | Verify next |
| --- | --- | --- |
| `NOERROR` | The server reported success. An operation can be a no-op, such as adding a duplicate record | Exact before/after RRset at the intended primary, plus competing writes |
| `NXRRSET` or `YXRRSET` | An expected existing or exactly matching set was absent or mismatched, or a set required to be absent already exists, respectively | The submitted predicate and the RRset at the decision time |
| `NXDOMAIN` or `YXDOMAIN` | A prerequisite about whether a name is in use failed | The UPDATE opcode, target zone, name and prerequisite |
| `REFUSED` | The server declined the request. Policy denial is one explanation | Authorization log, authenticated identity, requested operation and policy available at that time |
| `NOTAUTH` or `NOTZONE` | Wrong authority or an out-of-zone name, respectively, in base UPDATE processing. TSIG errors can also appear with `NOTAUTH` | TSIG extended error if present, receiving view and zone boundaries |
| No reply in the capture | The observed request has no visible outcome at this sensor | Capture direction, transport and server-side logs. Query the resulting state before retrying |

A higher SOA serial can reflect an unrelated change. A later DNSSEC validation success establishes data authenticity under the zone's signing chain and validation policy. Approval of the write still depends on the update identity and authorization evidence.

## Misuse, detection and response

A shared writer credential or an overly broad grant can let an authorized workload change names beyond its job. A compromised or misconfigured controller could redirect a service or alter MX records. The resulting data can look ordinary and, in a signed zone, may subsequently be signed by normal infrastructure. Compare effective permissions with the names and types each writer is expected to maintain. IP addresses help establish where an update entered the network. Forwarding, NAT or a shared credential can make the address a poor identifier of the original writer.

1. Enable and verify collection on the primary and any forwarding authority. For ISC BIND 9.20, route the `update` and `update-security` logging categories to retained channels and check positive and negative control events for your version and log level. Capture request and response only at authorized points that see the UPDATE traffic. Resolver query logs alone can miss an update path. Keep synchronized UTC timestamps, peer and transport, message ID, site or view, zone, owner, type, key name, authentication and policy outcomes, and DNS and TSIG result codes where available. A message ID alone is reused. Join with the connection or endpoint tuple, zone and time. Log formats and fields vary.
2. Anchor alerts on accepted changes to protected names, unexpected owner/type changes for a writer, or a burst of prerequisite conflicts. Join the authoritative change with the scheduler, approved ticket and DHCP or deployment audit where applicable. Conflicts immediately after a controller rollout can indicate concurrent legitimate writers using stale input. Record coverage gaps separately from a negative result.
3. Preserve the primary's zone and journal using a consistent snapshot or approved product export, plus relevant server, change and signer logs. In BIND, the text zone file can lag the loaded state because dynamic changes are journaled before a later dump. A journal can also contain incoming incremental transfers. Treat it as state history and link it to actor evidence from elsewhere. Avoid editing the live journal.
4. When evidence supports an unauthorized change, contain the writer or narrow its grant with the DNS owner, preserve logs before rotation, and restore the approved RRset through the controlled change process. Check direct primary and secondary answers, then the resolver path used by affected clients. Scope follow-up to the names, RR types, views and interval in which the credential or policy could apply.

## Offline control exercise

Use [the Python exercise]({{ '/assets/labs/dns-dynamic-update-evidence.py' | relative_url }}) on an authorized training machine with Python 3.10 or later. It classifies synthetic evidence in memory and does not send DNS traffic. Each case supplies a reply code, authentication, policy and prerequisite results, and what the three observation points saw. `old`, `new` and `missing` represent normalized observations for one target RRset. Missing means the checkpoint was not sampled.

```bash
python3 dns-dynamic-update-evidence.py
```

Before running, predict the results for `stale prerequisite`, `unexplained NOTAUTH`, `secondary behind` and `resolver still old`. The final line should read `12/12 matched`. The resolver difference only narrows the investigation to a later vantage point. Check the resolver's upstream, view and cached lifetime before attributing the difference to cache retention. If Python cannot open the file, check the saved filename and working directory. If a case differs after edits, compare it with the original and check whether an observation was recorded as `missing` or `old`.

The twelve controls ran in Python 3.12.16. They test evidence classification, not wire encoding, signature verification, zone writes, or product integration. BIND behavior was reviewed against the versioned manuals.

## Check your interpretation

1. **The TSIG check passed, but the A write was refused. What else is needed?** Check the effective policy for the authenticated key, owner, type and selected zone/view. A valid MAC does not prove the writer was granted that operation.
2. **The client required the exact previous A set. Why might `NXRRSET` be normal?** Another legitimate writer may already have changed the set. Use the recorded predicate and authoritative state at the time, rather than today's answer, to determine what failed.
3. **Both authorities serve the new address while the resolver returns the old one. Is the cause proven?** The discrepancy is downstream of the sampled authorities. Check whether that resolver reached the same authority and view, and inspect its cache and policy.
4. **The response is missing, but the new address is visible. Can you attribute the change to this request?** Only if you can tie it to a matching authoritative update event or comparable write audit. The observed data establishes state at one point in time.

**Completion criteria** · Classify all twelve cases, explain how a valid TSIG can coexist with a denial, and identify the exact evidence needed to distinguish an accepted request, a published update and an affected client's answer.

## Official references

Reviewed 17 December 2026. The historical base protocol and its secure update extensions explain the wire model. Use the documented policy and logging of your installed server.

- [RFC 2136 §§2–4](https://www.rfc-editor.org/rfc/rfc2136.html), April 1997. Sections, response codes, processing and atomicity. See [RFC Editor status](https://www.rfc-editor.org/info/rfc2136/) for updates and errata.
- [RFC 3007 §§2–3](https://www.rfc-editor.org/rfc/rfc3007.html), November 2000. Authenticated messages and update policy. [RFC 8945](https://www.rfc-editor.org/rfc/rfc8945.html), November 2020, replaces the older TSIG RFC 2845 cited there.
- [RFC 4035](https://www.rfc-editor.org/rfc/rfc4035.html), March 2005. DNSSEC signing and validation context, including updates to RFC 2136 and RFC 3007.
- ISC BIND 9.20 reference snapshots. [Dynamic Updates and The Journal File, 9.20.12](https://bind9.readthedocs.io/en/v9.20.12/chapter6.html#dynamic-updates) and [Configuration Reference, 9.20.24](https://bind9.readthedocs.io/en/v9.20.24/reference.html), sections on logging categories and dynamic update policies.
