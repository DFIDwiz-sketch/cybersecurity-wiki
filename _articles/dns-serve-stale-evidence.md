---
title: "DNS Serve Stale · Investigate Expired Answers During an Outage"
description: "Separate fresh cache hits, expired answers and resolution failures with resolver evidence and a virtual-clock lab."
category: network
tags: [DNS, DNS Caching, Extended DNS Errors, Network Monitoring, Blue Team, DFIR]
level: Beginner
updated: "2026-12-04"
translation_url: /ko/wiki/dns-serve-stale-evidence/
---

One office resolves a service to its old address after a DNS change. Another office gets the new address. Before calling the old answer a poisoned cache, find which recursive resolver served it, when its copy expired and whether it could refresh it. Start with [DNS fundamentals]({{ '/wiki/dns-investigation/' | relative_url }}) if resolvers and authorities are new to you.

## 1. Three clocks explain the same answer

An **authoritative server** supplies the zone's records. A **recursive resolver** follows the DNS hierarchy (or uses a forwarder) and can reuse cached answers. A record's **time to live (TTL)** controls its ordinary cache lifetime. A compatible resolver can retain eligible expired data for a bounded period and answer from it when it cannot refresh the data. This is **serve stale**. An outage might affect the resolver's route to the authority while a query from your laptop still works.

| Clock | Starts from | What it measures |
| --- | --- | --- |
| Fresh cache lifetime | The resolver acquired the answer | How long ordinary reuse can continue |
| Maximum stale retention | The entry expired, in the model below | How long expired data stays eligible under the resolver's policy |
| TTL returned with a stale answer | The resolver sends a stale response | How long a downstream cache may reuse the delivered record |

RFC 8767 requires a positive TTL on an expired record returned in a stale response and recommends 30 seconds. That TTL is not the original TTL, the age of the record or the remaining stale-retention window. A low TTL can also occur on a fresh answer. Implementations can differ in when they begin refreshing, how long they wait before replying and when they retry.

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/dns-serve-stale-en.svg' | relative_url }}" width="360" height="336" alt="The resolver caches an authoritative answer, then its normal TTL expires. If refresh fails it can serve eligible stale data temporarily, then replace it when a refresh succeeds.">
  <figcaption>Figure 1. This path assumes stale serving is enabled, data remains eligible and an upstream refresh succeeds later.</figcaption>
</figure>

## 2. Read positive and negative signals

| Observation | What it can support | Check next |
| --- | --- | --- |
| NOERROR, old address, decreasing TTL | Ordinary cache reuse is possible | Record a prior response and account for forwarders or per-client views |
| NOERROR, old address, EDE 3 | The responder reported a stale answer | Correlate the specific resolver and upstream attempt |
| NXDOMAIN with EDE 19 | The responder reported stale NXDOMAIN | Confirm the exact QNAME, resolver and authority history |
| SERVFAIL | Resolution failed at the answering server | Check logs, whether eligible stale data existed and the resolver configuration |
| Successful answer with no EDE | The normal response code and records are available | Use resolver logs to establish freshness or stale use |

Extended DNS Errors (EDE) are supplementary EDNS metadata. EDE 3 is Stale Answer. EDE 19 is Stale NXDOMAIN Answer. Their availability depends on the resolver and path. Absence cannot rule out stale use. Read the RCODE independently. A newly authoritative NXDOMAIN is a different observation from stale NXDOMAIN. See [DNS negative caching]({{ '/wiki/dns-negative-cache-evidence/' | relative_url }}) and [Extended DNS Errors]({{ '/wiki/dns-extended-error-evidence/' | relative_url }}).

## 3. Walk the normal timeline

**Fictional example.** At t=0, a resolver caches `portal.example.test. A 192.0.2.10` with TTL 20. At t=15, a client receives the old address with TTL 5 from fresh cache. At t=21, the authority is unreachable from that resolver. The resolver returns the expired address with TTL 30 and EDE 3. At t=26, a permitted refresh reaches the authority and learns `192.0.2.20`. A client that cached the old stale reply may keep using it until its own received TTL expires. The resolver and downstream caches recover on different timelines.

Expired records can keep traffic flowing through a short outage. If they refer to infrastructure retired or reassigned during a migration, they can also extend the time during which clients try that address. A temporary outage, split-horizon DNS, a forwarding cache or stale serving can produce old answers. Investigate inconsistent or unexpected data without attributing an attack from a TTL or address alone.

## 4. Collect and respond

1. Capture QNAME, QTYPE, RCODE, the full answer records and TTLs, EDE where present, timestamp, and the resolver endpoint. Identify the expected DNS view and forwarder. Keep the client and resolver timestamps distinct. Preserve DNSSEC validation evidence separately. A TTL increase does not show RRSIG freshness, and the AD bit alone does not establish cache age.
2. On an authorized network with an installed BIND `dig` client, replace the following example addresses and name with your test resolver and authority. Collect both responses with timestamps. The second command requests no recursion. Compare the AA flag and confirm the target is authoritative and serves the intended view. An external probe may have different reachability from the resolver.

```bash
dig @192.0.2.53 portal.example.test. A +edns=0
dig @192.0.2.54 portal.example.test. A +norecurse +edns=0
```

3. Preserve resolver upstream timeouts, stale-answer telemetry, configured retention and client-facing TTL where available. ISC's BIND 9.20 reference describes separate controls for retaining stale cache entries and returning them, and the `serve-stale` logging category. Check settings, runtime status, version and view before relying on that signal. A capture near the client may lack upstream exchanges. With encrypted DNS, use authorized endpoint or resolver telemetry.
4. Compare the old address with asset and change records. Correlate connections and application errors over the same interval. Restore the resolver's upstream reachability or fix the authoritative data through the approved change path. Verify both fresh recursive resolution and downstream client recovery, especially if the old address is no longer safe to use.

## 5. Virtual-clock lab

Download [dns_serve_stale_lab.py]({{ '/assets/labs/dns_serve_stale_lab.py' | relative_url }}) and run with Python 3.7 or later on a system you own or are authorized to use:

```bash
python3 dns_serve_stale_lab.py
```

The model retains expired data for 40 seconds after TTL expiry. It returns TTL 30 when serving stale and does not extend its internal expiry. Compare t=15, t=21 and t=26. Then compare a failed refresh with stale disabled, with an empty cache, and just before and at the expiry boundary. Expect `12 simulated observations matched`. If a case fails, the assertion shows its name and expected and observed results. Python 3.12.16 passed all cases. The lab uses fictional addresses and no DNS traffic. BIND, DNSSEC and `dig` behavior were reviewed through documentation.

## 6. Check your interpretation

1. **Does TTL 30 prove stale serving?** No. Look for EDE and resolver telemetry, then verify cache and query history.
2. **Can the client still have the old address once the resolver has the new record?** Yes. It can have a separate downstream cache with time left.
3. **Does SERVFAIL prove the authority is down?** It shows resolution failure at the responder. Check upstream reachability, policy and DNSSEC evidence for the affected resolver.

**Completion criteria.** Explain the three clocks and all lab transitions. For a real case, identify which resolver and view answered, then name the records needed to confirm stale serving and client recovery.

## Official references

Reviewed 2026-12-04. RFC 8767 and RFC 8914 are from 2020. BIND settings and logging are documented for the 9.20 branch. Verify deployed versions and settings independently.

- [RFC 8767 · Serving Stale Data to Improve DNS Resiliency](https://www.rfc-editor.org/rfc/rfc8767.html).
- [RFC 8914 · Extended DNS Errors](https://www.rfc-editor.org/rfc/rfc8914.html).
- [ISC · BIND 9.20 Configuration Reference](https://bind9.readthedocs.io/en/bind-9.20/reference.html) and [BIND 9.20 man pages](https://bind9.readthedocs.io/en/bind-9.20/manpages.html).
