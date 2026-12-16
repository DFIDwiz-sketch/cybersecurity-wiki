---
title: "DNS64 and NAT64 · Follow a Synthesized AAAA to IPv4"
description: "Distinguish native IPv6 from DNS64 synthesis, then verify an IPv6-to-IPv4 flow using translation evidence."
category: network
tags: [DNS, IPv6, DNS64, NAT64, Network Monitoring, Blue Team, DFIR]
level: Beginner
updated: "2026-12-17"
translation_url: /ko/wiki/dns64-nat64-evidence/
---

An IPv6-only client receives an AAAA answer for a service whose DNS publishes only IPv4. That can be expected. This chapter explains how the answer was assembled and how to verify what happened to the resulting connection. For DNS terminology and response codes, start with [DNS fundamentals]({{ '/wiki/dns-investigation/' | relative_url }}).

## 1. Separate name resolution from packet translation

An **A record** contains an IPv4 address. An **AAAA record** contains an IPv6 address. **DNS64** can synthesize an AAAA record from an existing A record when usable native AAAA data is absent. This gives an IPv6-only application a destination it can try without making the service itself run IPv6. A **translation prefix**, often called **Pref64**, tells the network and translator which IPv6 destinations represent IPv4 endpoints. **NAT64** translates packets. A **stateful** translator maintains mappings between IPv6 source addresses and ports and IPv4 source addresses and ports, plus session state where applicable.

| Evidence | What it supports | What to check separately |
| --- | --- | --- |
| Native AAAA in the same DNS view | An IPv6 address was published for the terminal owner | Whether the client selected it or connected successfully |
| Client AAAA matches the active Pref64 and source A records | Synthesis is consistent with the observed inputs | Resolver policy or synthesis record, other cache or DNS views, and traffic |
| NAT64 mapping and matching ingress and egress flows | The observed client tuple can be connected to the translated IPv4 tuple | Return traffic, TLS verification, and application success |
| IPv4-side source address alone | Traffic came from that visible address | Which internal client used it. Translators may share an IPv4 address across clients |

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/dns64-nat64-evidence-en.svg' | relative_url }}" width="360" height="530" alt="Two separate phases. The resolver compares native AAAA and A data and can return a synthesized AAAA. Later the client sends IPv6 traffic to the NAT64 translator, which records a mapping and sends IPv4 traffic toward the service.">
  <figcaption>Figure 1. DNS64 supplies an address. NAT64 translates traffic only when packets reach the translator.</figcaption>
</figure>

## 2. Read the DNS decision in order

1. Follow an alias chain to the terminal owner and check what the resolver actually saw. A usable native AAAA normally takes precedence. RFC 6147 defines exceptions for configured exclusions.
2. A **NODATA** response for AAAA generally means the name exists and the relevant AAAA set is empty. If a suitable A record exists, the resolver can embed its IPv4 address in the configured Pref64. **NXDOMAIN** is a name error and follows ordinary DNS error handling. Other upstream response codes can enter the no-AAAA path under RFC 6147 section 5.1.2. An observed client-side **SERVFAIL** still needs investigation. Separate upstream DNS errors, validation failures and the final resolver outcome. The exercise classifies evidence already observed and does not implement a complete resolver.
3. RFC 6052 specifies prefix lengths of 32, 40, 48, 56, 64 and 96 bits. For /96, the last 32 bits carry the IPv4 address. Shorter layouts use a reserved octet at bits 64–71 and can split the IPv4 bytes around it. For offline comparison, use the actual prefix and length. A last-four-bytes shortcut only works for /96. The well-known prefix `64:ff9b::/96` cannot represent non-global IPv4 addresses under RFC 6052. This exercise uses a documentation network-specific prefix and documentation IPv4 addresses. These values are an illustration and should never be routed.
4. DNSSEC validation can be done at a validating DNS64 resolver before synthesis. An upstream A signature does not become an authoritative signature over the generated AAAA. Record who validates, query flags and resolver behavior. The DNSSEC OK bit (`DO`) requests DNSSEC data, Checking Disabled (`CD`) controls validation handling, and the Authentic Data bit (`AD`) conveys the responding resolver's authentication signal. A downstream validator may need to validate the original data and perform synthesis itself. Consult RFC 6147 section 3 and [DNSSEC validation]({{ '/wiki/dnssec-validation-evidence/' | relative_url }}). Investigate trust or view differences rather than disabling validation.

## 3. Follow a normal connection

In the fictional lab, the terminal name `api.example.test` has A `192.0.2.33` and returns NODATA for AAAA through the same DNS view. The DNS64 client receives `2001:db8:122:344::c000:221` with Pref64 `2001:db8:122:344::/96`. The hex bytes `c0 00 02 21` encode the IPv4 address.

At second 40 on the lab clock, the translator sees TCP from `[2001:db8:1::7]:51420` to the synthesized destination on port 443. At second 41 it emits IPv4 TCP from `198.51.100.7:62010` to `192.0.2.33:443`. A mapping on the same translator instance binds these tuples during that interval. A later connection using the same IPv4 source address and a different source port might belong to another client. Even with a verified mapping, distinguish an outgoing attempt, a reply and a successful application transaction.

## 4. Collect evidence and decide where to respond

| Observation | Collect or compare | Action |
| --- | --- | --- |
| Client view shows a surprising AAAA | Exact query name and type, aliases, response and TTL, resolver identity and policy, same-view upstream A and AAAA, known prefix | Confirm the intended resolver and translation prefix. Identify split DNS, cache or unexpected policy changes before assigning cause |
| Synthesized answer but no translator ingress | Client route choice, client capture or flow, destination prefix, edge forwarding | Verify that the chosen Pref64 reaches the intended translator |
| Ingress observed but egress absent | Direction, interface, instance, mapping or session data, drop counters and access policy | Inspect that translator and routing path. Record capture gaps and sampling limits |
| Both legs visible but no application success | Forward and return tuples, transport outcome, service-side records and TLS result | Determine whether the failure is reachability, authentication or the application |

If a resolver or translation configuration changes without approval, an unexpected address can redirect traffic or simply break reachability. Preserve resolver and routing changes, approved prefixes, interface or workload identity, and time-aligned captures. A prefix match, unexpected source geography or a shared source IP alone cannot establish misuse or identify an actor. For NAT64 correlation, keep protocol, timestamps with time zone and clock uncertainty, both source and destination addresses and ports, translator instance and scope. Prefer a per-flow mapping or session record if the product exposes it. A single binding may be shared by multiple sessions. Capture on both sides when authorized. Flow summaries can be sampled or lack return-side visibility, and encrypted DNS requires an authorized endpoint or resolver observation.

For a real implementation example, Cloudflare Gateway documents opt-in DNS64 using the well-known prefix and requires the operator's network to supply NAT64. The enabled resolver and packet path are separate deployment checks. RFC 7050 describes discovery using `ipv4only.arpa` through the resolver used by the client. RFC 8781 defines a Pref64 option in IPv6 Router Advertisements. Discovery describes the observed link or resolver context and cannot by itself prove that a translator is reachable. See [IPv6 Router Advertisement evidence]({{ '/wiki/ipv6-router-advertisement-evidence/' | relative_url }}).

## 5. Run an offline evidence exercise

Download [the Python DNS64 and NAT64 exercise]({{ '/assets/labs/dns64-nat64-evidence.py' | relative_url }}) to a directory you control. Use Python 3.9 or later. It uses the standard library, makes no queries, sends no traffic, and contains only documentation addresses.

```sh
python3 dns64-nat64-evidence.py
```

| Checks | Expected observation |
| --- | --- |
| Six address layouts | The same A address yields distinct, fixed test vectors for /32 through /96 as specified in RFC 6052 |
| Eight DNS observations | Native data, consistent synthesis, absent evidence and failed resolution stay separate. Matching a prefix without the expected embedded A is insufficient |
| Four translation observations | One synthetic pair links. A wrong translated source port, expired mapping or different translator makes the link unproven |

Expect `18/18 checks matched.` The exercise ran with Python 3.12.16. All DNS responses and flow records in the script are synthetic. No live resolver, router, NAT64 service or vendor environment was exercised. If a check differs, re-download the file and compare the named failed case against the table. For an approved device test, use a DNS view, IPv6-only client and IPv4 service you control. Compare native AAAA from a controlled dual-stack name with an A-only name, capture both translator interfaces, and document whether a connection and application operation succeeded.

## 6. Check your reasoning

1. **A client sees Pref64 in an answer. Did traffic leave the translator?** The answer concerns resolution. Look for an ingress flow, a matching active mapping and IPv4 egress evidence.
2. **Why is the same IPv4 source address insufficient?** The translator can share it across clients. Use the complete tuple, instance and time context.
3. **A DNS64 resolver returns an answer but standalone DNSSEC validation differs. Is forgery established?** Verify where validation and synthesis happened, which records were signed, and the query flags and policy.
4. **What can you say if only outgoing egress is observed?** Report the observed translated attempt. Obtain return-flow or service evidence before claiming success.

Complete the chapter when you can explain the two phases, reproduce the 18 checks, and name the evidence missing in each unproven flow case. Continue with [network monitoring]({{ '/wiki/network-monitoring/' | relative_url }}).

## Official references

Reviewed 2026-12-17.

- [RFC 6147](https://www.rfc-editor.org/rfc/rfc6147.html) · April 2011. DNS64 synthesis, exclusion rules and DNSSEC roles.
- [RFC 6052, section 2](https://www.rfc-editor.org/rfc/rfc6052.html#section-2) · October 2010. Embedded address lengths, reserved octet, well-known prefix and example vectors.
- [RFC 6146, section 3](https://www.rfc-editor.org/rfc/rfc6146.html#section-3) · April 2011. Stateful NAT64 mappings and session handling.
- [RFC 7050](https://www.rfc-editor.org/rfc/rfc7050.html) · November 2013. DNS-based prefix discovery. [RFC 8781](https://www.rfc-editor.org/rfc/rfc8781.html) · April 2020. Router Advertisement option.
- [Cloudflare Gateway DNS64](https://developers.cloudflare.com/cloudflare-one/traffic-controls/resolver-endpoints/dns64/) · October 2026 product documentation. Resolver configuration and the operator's NAT64 dependency.
