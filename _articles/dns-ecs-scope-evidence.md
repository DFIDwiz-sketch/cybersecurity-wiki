---
title: "DNS EDNS Client Subnet · Read Source Prefix and Response Scope"
description: "Distinguish client prefix disclosure, authoritative answer scope and resolver cache reuse, then verify fifteen offline cases."
category: network
tags: [DNS, EDNS, Network Monitoring, Blue Team, DFIR]
level: Intermediate
updated: "2026-12-09"
translation_url: /ko/wiki/dns-ecs-scope-evidence/
---

**Learning path** · [DNS investigation]({{ '/wiki/dns-investigation/' | relative_url }}) → EDNS Client Subnet → [QNAME minimisation]({{ '/wiki/dns-qname-minimisation-evidence/' | relative_url }}) and [Zeek DNS transaction evidence]({{ '/wiki/zeek-dns-transaction-evidence/' | relative_url }}).

Two offices resolve the same service name and receive different addresses. One office reports elevated latency. Before attributing the change to a DNS incident, ask what network information left the resolver, which answer scope the authority returned, and whether the second client received a cached answer.

## 1. Why a resolver sends a prefix

A **stub resolver** usually asks a **recursive resolver** to resolve a name. The recursive resolver can serve a cached answer or query DNS infrastructure, including the **authoritative server** for the zone. That server often sees the recursive resolver's source IP. If a shared resolver serves clients far apart, its address can be an imperfect input for selecting a nearby content delivery network (CDN) endpoint.

**EDNS Client Subnet (ECS)** is an optional extension, carried as EDNS option **8** in the OPT pseudo-record. A resolver can disclose a network prefix to help the authority choose an answer. A **prefix** describes the leading bits that define an address block. For example, `10.82.0.0/24` fixes 24 IPv4 bits and covers addresses from `10.82.0.0` through `10.82.0.255`. Use of the option trades additional metadata and cache complexity for potentially better routing.

| Field or observation | Meaning on the observed leg | Practical check |
| --- | --- | --- |
| IP packet source | Sender of the packet at that capture point | Compare the observed sender with the intended resolver or forwarder |
| ECS FAMILY and ADDRESS | Address family and significant address bits carried in the option | IPv4 and IPv6 ECS are separate from whether the DNS transport uses IPv4 or IPv6 |
| ECS SOURCE PREFIX-LENGTH | Number of address bits carried | Inspect which prefix was provided and how much was disclosed |
| ECS SCOPE PREFIX-LENGTH | Zero in a query. In a response, it describes the answer's intended network scope | Compare scope, echoed source, TTL and later lookup |
| DNS answer address | Address data returned for a name | Correlate with the application connection to learn which target was actually used |

## 2. Follow an ordinary ECS cache lookup

1. A client asks its resolver for A records for the fictional service `cdn.example`. The resolver has a cache miss and sends an upstream query with IPv4 source `10.82.0.0/24` and query scope zero. Private prefixes in this example are training data. Operators should avoid disclosing unnecessary address information.
2. The ECS-aware authority returns an A record and echoes the query's family, source prefix length and address bits. It replies with **scope /23**. With the source bits shown here, the response covers `10.82.0.0/23`, including `10.82.0.0/24` and `10.82.1.0/24`.
3. If the resolver uses the response under RFC 7871's positive-answer cache rules, a subsequent lookup from `10.82.1.0/24` can reuse it while it is fresh and the name, type and class match. A client outside that range may get a different address. Record the resolver's actual cache status before claiming a hit.

<figure>
  <img src="{{ '/assets/diagrams/dns-ecs-scope-en.svg' | relative_url }}" width="344" height="338" alt="A client asks a resolver. The resolver sends source 10.82.0.0/24 to the authority and receives an answer with scope 10.82.0.0/23. The resolver can reuse a fresh matching answer for two contained /24 networks.">
  <figcaption>The query describes the disclosed source and the response describes the permitted cache scope. <a href="{{ '/assets/diagrams/dns-ecs-scope-en.svg' | relative_url }}">Open the full-size diagram</a>.</figcaption>
</figure>

The distinctions below matter even if a tool renders all three cases with a zero or blank field.

| Observation | Interpretation |
| --- | --- |
| Query carries ECS with source /0 | The client requests that its address information be withheld upstream under RFC 7871. It carries no client address bits. The recursive resolver may omit ECS upstream or use its own address information |
| Matching response to a nonzero source advertises scope /0 | The authority signals a response suitable across that ECS address family. Usual cache keys and freshness still apply |
| No ECS option is visible in the captured response | There is no explicit scope on that leg. RFC 7871 describes treating an absent upstream response option as equivalent to scope zero. An observer can record the omission and check resolver behavior separately |

RFC 7871 distinguishes cache entries scoped globally by a response from entries stored as /0 because the originating query's source was /0. Reuse a source-zero entry only for other /0 requests in this model. A scope longer than source signals that the supplied prefix was too broad. Actual handling depends on the configured maximum cacheable prefix length and the rules in §7.3.1. Negative answers and CNAME chains have interoperability details. Look at the query and answer sections for each hop before applying a positive A-record model to them.

## 3. Collect evidence and investigate safely

- **Locate each observation point.** Save UTC time, query name/type/class, transport, resolver and authority addresses, response code, answer RRset and TTL. Use a capture or authorized DNS endpoint telemetry that preserves EDNS option 8 on the resolver-to-authority leg. A summary log listing answer IPs can omit option data. DoH or DoT visibility is specific to the observer and leg. Record encrypted or missing option data as unobserved. Packet source and ECS prefix have different meanings, especially through forwarders and NAT.
- **Pair the request and response on the same hop.** Use endpoint/session context, direction, DNS transaction ID, query tuple and time. An ID can repeat, and the ID on the client-facing leg need not be the upstream ID. Check the response's echoed family, source length and address. A mismatch can justify dropping a response in an ECS-aware implementation. Check transaction pairing, decoding and authoritative configuration before attributing it to interference.
- **Compare observations under matched conditions.** Use authorized resolver or authoritative telemetry to compare the same query tuple, cache state, time window and resolver policy. Review the ECS support and source length, and check whether an RRset was served from cache before comparing answers. A change in CDN policy, an upstream resolver switch or normal cache expiry can all change an answer. Tie the selected DNS answer to the subsequent application connection and performance outcome.
- **Respond to exposure and scope errors.** Unexpectedly specific prefixes can disclose more information about a client network. A scope that includes clients for which the answer is inappropriate can lead to wrong cache reuse. Excess variation in scope can raise cache cardinality and upstream load. Compare delivered scopes with the authority's intended networks, look for overlapping incompatible responses, and track hit ratio, latency and failures by resolver and zone. If ECS is unnecessary, review disabling it with the DNS owners. Otherwise limit disclosure under provider policy and document expected scope. Validate remediation with the same approved lookup cohorts and normal traffic controls.

ECS is routing metadata. It alone cannot identify an individual, establish the legitimacy of an answer or demonstrate compromise. DNSSEC protects signed DNS data, and the OPT record carrying ECS is outside that signature. Encrypted DNS protects a transport leg, but a resolver may still send ECS in a separate upstream request. Use access-controlled, minimized telemetry for real client prefixes.

Provider behavior differs. Google documents automatic ECS support detection for authoritative endpoints and recommends returning global scope for responses which do not vary with the subnet. Cloudflare documents that its public 1.1.1.1 resolver omits ECS except in a specific cross-provider debug case. These are documented product behaviors and can change.

## 4. Approved offline lab

Save and run the [Python lab]({{ '/assets/labs/dns-ecs-scope-lab.py' | relative_url }}){: download="dns-ecs-scope-lab.py" } on a system you own or have permission to use. It uses Python 3.10+ and only standard-library code. All input is embedded and synthetic. It performs no DNS queries and opens no sockets. The lab fixes a fictional name and IN class, models positive answers with an A query type, and compares later normalized client prefixes with the simulated cache scope. It uses numeric address families separately, including IPv6 cases, without assuming the family of the transport or the answer address.

```bash
python3 dns-ecs-scope-lab.py
```

| Cases | Expected observations |
| --- | --- |
| `same-/24`, `inside-/23`, `outside-/23` | The first two prefixes fit. The third falls outside |
| `response-/0`, `query-/0`, `two-/0-queries` | Global in family, source-zero partition, and source-zero reuse |
| `no-ecs`, `response-omits-ecs`, `echo-changed` | No request option, no explicit response scope, and an echo mismatch |
| `scope-longer-than-source`, `expired`, `different-type` | Resolve the narrower-scope case using policy, reject expired data, keep a different DNS tuple separate |
| `v6-inside-/48`, `v6-outside-/48`, `different-family` | IPv6 inside/outside checks and no cross-family reuse in the model |

**Executed on 2026-12-09 with Python 3.12.16.** The script reported **15/15 synthetic cases matched**. `scope-match` means the model found a fresh answer covering the later prefix. It does not establish that a real resolver used that answer. The program makes no determination about live upstream fallbacks, provider-specific cache state, CNAMEs or negative responses. Provider behavior above was reviewed against documentation.

If Python raises a syntax error on the field annotations, check `python3 --version`. If an edited prefix is rejected, use the actual network address with the chosen prefix length. To test the negative control, edit the `inside-/23` observation so its later client is `198.51.100.0/24`. Keep the expected result unchanged. The outcome should become `outside-scope`, and the comparison should exit with status 1.

## 5. Check your reasoning

1. **The query sent /24 and the response scope is /23. Is the answer more specific?** The response scope is broader. With the same leading bits, two /24s fit within a /23.
2. **A client asks with source /0. Can you describe any resulting answer as globally reusable?** Check the response scope and how the resolver created the cache entry. Entries stored as /0 because the request had source /0 are distinct.
3. **A capture at the endpoint sees DoH and no ECS fields. What can you conclude?** The capture gives no visibility into the resolver's upstream ECS option. Use authorized logs or capture where that hop is visible.
4. **Two offices get different IP addresses. What evidence would strengthen an ECS explanation?** Pair matching query types and times with resolver configuration, source and scope on the upstream hop, actual cache state and returned RRsets. Compare the subsequent application outcome.

**Completion criteria.** Reproduce all 15 results. Explain source length, response scope and TTL independently. Identify which sensor can show each field, and write one remaining unknown when the only evidence is an A record and the client's encrypted DNS connection.

## Official references

Reviewed 2026-12-09. RFC 7871 is an Informational RFC from May 2016 documenting an optional deployed extension. IANA lists ECS as optional. The Google guidance page is dated 2024-09-03. The Cloudflare FAQ was checked at review time.

- [RFC 7871 §§2, 6, 7, 9, 11 · ECS, caching and privacy](https://www.rfc-editor.org/rfc/rfc7871.html) · [IANA DNS parameters](https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml)
- [Google Public DNS ECS guidelines](https://developers.google.com/speed/public-dns/docs/ecs) · [Cloudflare public resolver FAQ](https://developers.cloudflare.com/1.1.1.1/faq/)
