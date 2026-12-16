---
title: "DNS Delegation and Glue · Trace a Broken Referral"
description: "Follow parent referrals to child authority, distinguish missing and outdated glue from truncation, and rehearse nine offline cases."
category: network
tags: [DNS, Network Security, Network Monitoring, DNSSEC, Blue Team, DFIR]
level: Beginner
updated: "2026-12-08"
translation_url: /ko/wiki/dns-delegation-glue-evidence/
---

**Learning path** · [DNS fundamentals and investigation]({{ '/wiki/dns-investigation/' | relative_url }}) → delegation and glue → [DNS TCP fallback]({{ '/wiki/dns-tcp-fallback-evidence/' | relative_url }}). For signed delegations, continue to [DNSSEC validation]({{ '/wiki/dnssec-validation-evidence/' | relative_url }}).

A portal stops resolving after its DNS provider moves a name server. The child zone's administrator sees the correct address in the zone, but a resolver still tries the former address. To investigate, follow the delegation from the parent and then test what the child server actually serves.

## 1. What gets delegated?

A **zone** is an administrative part of the DNS name tree. The **zone cut** is the boundary where the parent delegates authority to the child. The parent publishes **NS records** naming the child name servers. In response to a query below the cut, it can return a **referral**, directing the resolver to those servers. Their names normally appear in the Authority section of that response.

If the delegated child is `child.parent.example.` and its name server is `ns1.child.parent.example.`, the resolver needs the server's address before it can ask that server for child-zone data. The parent supplies **glue**: A or AAAA address records for a delegated name server. It places them in the Additional section to break that circular dependency. The child's own authoritative address data for the name is a separate observation, with its own TTL and publication path.

<figure style="margin-left:0;margin-right:0">
  <img src="{{ '/assets/diagrams/dns-delegation-glue-en.svg' | relative_url }}" alt="A resolver gets an NS referral and any glue from the parent, uses an address to query the child for its apex SOA, and compares the parent glue with the authoritative name-server addresses." width="420" height="365">
  <figcaption>Figure 1. The parent tells a resolver where to start. A direct child query establishes whether the selected address serves the zone.</figcaption>
</figure>

| Name-server name relative to the child | Example | How to interpret absent glue |
| --- | --- | --- |
| In-domain, at or below the delegated child | `ns1.child.parent.example.` | Address lookup may be circular. Inspect the complete referral and the parent's available glue. |
| In a sibling zone delegated by the same parent | `ns1.sibling.parent.example.` | The resolver can usually follow the sibling delegation. Investigate dependencies if the two zones point into each other. |
| Outside the parent's zone | `ns.provider.example.` | Resolve the server name through its own authority. Independently corroborate any supplied address hint. |

RFC 9471 requires the referring server to include all available in-domain glue or set `TC=1` if message size prevents inclusion. For available sibling glue it says servers should include it, and may omit some if space is limited after including in-domain glue. The RFC governs response construction from available data. It does not establish that a parent has any particular IPv4 or IPv6 record configured.

## 2. Trace a normal referral and a change

In this fictional example a resolver asks the parent for `portal.child.parent.example.` type A. The parent returns an NS referral for `child.parent.example.` and glue `ns1.child.parent.example. A 192.0.2.53`. The resolver sends the next question to that address. A direct nonrecursive query to the same address for the child's apex SOA returns `AA=1` and an SOA owned by `child.parent.example.`. That confirms the observed address serves the queried zone at this observation point. The resolver can then obtain the portal's authoritative answer, which is distinct from the name-server address.

Suppose the parent still provides `192.0.2.54` while the child authoritatively publishes `192.0.2.53` for the same in-domain name server. Compare the intended address sets, the last approved registry and zone changes, and which addresses still serve the zone. The old server may continue answering during a planned transition, so a difference alone does not prove an outage or tampering. A cached referral can also make two observation points disagree temporarily.

## 3. Investigate the parent and child separately

| Observation | Collection and action |
| --- | --- |
| UDP indicates truncation | Keep the first response, negotiated EDNS size and the TCP follow-up. Evaluate the complete relevant referral before declaring glue missing. |
| Full reply has no in-domain address | Ask the parent or registrar what is published. Check the name's relation to the cut and the independently known child addresses. Other reachable authorities or caches may still work. |
| Child address times out or returns a non-authoritative SOA response | Preserve transport, endpoint, query name, flags and sections. Check connectivity or zone configuration, as appropriate. Test each approved NS address and address family from the relevant network. |
| Unexpected NS or glue change | Preserve parent and child records, TTLs, registrar or DNS control-plane audit history and change approvals. An unauthorized delegation can steer resolution to unintended infrastructure. Verify before restoring approved entries and checking remaining cached data. |

**Approved read-only observation.** Use BIND 9.20 `dig` against authoritative servers of your own test zone. Substitute its parent and independently verified child addresses for the documentation addresses. The first command retains the UDP reply even when `TC=1`. The second requests TCP explicitly. The final command checks the alleged child server without requesting recursion.

```bash
dig @192.0.2.10 portal.child.parent.example. A +norecurse +notcp +bufsize=1232 +ignore
dig @192.0.2.10 portal.child.parent.example. A +norecurse +tcp
dig @192.0.2.53 child.parent.example. SOA +norecurse
```

Record the observation time in UTC, which server answered, the flags and all sections. If the first packet times out, check UDP reachability and service role before comparing sections. If TCP fails too, keep the outcome unresolved until transport is verified. For a signed child, separately collect the parent's DS and the child's DNSKEY and validation result. A successful SOA query establishes authority for that response and does not establish that DNSSEC validation succeeded.

## 4. Offline exercise and failure checks

Download [dns-delegation-glue-lab.py]({{ '/assets/labs/dns-delegation-glue-lab.py' | relative_url }}){: download="dns-delegation-glue-lab.py"}. Run it with Python 3.8 or later in your own workspace. It uses fictional observations, no packets or external services.

```bash
python3 dns-delegation-glue-lab.py
```

Predict why 02 needs a complete referral and why 03 can be evaluated after a TCP follow-up. Compare 04 and 06, where missing address hints have different implications. Case 05 calls for reconciling the address sets, and cases 08 and 09 separate a non-authoritative reply from a timeout. The last line is `PASS 9/9 synthetic DNS delegation cases`. If a modified fixture fails, compare name-server relationship, truncation, address sets and direct SOA evidence before changing the expected result.

**Validation scope.** The classifier ran with Python 3.12.16 on nine synthetic scenarios. DNS fields and command options were checked against the linked standards and BIND documentation. No live `dig` query, registrar or authoritative server was exercised.

## 5. Check your understanding

1. **UDP has `TC=1` and no Additional addresses. Is the parent missing glue?** Retrieve a complete response before deciding. Available addresses may have been omitted due to size.
2. **The child serves a valid SOA at its new address, but the parent still points to the old address. What should you collect?** Preserve answers, TTLs and change records, then check what the old address actually serves and what resolvers cached.
3. **A referral provides no address for an external provider's name server. Is this broken?** Resolve that name through its own authority and check reachability before judging the delegation.

Completion means reproducing nine cases and explaining which observation establishes referral content, child authority, or authenticated DNSSEC data.

## Official references

Reviewed on 2026-12-08. RFC 1034 established the DNS model in 1987, RFC 9471 clarified glue handling in 2023, and RFC 9499 updated terminology in 2024. Read IANA's published tests as requirements for the zones it operates.

- [RFC 9471 · Glue requirements for referrals](https://www.rfc-editor.org/rfc/rfc9471.html)
- [RFC 9499 · DNS terminology](https://www.rfc-editor.org/rfc/rfc9499.html)
- [RFC 1034 · DNS concepts and facilities](https://www.rfc-editor.org/rfc/rfc1034.html)
- [IANA · Authoritative name server technical requirements](https://www.iana.org/help/nameserver-requirements)
- [ISC BIND 9.20 · dig options](https://bind9.readthedocs.io/en/v9.20.31/manpages.html#dig-dns-lookup-utility)

## Check the signed link to the child

[DNSSEC key rollover evidence]({{ '/wiki/dnssec-ds-rollover-evidence/' | relative_url }}) follows the signed DS from the parent and compares it with the child’s DNSKEY and signatures during a change.
