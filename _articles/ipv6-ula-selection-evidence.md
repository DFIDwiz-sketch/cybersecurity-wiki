---
title: "IPv6 ULA Address Selection · Explain Which Connection Was Tried"
description: "Compare RFC 6724 and RFC 10076, trace known-local IPv6 source and destination pairs, and verify the difference between ranking, routing and a successful connection."
category: network
tags: [IPv6, IPv4, DNS, Network Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-05"
translation_url: /ko/wiki/ipv6-ula-selection-evidence/
---

A dual-stack service worked yesterday over IPv4. Today, some clients try an internal IPv6 address first and report a delay. Start with the **source and destination pair** used by each attempt. Then establish where that pair came from and whether it carried the application request.

[Previous · IPv6 Router Advertisements]({{ '/wiki/ipv6-router-advertisement-evidence/' | relative_url }}) · [Next · Happy Eyeballs connection evidence]({{ '/wiki/happy-eyeballs-connection-evidence/' | relative_url }})

## 1. What a candidate tells you

- A **destination** is an address a client could connect to. A DNS A record supplies an IPv4 candidate, and an AAAA record supplies an IPv6 candidate. An existing connection, application cache, proxy, or explicit application setting can change which candidates matter.
- A **source** is the local address used for a particular destination. A host can hold several addresses on one interface. An application can bind its socket to one address. Otherwise the stack selects a source using the route and address selection rules, with local policy and address state taken into account.
- A **Unique Local Address (ULA)** belongs to `fc00::/7`. The defined locally assigned portion is `fd00::/8`. Organizations can route ULAs internally or between explicitly connected sites. The prefix is an addressing property. It does not authenticate a host or confer authorization. **GUA** means Global Unicast Address. A GUA can also carry internal traffic and can be blocked by routing or a firewall. Link-local `fe80::/10` addresses need link context and are a separate class.
- A **policy label** groups addresses for pairing. A **precedence** value ranks destinations after earlier rules have been evaluated, including whether the destination appears usable and whether the selected source and destination labels match. A label value is compared for equality. A precedence value is compared by magnitude. Neither number is a route metric or firewall decision.

<figure>
  <img src="{{ '/assets/diagrams/ipv6-ula-selection-evidence.svg' | relative_url }}" width="352" height="365" alt="Follow DNS candidates and address-pair policy through observable socket or packet attempts to the service result.">
  <figcaption>Verify connection attempts and service responses independently, even for the first candidate.</figcaption>
</figure>

## 2. Read the modern policy and the historical baseline

RFC 6724 (2012) describes IPv6 source selection in §5 and destination ordering in §6. In a policy lookup, the most specific matching prefix supplies the label and precedence. Source selection considers conditions such as address scope, deprecation and outgoing interface before the matching-label rule. For destination ordering, matching labels come before precedence. This is why an address with a higher precedence may still appear later in the list.

RFC 10076 (November 2026) updates the default table and defines a **known-local ULA** policy entry. Supporting implementations derive entries from qualifying ULA interface addresses and Router Advertisements (RAs). For a qualifying new Prefix Information Option (PIO), the host inserts an assumed /48 even when its on-link or autonomous flag is clear. A Route Information Option (RIO) can supply a qualifying prefix from /40 through /128 to a Type C host, which processes such route options. Qualifying RIO evidence takes priority over conflicting PIO information. §3.3 specifies exceptions for advertisements with the SNAC Router flag, specifies when entries are removed, and separates learned policy from reachability. The update also makes source-selection Rule 5.5 mandatory for implementations following it. This rule prefers a source that belongs to a prefix advertised by the selected next hop at that point in the rule order.

| Policy class | RFC 6724 defaults · label / precedence | RFC 10076 defaults · label / precedence | Interpretation |
| --- | --- | --- | --- |
| Known-local ULA | No automatic known-local rule | 14 / 45 | A usable pair with two matching known-local labels can rank above a usable GUA or IPv4 pair. |
| General ULA | 13 / 3 | 13 / 30 | An unfamiliar ULA keeps label 13. A known-local source with label 14 will not match it. |
| Default IPv6 row (`::/0`) | 1 / 40 | 1 / 40 | A more specific row takes priority in lookup. |
| IPv4 represented as IPv4-mapped IPv6 for comparison | 4 / 35 | 4 / 20 | This internal representation does not turn the wire traffic into IPv6. |

These are selected rows, with earlier rules held equal when comparing precedence. RFC 10076 §8 warns that deployment can lag publication. Record the host build, application and active policy before explaining a real result. A policy lookup, a resolver's order, and the application's actual connection order can differ.

## 3. Follow a normal connection

**Fictional example.** At 09:15 UTC, the local resolver returns AAAA candidates `fd42:2222:2222::20` and `2001:db8:22::20` plus A candidate `198.51.100.20` for `portal.example`. The selected ULA source is `fd42:1111:1111::7`, the GUA source is `2001:db8:11::7`, and the IPv4 source is `192.0.2.7`. Assume all candidate paths appear usable and earlier ordering rules are equal.

1. The client has policy entries for both ULA /48s. For the ULA path, both addresses match label 14. The RFC 10076 order in this example is ULA, GUA, then IPv4. Under the RFC 6724 defaults with no site-specific ULA row, the same address pairs rank GUA, IPv4, then ULA.
2. A host capture shows a TCP SYN from the ULA source to the ULA destination on port 443. In the example, the client completes TCP and TLS on this path. Match the five-tuple (both addresses and ports plus the protocol) and connect it to an application request or server access record at the same time.
3. If the ULA SYN goes unanswered while IPv4 completes the request, attribute the successful request to IPv4 and keep the ULA failure open. Check capture coverage, route and return path, firewall action, and listener health. Happy Eyeballs can overlap attempts, so a sorted candidate list alone cannot identify the winning path.

The addresses above are fictional. `2001:db8::/32` stands in for a GUA and the two IPv4 ranges are documentation ranges. Use authorized, real addresses for host investigation.

## 4. Detect and investigate unexpected changes

An incorrect internal DNS view, VPN route change, faulty router or unauthorized RA can steer clients toward a new path or delay access. A supporting host may incorporate local prefix evidence from an RA. The RA can be unexpected even if it is structurally valid. Conversely, the appearance of a previously unseen ULA can be normal after renumbering or at another site. A new temporary IPv6 source can also be routine. Require evidence of client state and path use before concluding what changed. Capture the whole chain before assigning a cause.

| Collect | Record these fields and conditions | What it establishes |
| --- | --- | --- |
| Client DNS or resolver | UTC time, queried name, resolver/view, A and AAAA answers and TTL. For an encrypted or cached lookup, use authorized endpoint or resolver logs. | The supplied candidates for that client and time. |
| Router advertisement and switch | Observe the affected VLAN or host link. Preserve source link-local and MAC addresses, ingress port when available, prefix options, lifetimes and flags. Compare with approved routers, prefixes and network changes. | The advertised information and, with switch data, the recorded attachment point. |
| Host and routing state | Record namespace or VRF, interface, active IPv6 addresses and lifetimes, route rules, next hop, relevant host policy and application version. Query each numeric candidate in the application's context. | The local state behind a plausible path. A later snapshot may miss expired state. |
| Transport and service | Correlate the five-tuple, start time, response or timeout and TLS/application outcome across endpoint and sensor. Record proxy or NAT observation points. | Which attempt each observer saw, and which path served the request if application evidence is available. |

On an authorized Linux system with IPv6 and iproute2, collect the following read-only state. Replace the fictional destination with the numeric destination already observed, and use the relevant routing context. For policy routing, record applicable rules and any process-specific marks or binding.

```bash
ip -6 addr show
ip -6 rule show
ip -6 route get fd42:2222:2222::20
```

`ip route get` performs a kernel lookup without transmitting a probe. Inspect `dev`, `via` and `src` if present. This is one destination lookup at collection time. To see the real application path, compare it with captured socket or packet evidence. The route output neither dumps the full address selection policy nor verifies support for RFC 10076.

For detection, start with unexpected router/port or prefix observations per VLAN, or an internal-only AAAA value appearing in a public DNS view. Raise confidence when multiple hosts on the same link acquire the corresponding policy or route and attempt a new path within the incident window. Validate that collector clocks align and that the monitored link belongs to the affected endpoints. If a change is unauthorized, coordinate containment at the responsible port, router or resolver, preserve the evidence, and verify restored routing and service access from an affected host. Use the site's approved border ULA policy and avoid publishing internal ULA records in public DNS.

## 5. Offline lab · rank eight fictional cases

Download <a href="{{ '/assets/labs/ipv6-ula-selection-evidence/compare-address-policy.py' | relative_url }}" download>compare-address-policy.py</a> and save it in a directory you control. Run it with Python 3.9 or later using only the standard library. The script opens no sockets and changes no network configuration.

```bash
python3 compare-address-policy.py
```

The model looks up source and destination labels, then compares supplied usability, label matching, and destination precedence in that order. It uses a subset of policy rows and already-selected source addresses, with other factors held equal. Its known-local inputs are snapshots supplied by the fixture. It does not implement RA parsing, Linux policy, or connection racing.

| Control | First candidate to expect | Why |
| --- | --- | --- |
| RFC 6724 baseline | GUA | GUA has higher precedence among matching pairs. |
| Two known-local endpoints | ULA | The matching ULA pair has precedence 45. |
| General ULA pair | GUA | General ULA still sorts below GUA when other rules tie. |
| Unfamiliar ULA alongside GUA and IPv4 | GUA | The ULA labels differ, and GUA outranks IPv4 among the matching pairs. |
| Only IPv4 matches | IPv4 | The matching-label rule applies before precedence. |
| Destination policy entry withdrawn | IPv4 | The source is still known-local, but the destination falls back to label 13. |
| Known-local route unavailable | GUA | The model ranks the usable candidate before the unusable one. |
| All modeled rules tie | First input GUA | The order stays stable when this simplified model has no basis to reorder candidates. |

Expect `8 checks passed`. For file errors, confirm the downloaded filename and current directory. If an edited fixture produces an unexpected ranking, verify both prefix matches and their labels first, then compare precedence. The eight cases were executed with Python 3.12.16. Linux command behavior was reviewed in the upstream manual. Kernel route lookup was unavailable in the verification environment, and no operating system adoption of RFC 10076 was tested.

## 6. Check your reasoning

1. **A public DNS view returns an internal ULA. Did a connection use it?** The DNS result supplies a candidate. Confirm the application's actual attempts and which address pair carried the request. Review DNS publication scope and the route independently.
2. **The ULA row has precedence 45. Why did IPv4 rank first?** Check usability before comparing labels and precedence. A matching IPv4 pair can also rank above an IPv6 candidate with mismatched labels, even when that candidate's destination lies in a high-precedence row.
3. **A new IPv6 address appears in the sensor during an incident. Is it a new device?** Determine the link and time, check address lifetimes and interface context, and correlate with independent host or access records. Multiple addresses, privacy rotation and renumbering can all account for the change.

**Completion.** Reproduce the eight outputs, explain the effect of withdrawing only the destination entry, and write one investigation note that separately states the candidate list, the observed connection attempt, the successful path and any unverified cause.

## Official references

Reviewed 2026-12-05. Standards describe intended behavior. Confirm the behavior of the target stack separately.

- IETF, September 2012. Policy lookup and ordered source and destination rules in §§2.1, 5 and 6. [RFC 6724](https://www.rfc-editor.org/rfc/rfc6724.html)
- IETF, November 2026. Updated policy and known-local learning in §3, examples in §5, border guidance and adoption limits in §§7–8. [RFC 10076](https://www.rfc-editor.org/rfc/rfc10076.html)
- IETF, October 2005 and February 2021. ULA scope and operational guidance, then temporary SLAAC addressing and lifetimes. [RFC 4193](https://www.rfc-editor.org/rfc/rfc4193.html) · [RFC 8981](https://www.rfc-editor.org/rfc/rfc8981.html)
- Upstream iproute2 manual snapshot available on the review date. Route lookup options and behavior are documented under `ip route get`. [ip-route(8)](https://man7.org/linux/man-pages/man8/ip-route.8.html)
