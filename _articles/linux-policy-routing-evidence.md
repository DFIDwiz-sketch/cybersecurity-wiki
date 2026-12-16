---
title: "Linux Policy Routing · Explain the Next Hop Before Looking for a Drop"
description: "Distinguish rule priority, longest prefix and route metrics. Reconstruct source and mark decisions with ten offline cases."
category: network
tags: [Linux, Routing, IPv4, Network Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-17"
translation_url: /ko/wiki/linux-policy-routing-evidence/
---

A Linux service times out while a test from the host shell reaches the same destination. The two processes might be using different source addresses or network namespaces. A tunnel or packet mark might select a different routing table. Reconstruct the **lookup inputs**, then check where the original traffic was actually observed. This chapter focuses on the Linux IPv4 route lookup.

## 1. Read rules before routes

A **prefix** groups addresses by their first bits. `203.0.113.128/25` covers addresses from `203.0.113.128` through `203.0.113.255`; `/24` covers a wider range. A **next hop** is the next IP gateway for a routed path. A **routing table** stores destination prefixes and their route actions. An on-link destination can have a device without a separate gateway.

Linux **policy routing** uses a routing policy database, or **RPDB**. A rule can inspect inputs such as source address, destination, incoming interface or packet mark. A **packet mark** is local kernel metadata. It is separate from a DSCP value on the wire, and a sensor generally cannot reconstruct it from a PCAP alone. The packet mark is also distinct from a connection-tracking mark until local configuration relates the two.

| Decision | What takes precedence | Common interpretation error |
| --- | --- | --- |
| Policy rule | The lower numeric priority runs first. Matching a selector invokes that rule's action. | Treating rule priority as a route metric. |
| Route within the selected table | The longest eligible destination prefix wins. In the simple single-next-hop examples, a lower metric wins between otherwise comparable entries with the same prefix. | Comparing metrics from `/24` and `/25` as if they were competing at the same prefix length. |
| Table fall-through | A lookup without a route, including a selected `throw` route, can proceed to a later policy rule. A selected `blackhole` route ends the lookup with a discard decision. | Treating every unsuccessful-looking route as a fallback. |
| Network context | The network namespace has its own routes and rules. VRF devices use associated tables via policy rules. | Running a lookup in the host shell and applying it to any container or VRF. |

<figure>
  <img src="{{ '/assets/diagrams/linux-policy-routing-evidence-en.svg' | relative_url }}" alt="Match policy rules in priority order. For a selected table, compare destination prefix lengths and then eligible equal-prefix metrics. A throw or missing route continues to a later rule. A next hop or terminal discard ends the lookup." width="360" height="330">
  <figcaption>The prefix comparison takes place inside the table selected by a matching rule. Tables are not merged into one list for comparison.</figcaption>
</figure>

## 2. Follow a normal lookup in two contexts

In this fictional lab, priority `100` uses table 200 for mark `0x2a`. Priority `200` uses table 100 for source `198.51.100.10`. A final rule uses `main`. A normal Linux configuration checks the `local` table before `main`; the model covers remote unicast destinations and omits local and broadcast routes.

| Table | Entries used in the exercise |
| --- | --- |
| `main` | `203.0.113.0/24` via `192.0.2.1` metric 2; `203.0.113.128/25` via `192.0.2.2` metric 200 or `192.0.2.3` metric 400; default via `192.0.2.1`. |
| `100` | Default via `198.51.100.1`. |
| `200` | Default via `198.51.100.2`; `throw 203.0.113.0/24`; `blackhole 203.0.113.160/28`. |

1. For unmarked `192.0.2.10 → 203.0.113.150`, `main` supplies the longest match `/25`. Of its two next hops the example's metric 200 is preferred over 400. The `/24` has a lower metric but a shorter prefix.
2. With source `198.51.100.10` and no mark, table 100 returns its default. The more-specific route in `main` is outside this completed lookup.
3. Add mark `0x2a` to the second context. Table 200 selects the `throw /24`, so policy processing continues and table 100 supplies its default. Change the destination to `203.0.113.164` and the more-specific `blackhole /28` ends the lookup in table 200.

A gateway choice alone does not establish that neighbor resolution worked. For an Ethernet next hop, use [ARP evidence]({{ '/wiki/arp-address-evidence/' | relative_url }}) to distinguish route selection from successful local delivery to the gateway.

## 3. Explain outages and unexpected paths

A new generic rule can send an internal flow through the wrong gateway. A change with the necessary privileges can steer selected traffic toward a different interface, tunnel or inspection point. That can cause a service failure or change which sensor can see the traffic. The same symptoms can arise from intended VPN routing, multi-homed hosts, routing-daemon updates or container deployment. Forward and return traffic can use different paths even when both directions operate normally.

In a **fictional** timeline, a route snapshot at 01:10 UTC shows the expected `main` route. A deployment at 01:14 installs a marking policy. A 01:17 reproduction using the service's namespace, source and mark resolves to an unexpected device, and an authorised capture records the request only at that egress. Together these support a path change. Check the exact approved policy change and capture scope before attributing intent. Start from [firewall and NAT evidence]({{ '/wiki/firewall-nat-evidence/' | relative_url }}) when addresses differ across a boundary.

## 4. Collect a comparable lookup

Use these read-only iproute2 examples in the **authorised service namespace**. Substitute the observed inputs. The addresses below are documentation examples. `ip route get` asks the kernel for a lookup and sends no packets. `fibmatch` requests the matching FIB route instead of the resolved destination entry. The first two commands show current rules and routing tables. Record time, host, namespace or VRF, kernel and iproute2 versions, exit status and stderr.

~~~sh
ip -4 rule show
ip -4 route show table all
ip -4 route get 203.0.113.150 from 198.51.100.10 mark 0x2a
ip -4 route get fibmatch 203.0.113.150 from 198.51.100.10 mark 0x2a
~~~

For forwarded traffic, document the ingress and include `iif` when appropriate. For policy using protocol or ports, match those fields with `ipproto`, `sport`, and `dport` on supported versions. Verify the correct transport and direction, the source before or after NAT as appropriate for that lookup, and the effective packet mark at that stage. VRF socket binding, socket marks, policy re-evaluation, route changes, ECMP and reverse-path checks can further affect the real flow. These examples are focused lookups and do not replay all packet-processing hooks.

| Observation | Collect | Decision it supports |
| --- | --- | --- |
| Shell succeeds, service times out | Both process namespaces, source addresses, selectors and contemporaneous table dumps. | Whether the two test contexts were comparable. |
| Current lookup differs from baseline | Rules and tables, approved changes, configuration source, route events if already monitored, and the relevant marking policy. | Which rule, table or prefix changed. Snapshots alone do not identify the actor. |
| Route points to a gateway but no response returns | Neighbor state and interface, scoped captures on available sides, translated flow if applicable and return-path evidence. | Whether traffic reached a capture point and which follow-up can narrow the failure. |

For monitoring, baseline rule ordering and important prefixes per namespace and alert on unplanned changes with explicit collection health. Where approval allows, `ip monitor route rule` can watch future changes in the correct namespace. It has no history for periods before collection and does not establish the change actor. Preserve the deployment record and logs, then reproduce the same lookup or authorised traffic flow after correction.

## 5. Run the offline evidence exercise

[Download the Python exercise]({{ '/assets/labs/linux-policy-routing-evidence.py' | relative_url }}). Python 3.8+ is sufficient. The worksheet only compares fixed synthetic data with expected decisions. It opens no sockets and changes no rules. Predict each selected table, prefix and outcome before running it.

~~~sh
python3 linux-policy-routing-evidence.py
~~~

Cases 1–4 compare prefixes, metrics and the main default. Cases 5–6 compare the priority of source and mark rules. Cases 7–8 show where a `throw` lookup goes next. Cases 9–10 differ only by the mark and separate terminal discard from a routable result. If the results differ, compare the source, mark, ordered table trace and prefix before consulting the expected output.

The ten decisions ran under Python 3.12.16. The simplified model omits local routes, ECMP, NAT, IPv6 and filtering. The iproute2 commands were checked against upstream documentation. A kernel lookup could not be executed in the cloud environment because netlink socket creation was denied. Treat the worksheet's output as simulation results.

## 6. Check your understanding

1. **Why can a `/25` beat a `/24` with a lower metric?** Within the same table, prefix specificity is evaluated before the metric in this example.
2. **Can a default route beat a specific route in a different table?** Yes, when an earlier matching rule returns the default and completes the lookup.
3. **Do `throw` and `blackhole` have the same effect?** A selected throw ends the current table's search and allows a later rule. A selected blackhole discards the traffic and stops that lookup.
4. **A read-only lookup returns an interface. Did the original packet use it?** That is a hypothesis. Compare the original selectors, time and namespace, then correlate with scoped observation at the relevant interfaces.

Completion means recording all ten outcomes and writing a short investigation note with the namespace, selector inputs, table and prefix, and the capture evidence still needed.

## Official and upstream references

Reviewed 2026-12-17.

- [RFC 1812, IPv4 route selection](https://www.rfc-editor.org/rfc/rfc1812.html#section-5.2.4.3) · June 1995 IPv4 router baseline for longest prefix matching.
- [iproute2 ip-rule(8)](https://man7.org/linux/man-pages/man8/ip-rule.8.html) and [ip-route(8)](https://man7.org/linux/man-pages/man8/ip-route.8.html) · Upstream command manuals for selectors, table order, route types and lookup.
- [iproute2 ip-netns(8)](https://man7.org/linux/man-pages/man8/ip-netns.8.html) and [Linux kernel VRF documentation](https://docs.kernel.org/networking/vrf.html) · Current Linux namespace and virtual routing context.
- [iproute2 ip-monitor(8)](https://man7.org/linux/man-pages/man8/ip-monitor.8.html) · Current route and rule monitoring syntax.
