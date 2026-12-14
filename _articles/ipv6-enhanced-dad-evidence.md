---
title: "IPv6 Enhanced DAD · Distinguish Reflected Probes from Address Conflicts"
description: "Use nonce, packet direction and endpoint address state to investigate IPv6 duplicate address detection."
category: network
tags: [IPv6, ICMPv6, Neighbor Discovery, DAD, Blue Team]
level: Intermediate
updated: "2026-12-14"
translation_url: /ko/wiki/ipv6-enhanced-dad-evidence/
---

**Learning goal.** Explain why a new IPv6 address stayed tentative or failed, and identify the evidence needed to distinguish a duplicate assignment, a probe reflected by the network, and an observation duplicated by the capture system.

[Previous · IPv6 Neighbor Discovery]({{ '/wiki/ipv6-neighbor-discovery-evidence/' | relative_url }})

## 1. What the host checks before using an address

A **link** is the segment on which nodes can exchange Neighbor Discovery messages directly. Duplicate Address Detection (DAD) checks a candidate unicast address on that link before ordinary use. A candidate under test is **tentative**. DAD is relevant to addresses from static configuration, SLAAC or DHCPv6 when enabled for the address. Special configurations can skip DAD or permit limited optimistic use. Record the applicable host policy before interpreting a capture.

An IPv6 Neighbor Solicitation (NS, ICMPv6 type 135) for DAD has source `::`, the candidate as its full Target Address, and the candidate's solicited-node multicast address as its IPv6 destination. The Source Link-Layer Address option is absent. The Ethernet header can still carry a source MAC. An existing holder can respond with a Neighbor Advertisement (NA, type 136) to `ff02::1` with the Solicited flag clear. Another node still testing the same candidate can signal a conflict through its own DAD NS.

In networks where frames can return to the sender, baseline DAD can mistake a returned probe for a competing probe. **Enhanced DAD** adds a single-use **nonce** to a probe. A configured receiver compares the nonce of an incoming DAD NS for its tentative or optimistic address against stored values on the receiving interface. It discards a matching NS as looped back. A received NS with a different nonce follows conflict handling. A probe without a nonce can still participate in baseline DAD. A valid NA for a tentative address remains a conflict signal. The nonce is transmitted in the clear and serves as a correlation value. It provides no sender authentication.

<figure>
  <img src="{{ '/assets/diagrams/ipv6-enhanced-dad-evidence.en.svg' | relative_url }}" width="540" height="378" alt="A host sends a DAD NS with a nonce. At the host, a matching nonce indicates a returned probe and a different nonce or valid NA indicates a possible conflict. A mirror copy alone leaves reception unknown. In every case check the endpoint address state.">
  <figcaption>Compare nonce values only for the same candidate and attempt. Verify the outcome using the endpoint's address state.</figcaption>
</figure>

## 2. Follow a normal attempt and its alternatives

On fictional VLAN 42, host A tests `2001:db8:42::12`. It sends a probe to `ff02::1:ff00:12` with nonce `9c:3e:a5:6f:81:20`. The multicast group reflects the low 24 bits of the candidate. Several full IPv6 targets can share that group. Compare the full Target Address in the ICMPv6 body. When the configured probing period ends without a conflict, A assigns the address. An observer who sees only the outgoing NS can report the attempt. A later address snapshot establishes the outcome.

| Observation for A's candidate | Supported reading | Evidence needed next |
| --- | --- | --- |
| A receives its own nonce during the attempt | Compatible with a returned probe | Check whether A assigned the address and trace the return path if it recurs. |
| A receives a valid DAD NS with a different nonce | Compatible with simultaneous probing by another node | Check A's state and the peer's configuration or switch ingress. |
| A receives a valid NA while tentative | A matching address claim arrived | Confirm the state change and establish who was authorized to use the address. |
| Two copies appear at the mirror | The sensor observed the bytes twice | Check mirror source ports and directions and seek an endpoint receive record. |
| A shows `dadfailed` with no claim in the capture | A recorded failure and the cause is unobserved | Check capture timing, loss, truncation and the correct link. |

RFC 7527 describes more probing when reflection was detected. Treat the number and timing of probes in an incident as implementation and configuration dependent. DAD also runs over a limited time interval. A partition, a sleeping peer, or broken multicast delivery can hide a competing owner during that interval.

## 3. Differential diagnosis and blue-team response

An overlapping static assignment, a cloned workload or an address manager error can cause genuine contention. A bridge or tunnel path may deliver a transmitted frame back to its source. A switch mirror covering ingress and egress, or a merged capture with multiple observation points, can duplicate the observation without delivering a second packet. Basic ND also accepts claims without authenticating their origin, which creates a denial-of-service risk for nodes that cannot finish DAD. Treat an unfamiliar source MAC and Hop Limit 255 as packet attributes. Ownership and intent require corroboration.

1. **Define one attempt.** Record the host and boot, interface and network namespace, VLAN or virtual segment, full candidate, time basis and uncertainty. Mark the start of testing and the first authoritative assignment or failure indication. Retain the unfiltered capture, capture interface IDs, snapshot length, direction and drop statistics.
2. **Read the endpoint result.** On Linux retain address monitor output and a later address snapshot. Check DAD policy and whether the address has `nodad` or optimistic behavior where applicable. When the evidence is a capture alone, leave the host outcome unknown.
3. **Check the same-link traffic.** Match full Target Address, attempt window and ingress on the tested interface. A formatted NS or NA is only a candidate signal. Check Hop Limit 255, ICMPv6 code and checksum, length, option lengths and destination/flag rules. RFC 6980 requires receivers to ignore NS and NA containing an IPv6 Fragment Header. Record truncation and consider NIC offload if a locally captured outgoing checksum looks wrong.
4. **Reconcile and respond.** When several candidates fail on one segment, correlate the timing with link changes, VLAN or overlay moves, switch port history and address allocation records. For a confirmed duplicate, correct the ownership or provisioning record with the network owner. If ingress evidence supports reflection, locate the bridge or tunnel path and repair it. For a confirmed unauthorized source, contain the implicated port or workload only after verifying scope. Compare before and after with a healthy control and record whether new addresses actually get assigned. Disabling DAD removes the address-conflict check.

### Read-only checks

Run these on an authorized Linux endpoint, in the relevant network namespace, with iproute2, IPv6 sysctl support and access to route netlink. Replace `eth0` with the interface name. Start the monitor before an approved provisioning event and stop with Ctrl+C. A later snapshot can miss a transient duplicate or removed address.

```sh
ip -ts monitor address dev eth0
ip -6 address show dev eth0
ip -6 address show dev eth0 dadfailed
sysctl net.ipv6.conf.all.enhanced_dad net.ipv6.conf.eth0.enhanced_dad
sysctl net.ipv6.conf.all.accept_dad net.ipv6.conf.eth0.accept_dad
sysctl net.ipv6.conf.eth0.dad_transmits
```

Run the snapshot commands in a second shell if the monitor is still active. In the Linux documentation, Enhanced DAD can add a nonce when either the `all` or interface setting enables it. For `accept_dad`, the effective setting is the larger of those two values. Check configured probe count and per-address flags as well. For packet review, use the following Wireshark **display** filter on a full capture and inspect packet direction, VLAN, and `icmpv6.opt.nonce` separately. The expression selects the DAD NS candidates and the NAs for the same target, including possibly invalid ones.

```text
(ipv6.src == :: && icmpv6.nd.ns.target_address == 2001:db8:42::12) ||
icmpv6.nd.na.target_address == 2001:db8:42::12
```

## 4. Offline lab · Correlate ten fictional attempts

Use these records on your own machine or an authorized classroom system. The script uses Python 3.9+ standard library, works offline and only processes embedded records. The input validation labels stand in for prior packet review. The endpoint result is supplied independently. The script neither generates packets nor implements a host DAD stack.

<a href="{{ '/assets/labs/ipv6-enhanced-dad-evidence.py' | relative_url }}" download>Download the Python lab</a>

```sh
python3 ipv6-enhanced-dad-evidence.py
```

Expect `10/10 cases passed`. Compare `reflected` with `mirror_twice`. Both include repeated nonce bytes, but only `reflected` has a local receive observation. `other_claimant` and `existing_claim` produce different signals despite the same endpoint result. `outside_scope` excludes the same multicast group with a different full target, a different VLAN, and a late NA. `failure_without_packets` retains the local failure and gives no packet explanation. In a copy, change the `reflected` receive record's point from `local_rx` to `mirror`. Only that case should now fail: it lost the required receive evidence. Restore it before proceeding. If the script cannot open, confirm the file name and current directory. If a case fails unexpectedly, check point, link, full target, relative time and nonce comparison in that order.

The lab ran on CPython 3.12.16. Linux settings and the display filter were checked against documentation. The cloud environment denied route netlink access, so the iproute2 collection commands and actual packet handling were outside execution verification.

## 5. Check your reasoning

- **Does a matching nonce on a switch mirror prove a reflected frame reached A?** A capture duplicate is also possible. Seek a directional receive record at A and correlate switch ports.
- **A receives an NA and reports `dadfailed`. Is a malicious sender confirmed?** The evidence supports a conflicting claim and a local failure. Compare ownership records and link ingress, and check legitimate proxy or failover behavior before attribution.
- **A probe has no nonce. Is it invalid?** Baseline DAD can run without the Enhanced DAD option. Check capture length, the other host's configuration and the rest of the packet.
- **What does successful DAD establish?** The endpoint completed its configured check and observed no disqualifying conflict during that attempt. Later uniqueness across the network requires separate evidence.

Finish when you can report the local outcome, packet observation and likely explanation separately, cite a coverage limitation, and name one record that would confirm the remaining hypothesis.

## Official references

Reviewed December 14, 2026. The standards below are dated protocol specifications. Linux and Wireshark links describe their maintained documentation as reviewed on that date.

- Baseline DAD and ND message validation, September 2007. [RFC 4862 §5.4](https://www.rfc-editor.org/rfc/rfc4862.html#section-5.4) · [RFC 4861 §7](https://www.rfc-editor.org/rfc/rfc4861.html#section-7)
- Enhanced DAD processing and security limits, April 2015. [RFC 7527 §§4–6](https://www.rfc-editor.org/rfc/rfc7527.html#section-4)
- Fragmented ND reception, August 2013. [RFC 6980 §5](https://www.rfc-editor.org/rfc/rfc6980.html#section-5)
- Address inspection and DAD parameters. [ip-address(8)](https://man7.org/linux/man-pages/man8/ip-address.8.html) · [Linux IP Sysctl](https://docs.kernel.org/networking/ip-sysctl.html)
- Display filter fields, documented through Wireshark 5.0.0 for these fields. [ICMPv6 display filter reference](https://www.wireshark.org/docs/dfref/i/icmpv6.html)

[Next · DHCPv6 lease evidence]({{ '/wiki/dhcpv6-lease-evidence/' | relative_url }}) · [Related · VLAN capture evidence]({{ '/wiki/vlan-capture-evidence/' | relative_url }})
