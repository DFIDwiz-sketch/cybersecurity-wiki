---
title: "DHCPv4 Relay and Option 82 · Trace the Request and Reply"
description: "Compare access-side and server-side DHCPv4 evidence, verify relay metadata, and narrow down missing or unexpected acknowledgments."
category: network
tags: [DHCP, Option 82, Wireshark, Network Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-02"
translation_url: /ko/wiki/dhcpv4-relay-option-82/
---

A switch replacement leaves new clients on one VLAN waiting for an address. The DHCP server recorded an acknowledgment, but the client-side capture has none. To find the next place to look, follow the same transaction on both sides of the relay. A server log, a packet leaving the server and a packet reaching the client each answer a different question.

Start with [DHCPv4 lease evidence]({{ '/wiki/dhcp-lease-evidence/' | relative_url }}) for the full lease exchange. Continue with [VLAN tags and sensor visibility]({{ '/wiki/vlan-capture-evidence/' | relative_url }}) to check what your mirror port captures.

## 1. Read the relay address and access metadata

A client that has yet to learn its network settings can broadcast a DHCP message on its local link. A **relay agent** receives that message and forwards it to a configured server on another network. The server can serve many links from one place. The relay brings the reply back to the client link.

| Field | What it tells you | What to compare |
|---|---|---|
| `giaddr`, relay agent address | A fixed DHCP header field. In ordinary relayed DHCPv4 it tells the server where to send the reply and commonly informs subnet selection. | Compare with relay interface and routing inventory. The IPv4 source in the outer packet and the default router offered to the client are separate fields. |
| Option 82, Relay Agent Information | An optional container of relay metadata. Suboption 1, Circuit ID, can describe the ingress circuit. Suboption 2, Remote ID, can identify the remote equipment or endpoint in the access design. | Compare raw bytes within the relay's scope and decode them using its configuration. Two relays may both report a circuit called `p17`. |
| `xid` and client identity fields | The transaction ID helps join request and reply. Option 61 (Client Identifier), when present, and `chaddr` (client hardware address) can help distinguish clients. | Keep the original values and confirm what the server keys on. Use a short time window and observed network scope as well. A match on `xid` alone can join unrelated packets. |
| `yiaddr` and Option 54 | In an offer or acknowledgment, `yiaddr` carries the offered or assigned address. Option 54 gives the DHCP server identifier where the message includes it. | Check the intended pool and approved server identifiers against the current scope and failover configuration. |

Where supported and configured, the Option 82 Link Selection suboption can designate the address-allocation link independently of the relay address used for replies. Compare the server's subnet decision with the actual suboption and configured pools before concluding it chose the wrong network. DHCPv6 has its own relay messages and identifiers. [DHCPv6 lease evidence]({{ '/wiki/dhcpv6-lease-evidence/' | relative_url }})

## 2. Follow a normal relayed acknowledgment

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/dhcpv4-relay-option-82.svg' | relative_url }}" width="360" height="364" alt="The access-side request reaches the relay without Option 82. The server-facing request adds giaddr and Option 82. The server echoes Option 82 in the acknowledgment, and the relay removes it before delivering the acknowledgment on the access link.">
  <figcaption>One relay, with Option 82 insertion enabled. The server-facing sensor sees the inserted bytes and their echo.</figcaption>
</figure>

In this fictional example, the client on site A's VLAN 110 has selected an offer and sends a DHCPREQUEST with transaction ID `0x3a71c204`. At the access sensor the request has `giaddr=0.0.0.0` and no Option 82. The server-facing sensor sees the relay forward the request with `giaddr=192.0.2.1` and Option 82 payload `0103703137020473772d61`. In this example the first two bytes, `01 03`, mean suboption 1 with three value bytes (`p17`). The next suboption, `02 04`, has four value bytes (`sw-a`). Other deployments can use binary identifiers.

The server allocates `192.0.2.42` from the configured pool and returns a DHCPACK to `192.0.2.1` on UDP 67. An Option 82-aware server echoes the option bytes when it can include them. The relay or trusted downstream element that inserted the option removes it before sending the response toward the client. An access-side ACK without Option 82 is consequently normal in this topology. A unicast renewal can reach the server directly and is outside this four-observation example. A relay with option insertion disabled, a server that lacks support or space in a reply, and a multi-relay design can all produce different observations.

## 3. Use the two vantage points to triage

If policy decisions rely on attachment metadata accepted from outside a trusted access boundary, misleading metadata can select the wrong pool or policy. For the first-hop, untrusted ingress case with zero `giaddr` and Option 82 already present, RFC 3046 specifies discarding the request and incrementing an error count. A trusted downstream switch can legitimately insert the option before the routing relay sees it. Check the actual ingress trust configuration and the device's counters before assigning a cause.

1. **Collect both legs.** Use an authorized mirror or capture with both directions at the access link and at the relay/server side. Preserve packet timestamps, time offset, frame references, interface, VLAN or VRF (routing context), capture loss and snapshot length. Full headers and DHCP options must be available. Use access switch forwarding history or equivalent records when mapping a circuit to a device, and limit access to original identifiers.
2. **Track where the exchange stops.** Join message type, transaction ID, client identity, time and scope. If the server-facing sensor sees an ACK and the access sensor sees none, check relay reply/drop counters, VLAN egress, and sensor visibility or capture loss on the access link before calling it a drop. If the request reaches the server but no ACK is seen there, review server logs, pool availability, policy decisions, and whether a NAK or another server replied.
3. **Compare with an approved baseline.** Look for recurring changes in relay address, Option 82 bytes, or offered pool by ingress scope, and compare with planned changes, approved relays and failover servers. A missing echo merits investigation if the known path and server normally echo it. A sudden boundary-error increase merits a check of the specific ingress path, not a global policy rollback. If a wrong configuration reached clients, scope the affected leases by time and VLAN, preserve evidence, and coordinate restoration of the approved relay/server settings and renewal on affected endpoints.

In an existing DHCPv4 capture, use the Wireshark display filter `dhcp.id == 0x3a71c204` to start. Inspect `dhcp.ip.relay`, `dhcp.ip.your`, and the full Option 82 tree on both legs. `dhcp.option.type == 82` is a supplementary filter for locating packets containing the option. Clear it when deciding whether a packet lacking the option was captured. These display field names were checked against the reference for Wireshark 3.0.0–4.6.10. The exercise below uses normalized records instead of invoking Wireshark.

## 4. Offline lab · Compare five synthetic transactions

Use Python 3 and <a href="{{ '/assets/labs/dhcpv4-relay-option-82/relay-observations.csv' | relative_url }}" download>relay-observations.csv</a> on a system where you are authorized to run the exercise. The CSV is fictional and has no live packet payloads. Its stages were already aligned within one short observation window using the sensor locations and transaction context. An empty `option82` field means the captured, fully decoded packet lacked the option. An absent row means that stage was not observed. The script expects one access request and at most one row per other stage in each group. In a live capture, align time, preserve retransmissions, and resolve ambiguity before reducing data to this format.

Save the code as `review_relay.py` beside the CSV and run `python3 review_relay.py relay-observations.csv`.

```python
import csv
import sys
from collections import defaultdict

transactions = defaultdict(dict)
with open(sys.argv[1], newline="", encoding="utf-8") as file:
    for row in csv.DictReader(file):
        key = (row["scope"], row["client"], row["xid"])
        stages = transactions[key]
        if row["stage"] in stages:
            raise SystemExit(f"Ambiguous repeated stage: {key}")
        stages[row["stage"]] = row

for (scope, client, xid), stages in sorted(transactions.items()):
    access = stages["access-request"]
    request = stages.get("server-request")
    reply = stages.get("server-ack")
    delivered = stages.get("access-ack")

    if scope == "local":
        result = "direct-ack-seen" if delivered else "direct-ack-not-seen"
    elif access["option82"] and access["giaddr"] == "0.0.0.0":
        result = "check-ingress-trust-and-counters"
    elif not request or not reply:
        result = "server-side-pair-incomplete"
    elif not request["option82"] or request["option82"] != reply["option82"]:
        result = "check-server-side-option82"
    elif not delivered:
        result = "ack-not-seen-on-access"
    elif delivered["option82"]:
        result = "check-removal-point"
    else:
        result = "relay-flow-seen"
    print(scope, client, xid, result)
```

| Scope and client | Expected output label | What to do with the result |
|---|---|---|
| Site A VLAN 110, client 1 | `relay-flow-seen` | The echo matches and the client-side ACK has no Option 82. Record the two observation points. |
| Site B VLAN 110, client 1 | `ack-not-seen-on-access` | The server-side pair exists. Check the return path, relay counters and capture coverage. |
| Site A VLAN 120, client 2 | `check-server-side-option82` | The server-facing ACK lacks the echo even though the access sensor saw an ACK. Check server support, reply length and which server replied. |
| Site A VLAN 120, client 3 | `check-ingress-trust-and-counters` | Verify the insertion point, the port's trust and any error count. The CSV alone cannot show whether a device discarded it. |
| Local, client 4 | `direct-ack-seen` | The local topology requires no relay. A direct ACK can be normal with zero `giaddr`. |

If the two VLAN 110 cases merge, restore scope to the grouping key. If your run rejects a repeated stage, keep both rows for investigation and correlate them with timestamps and raw frames. Test this check by appending a duplicate data row to a copy of the CSV. The command should exit nonzero with `Ambiguous repeated stage` before printing any labels. The published CSV and duplicate control were executed offline with Python. The Wireshark filters and relay/server behavior were reviewed against documentation.

## 5. Check your understanding

1. **Both sensors captured the ACK. Only the access-side one lacks Option 82. Where did it go?** Compare the server-facing request with the echo, then check the path for the element that inserted the option. In the baseline it removes the option before the reply reaches the client.
2. **The server recorded an ACK and the access capture lacks it. Is the relay at fault?** The server record shows what the server recorded, while the capture supports only the absence of an observation at that point. Corroborate with a server-side frame, relay counters and access capture coverage.
3. **Two sites show the same circuit label and transaction ID. Can you identify a single endpoint?** First establish the relay and scope for each observation. Verify time and client identity fields, then check forwarding or access records for the actual attachment.

You are done when you can draw the four observation points for one request/ACK exchange, reproduce all five lab labels and the duplicate-control rejection, and state one additional observation needed before reporting a drop.

## Official references

Reviewed December 2, 2026. The RFC dates are publication dates. Product versions identify the documentation scope.

- Base DHCPv4 packet fields, reply routing and renewal, March 1997. [RFC 2131 §§2, 4](https://www.rfc-editor.org/rfc/rfc2131.html)
- Option 82 insertion, echo, removal and trust assumptions, January 2001. [RFC 3046 §§2–3, 5](https://www.rfc-editor.org/rfc/rfc3046.html)
- Separate link selection and reply addressing, April 2003. [RFC 3527](https://www.rfc-editor.org/rfc/rfc3527.html)
- DHCPv4 Option 82 in Cisco NCS 560 IOS XR 24.1.x to 24.4.x. Check the actual platform and running configuration. [Cisco DHCP configuration guide](https://www.cisco.com/c/en/us/td/docs/iosxr/ncs560/ipaddress/24xx/b-ip-addresses-cg-24xx-ncs560/implementing-dhcp-relay.html)
- Display fields by Wireshark release. [Wireshark DHCP display-filter reference](https://www.wireshark.org/docs/dfref/d/dhcp.html)
