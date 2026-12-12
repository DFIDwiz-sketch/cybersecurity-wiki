---
title: "Wired 802.1X · From RADIUS Accept to Forwarded Traffic"
description: "Trace EAP-TLS, the RADIUS policy decision, the switch session and data-plane evidence. Practise with twelve fictional cases."
category: network
tags: [802.1X, EAP-TLS, RADIUS, VLAN, Network Security, Blue Team]
level: Beginner
updated: "2026-12-12"
translation_url: /ko/wiki/dot1x-radius-admission-evidence/
---

A RADIUS server accepted a workstation's authentication, but the workstation cannot reach an internal service. To locate the problem, check the RADIUS decision, the switch's effective policy and traffic on the expected path. Each describes a different part of admission.

[Previous · Mutual TLS client identity]({{ '/wiki/mtls-client-identity-evidence/' | relative_url }}) · [Next · VLAN tags and sensor visibility]({{ '/wiki/vlan-capture-evidence/' | relative_url }})

## 1. Identify the three roles

In wired IEEE **802.1X**, a **supplicant** is the endpoint component that authenticates. The **authenticator** is normally the edge switch, which controls the attachment. A backend **authentication server** often validates the credential and makes a policy decision. The edge switch is then a RADIUS client, also called a network access server (NAS).

| Mechanism | Where it runs | What it tells the investigator |
| --- | --- | --- |
| EAP over LAN (EAPOL) | Endpoint to directly attached switch | The link-local 802.1X exchange. It can reveal that negotiation began or ended at this link. |
| EAP-TLS | EAP method between the endpoint and the EAP server, relayed by the switch in this example | Certificate-based authentication. With properly configured trust, each side verifies its peer. A claimed EAP identity alone cannot replace certificate and method evidence. |
| RADIUS authentication and authorisation | Switch (NAS) to backend, possibly via proxies | Access-Request, Access-Challenge, Access-Accept or Access-Reject, plus any policy attributes returned. |
| RADIUS accounting | NAS to accounting server when enabled | Session records such as Start and Stop, often tied by `Acct-Session-Id`. This is separate from an authentication exchange or independent packet evidence. |
| Data-plane forwarding | Admitted edge session and downstream path | Whether the specific traffic exchange traversed the expected VLAN or policy boundary. |

<figure>
  <img src="{{ '/assets/diagrams/dot1x-radius-admission-en.svg' | relative_url }}" alt="The endpoint and switch exchange EAPOL. The switch receives a RADIUS decision, applies policy to its session, then a scoped traffic observation checks the forwarding outcome.">
  <figcaption>Use the server's decision to explain intent, the switch session to confirm local enforcement, and a traffic record to substantiate forwarding. <a href="{{ '/assets/diagrams/dot1x-radius-admission-en.svg' | relative_url }}">Open the full-size diagram</a>.</figcaption>
</figure>

## 2. Follow a normal EAP-TLS session

Consider a fictional managed device on `access-01` port `Gi1/0/12`. Its MAC address `02:00:00:00:00:12` identifies this attachment in the example. The access policy intends to place the managed session in VLAN 120.

1. The supplicant and the authenticator exchange EAP over EAPOL. The switch relays EAP in RADIUS exchanges with its configured backend. Access-Challenge is an intermediate step, and several request/challenge pairs can belong to the same authentication.
2. The endpoint and EAP server perform certificate validation and establish the EAP-TLS result. RFC 9190 documents the TLS 1.3 form of EAP-TLS. Deployed networks can negotiate other versions under their configuration, so check the recorded method and version before applying method-specific conclusions.
3. RADIUS sends an Access-Accept. In this scenario it returns the VLAN tunnel attributes from RFC 3580. VLAN 120 is carried as a string in `Tunnel-Private-Group-ID`, along with `Tunnel-Type=VLAN` and `Tunnel-Medium-Type=802`. Where tag groups are used, interpret the attributes together in the correct group.
4. The switch applies its own local and received policy and reports this session authorised on VLAN 120. In this example accounting also reports a Start. A capture taken on the correct authorised observation path independently shows the same test endpoint completing a permitted exchange with a known service in the expected network. The accounting record is useful for timing and correlation and does not substitute for this evidence.

```text
Fictional excerpt, times in UTC
10:00:01  Backend   Access-Accept; EAP-TLS; intended VLAN 120
10:00:02  Switch    access-01 / Gi1/0/12 / 02:00:00:00:00:12
                     session example-12; dot1x; authorised; VLAN 120
10:00:05  Sensor    scoped test request and reply on observed VLAN 120
```

## 3. Investigate policy mismatches and misuse

An Access-Accept is a server decision. The switch can have a missing VLAN, incompatible attributes, local policy or a different session active. Even with matching authorisation, DHCP, routing, an ACL or a service can fail downstream. A single rejected application request cannot identify the layer that blocked it.

An attachment can also be admitted under a different configured method or contingency policy. **MAC Authentication Bypass (MAB)** uses an endpoint's MAC address as an identity input. It does not establish proof of possession of a private key. A switch may have a guest or restricted VLAN or a contingency policy for server outages. Validate the selected method and current VLAN against the approved policy. Untrusted certificates, unexpected identity mappings and fallback admissions warrant investigation. A different device sharing a port, a reused MAC or an expired session can create a misleading join.

## 4. Collect and correlate

| Source | Fields to keep | Prerequisites and limits |
| --- | --- | --- |
| Supplicant or local link capture | Time, link, EAP method/result and TLS diagnostics if available | Use a permitted capture point on the authentication segment. Wireshark's `eapol` display filter applies when captured packets include decoded EAPOL. A downstream sensor may never see those frames. |
| Backend authentication audit | Server and NAS, endpoint identity, decision, policy and returned attributes | Keep the request/response context and policy generation. The RADIUS packet Identifier is short and scoped to the request/response exchange, not a global join key. If transport or capture limits hide RADIUS, use authorised backend audit records. |
| Switch session and accounting | Switch identity, port, MAC, session ID, method, status, effective VLAN or role, and time | Use records for that endpoint and session. Reauthentications and multi-host interfaces can share the same port. Accounting requires configuration and receipt downstream. |
| Data-plane observation | Probe or flow key, observation point, direction, time and expected VLAN context | A VLAN tag may be stripped on access links or absent from capture. Validate how the observation was tied to the admitted session before using it as proof. |

On supported Cisco Catalyst IOS XE devices with access-session support and authorised CLI access, a read-only example is `show access-session interface gigabitethernet 1/0/12 details`. Confirm the interface, platform, release and available fields. Export the result with the switch identity, wall-clock time and provenance. This chapter uses Cisco documentation for the command and does not report an executed switch query.

Build a timeline around an individual attachment. Align timestamps and retain error bounds. Join on switch identity and port, endpoint identifiers and session lifetime, with a scoped session identifier where available. A vendor's common session ID and the accounting ID can be different fields, and their presence in authentication logs varies. A server policy return can be absent even when a valid local default is applied. Distinguish that from an explicit policy mismatch.

Hunt for unexpected endpoints or non-802.1X methods admitted to sensitive roles, a rise in fallback admissions during a known or suspected outage, and repeated mismatches between policy decisions and session snapshots. Validate suspicious cases with the device and network owners before attributing intent to a MAC or user label. Preserve records and inspect certificate trust, attribute processing and local contingency rules. If unauthorised access is supported by evidence, coordinate targeted containment and verify the outcome with a permitted controlled traffic check. Avoid resetting broad access policies before preserving per-session evidence.

## 5. Offline defensive validation

The [Python lab file]({{ '/assets/labs/review-dot1x-evidence.py' | relative_url }}){: download="review-dot1x-evidence.py" } requires Python 3.10+ and uses only the standard library. Run it in a sandbox or on a host you control. It reads fictional observations already keyed to sessions and sends no packets. It does not negotiate EAP-TLS or contact a RADIUS server or switch.

```bash
python3 review-dot1x-evidence.py
```

The cloud run used Python 3.12.16 and returned `12/12 fictional cases matched.` Compare the case with only a backend decision, the switch case with another session ID, the authorised VLAN mismatch, and the matched VLAN with no exchange. For a negative control, change the initial `port = Snapshot(key)` to `port = Snapshot(key, vlan=220)` in a copy and leave the expected values intact. The completed-exchange case should fail and the program should exit 1. Restore the original for twelve passes. If an analogous result is unclear in your own approved telemetry, check session lifetime, interface identity, effective versus returned VLAN, and the sensor's visibility before revising conclusions.

## 6. Check your understanding

1. **Access-Accept says VLAN 120 but the switch reports an authorised session on VLAN 220. What is established?** There is an observed mismatch if the records describe the same session. Check local enforcement and attribute handling, then separately inspect forwarding.
2. **The port and MAC match but the switch snapshot was captured after reauthentication. Can it prove the earlier outcome?** Identify the earlier session or mark the join unconfirmed. A new session can apply different policy on the same attachment.
3. **The mirrored uplink capture shows no EAPOL. Did 802.1X fail?** Establish that the sensor could see the relevant link-local frames before interpreting absence. Check switch and supplicant evidence.
4. **What does a single successful protected test exchange prove?** It supports forwarding for the scoped flow, observation point and time. It does not verify all routes, services or policies.

**Completion criterion.** Pass all twelve cases, reproduce the deliberate VLAN mismatch failure, and explain which record shows eligibility, applied authorisation and the observed traffic outcome.

## Official references

Reviewed 2026-12-12. The RADIUS and EAP references cover the base protocols (2000–2004), and RFC 9190 covers EAP-TLS 1.3 (February 2022). The Cisco example follows the Catalyst 9500 IOS XE 17.12.x documentation. Live endpoint, RADIUS and switch behaviour was reviewed in documentation. Execution used fictional observations.

- [RFC 3748 · EAP roles and messages](https://www.rfc-editor.org/rfc/rfc3748.html)
- [RFC 9190 · EAP-TLS 1.3](https://www.rfc-editor.org/rfc/rfc9190.html)
- [RFC 2865 · RADIUS and its response codes](https://www.rfc-editor.org/rfc/rfc2865.html)
- [RFC 3580 · 802.1X RADIUS usage and VLAN assignment](https://www.rfc-editor.org/rfc/rfc3580.html#section-3.31)
- [RFC 2866 · RADIUS accounting](https://www.rfc-editor.org/rfc/rfc2866.html)
- [Cisco · Catalyst 9500 IOS XE 17.12.x network management guide, access-session command](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9500/software/release/17-12/configuration_guide/nmgmt/b_1712_nmgmt_9500_cg.pdf#page=68)
- [Wireshark · EAPOL display filter reference](https://www.wireshark.org/docs/dfref/e/eapol.html)
