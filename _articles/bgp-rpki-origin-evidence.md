---
title: "BGP Route Origin Validation · Read RPKI Evidence"
description: "Compare a BGP announcement with the validated RPKI snapshot and distinguish origin authorization, router policy and forwarding impact."
category: network
tags: [BGP, RPKI, PKI, Network Monitoring, Network Security, Blue Team]
level: Beginner
updated: "2026-12-16"
translation_url: /ko/wiki/bgp-rpki-origin-evidence/
---

After a maintenance window, one ISP can still reach your service and another reports a routing failure. The second ISP sees the expected origin AS, but calls the new announcement **RPKI Invalid**. To explain the result, compare the precise announced prefix and origin with the authorization data that ISP's router used at the time. Then check which policy used the result and whether forwarding changed.

## 1. From a signed authorization to a router decision

An **autonomous system (AS)** is a network or group of networks that presents a common routing policy to other networks. Its **ASN** is its numeric identifier. Networks use the Border Gateway Protocol (**BGP**) to advertise which IP prefixes they can reach. A **prefix** describes an address block and its length in bits. For example, `192.0.2.128/25` is a more-specific half of `192.0.2.0/24`. A BGP route includes an **AS_PATH**. In an ordinary sequence, the rightmost AS is the origin used for this check. Preserve the path structure and use the router's origin determination for unusual records, where a usable origin may be unavailable.

The Resource Public Key Infrastructure (**RPKI**) links Internet number resources to certificates. A **Route Origin Authorization (ROA)** is a signed object that authorizes an ASN to originate specified prefixes. A **validator** checks the signature and the resource trust chain, including applicable validity and revocation checks, and produces **Validated ROA Payloads (VRPs)**. Each VRP provides a prefix, maximum prefix length and authorized ASN. An absent `maxLength` in the ROA authorizes the exact prefix. The corresponding VRP uses that prefix's length as its effective maximum.

A router typically learns the VRPs via the **RPKI-to-Router protocol (RTR)**. For **Route Origin Validation (ROV)** it looks up the prefix and origin against its local VRP set. The result is a local route attribute that an operator can use in routing policy. The router's import decision, selected route and installed forwarding entry are separate observations.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/bgp-rpki-origin-evidence-en.svg' | relative_url }}" alt="A validator checks signed ROAs and sends VRPs over RTR. The router compares a BGP prefix and origin with those VRPs, classifies the route, then applies configured policy.">
  <figcaption>Look for evidence at the ROA and validator, BGP and router-policy layers. The same BGP announcement can receive different states when routers hold different VRP sets.</figcaption>
</figure>

## 2. Read the three validation states

First find every VRP covering the route. The VRP's network must contain the whole route prefix. Next look for a covering VRP that also permits the announced prefix length and names the route's origin ASN. The order of the entries does not matter. One match suffices, even if other covering entries do not match.

| State | Router's VRP snapshot | What to investigate |
| --- | --- | --- |
| Valid | At least one covering VRP matches both length and origin | Confirm selected route, path and service reachability separately |
| Invalid | One or more VRPs cover the route, and none match both conditions | Compare authorized origin and maximum length, then inspect policy |
| NotFound | No VRP covers the announced prefix | Check intended ROA coverage and validator/router data availability |

Some tools display the last state as **Unknown**. Check the tool's schema. A missing telemetry field and a computed NotFound are distinct cases. An empty, stale or incomplete VRP set can make the outcome differ from a current public lookup.

## 3. Work through a normal change and a failure

This example uses documentation prefixes and ASNs. Before maintenance, the router sees `192.0.2.0/24` from AS64496 and has the VRP `192.0.2.0/24, maxLength 24, AS64496`. The route is **Valid**. During the change, the same origin begins advertising `192.0.2.128/25`. The existing VRP covers that prefix, but 25 exceeds the allowed length, so the more-specific route is **Invalid** in that snapshot. A router configured to reject Invalid announcements can still have the aggregate, while another path or site may experience a different outcome. Check actual routes and service impact.

The network owner approves an exact authorization for `192.0.2.128/25` from AS64496. After the validator processes it and the affected router receives the new VRP, the /25 becomes **Valid** there, even though the original /24 VRP is still present. Compare timestamps for the approved change, ROA publication, validator update, router dataset and route reevaluation. A successful portal operation can precede the router decision.

## 4. Interpret suspicious changes and respond

An unintended or unauthorized announcement can misdirect traffic or reduce reachability. Origin validation helps identify routes whose origin or prefix length disagrees with the available authorizations. It does not authenticate every AS in the path. A route with a valid origin can still travel along a leaked or unexpected path. A stale authorization, planned origin migration or narrow maximum length can also explain an Invalid result. Keep origin state, path anomalies and evidence of impact separate.

1. **Capture the route and vantage point.** Record UTC time, exact prefix and family, neighbor, full AS_PATH, derived origin and validation state. Preserve inbound and selected-route views if available. For historical comparisons, use the collector and peer identifiers, timestamp and data type. A public collector shows what its peers supplied.
2. **Preserve the inputs to the decision.** Record router and validator identity, snapshot time, RTR session status and the observed dataset serial or other version identifier when available. An RTR serial is meaningful in its cache/session context. Compare the router's covering VRPs with the validator snapshot and the intended authorizations. Check publication, validation errors and transport freshness separately.
3. **Correlate with policy and symptoms.** Examine the applied policy version, import decision, best route and forwarding table. Compare authorized origins with approved changes. To detect anomalies, track new Invalids by monitored prefix and reason, along with drops in VRP count and router/validator disagreement. Compare among peers and sites before escalating. Traffic observations can establish impact within their own scope.
4. **Coordinate recovery with network operations and the resource holder.** Confirm the approved prefix and origin. Correct the announcement or exact authorization as appropriate, then verify propagation at several vantage points. RFC 9319 recommends narrowly scoped authorizations. Broadening `maxLength` authorizes additional more-specific routes. Avoid treating a general filter exception as proof that the underlying data is correct.

## 5. Offline exercise · classify supplied snapshots

<a href="{{ '/assets/labs/bgp-rpki-origin-review.py' | relative_url }}" download>Download the Python exercise</a>

Use Python 3.10 or later on an authorized workstation, in any working directory containing the downloaded file. The exercise uses fictional, prevalidated VRP rows and built-in documentation routes. It opens no sockets, sends no BGP messages and needs no router, live validator, credentials or third-party packages.

```sh
python3 bgp-rpki-origin-review.py
```

Expect nine `PASS` lines and exit status 0. Cases include an exact match, wrong origin, an excessive prefix length, a disjoint prefix, an exact /25 authorization visible only after a snapshot change, multiple covering VRPs, a more-specific authorization that cannot cover an aggregate, and IPv6. For `after-change`, one covering entry matches; the older entry still disagrees on length. If a check fails, compare the route's address family, network containment, prefix length and origin against each row in that snapshot. A Python import error suggests the lab is running with an unexpected interpreter or environment. The exercise tests matching on normalized input. It does not parse AS_PATH, validate signatures, test RTR or apply router policy.

## 6. Check your reasoning

- **The route is Valid and two peers report different paths. Is either peer necessarily wrong?** No. The state checks prefix and origin against the snapshot. Peer relationships and routing policy can produce different paths.
- **Two VRPs cover a /25. The older VRP allows only /24 and the newer one matches the /25 and its origin. What state should this snapshot produce?** Valid. One complete match is enough.
- **A public lookup shows a match today. What evidence is needed to explain yesterday's rejection?** The exact observed announcement, the router's contemporaneous VRP data and the applied import policy. Check the selected route and forwarding data to establish impact.

You have completed the chapter when you can calculate each of the three states on paper, reproduce the nine offline checks and explain which missing evidence would prevent you from confirming a route rejection or an outage.

## References

Reviewed 2026-12-16. Dates below are the source publications or the scope of the continuously maintained service documentation. The local execution covers the offline exercise. Router and validator behavior was reviewed against the standards and service documentation.

- [RFC 6811 §2](https://www.rfc-editor.org/rfc/rfc6811.html#section-2), January 2013, defines coverage and route origin states. [RFC 8481](https://www.rfc-editor.org/rfc/rfc8481.html), September 2018, clarifies state assignment and explicit routing policy.
- [RFC 9582 §§4–5](https://www.rfc-editor.org/rfc/rfc9582.html#section-4), May 2024, defines the ROA profile and obsoletes the older RFC 6482.
- [RFC 9319](https://www.rfc-editor.org/rfc/rfc9319.html), October 2022, is best current practice for limiting `maxLength`; [RFC 8210](https://www.rfc-editor.org/rfc/rfc8210.html), September 2017, specifies RTR version 1.
- [RIPE NCC RPKI Validation](https://stat.ripe.net/docs/data-api/api-endpoints/rpki-validation) and [Routing Status](https://stat.ripe.net/docs/data-api/api-endpoints/routing-status.html) describe the validator and collector views exposed by RIPEstat.

Read [public keys and digital signatures]({{ '/wiki/public-key-cryptography/' | relative_url }}) for signing and trust fundamentals. Continue with [DNSSEC validation]({{ '/wiki/dnssec-validation-evidence/' | relative_url }}) to compare a different use of signed data and local validation state.
