---
title: "DNS Wildcards · Tell Synthesized Answers from Explicit Records"
description: "Follow the closest-encloser rule, distinguish DNS answers from asset evidence, and test nine offline lookup cases."
category: network
tags: [DNS, DNSSEC, Network Security, Network Monitoring, Blue Team, DFIR]
level: Beginner
updated: "2026-12-08"
translation_url: /ko/wiki/dns-wildcard-evidence/
---

**Learning path** · [DNS fundamentals and investigation]({{ '/wiki/dns-investigation/' | relative_url }}) → DNS wildcard evidence → [DNSSEC validation]({{ '/wiki/dnssec-validation-evidence/' | relative_url }}). If recursive and authoritative answers disagree, see [DNS negative caching]({{ '/wiki/dns-negative-cache-evidence/' | relative_url }}).

An inventory job sees answers for `api.lab.example.` and `fresh.lab.example.`. Only the first name has its own A record. The second answer was synthesized by DNS. Before adding an asset or alerting on a new hostname, find out which evidence the answer actually provides.

## 1. Names, records and synthesis

A DNS **zone** is the part of the namespace administered together. In `api.lab.example.`, each dot separates a **label**, and the final dot marks an absolute name. An **owner** is the name to which a resource record belongs. An **RRset** groups records with the same owner, class and type. An A record returns an IPv4 address, AAAA returns an IPv6 address, and CNAME points to another DNS name.

A **wildcard** is an owner such as `*.lab.example.` with a literal asterisk as its leftmost label. Operators use wildcard records for shared ingress or tenant naming. Within the authoritative zone, the server first checks if the queried name exists. A name can exist without records of its own because a descendant has data. This is an **empty non-terminal**.

If the queried name does not exist, the server finds the **closest encloser**, the deepest ancestor that exists. Only `*.<closest-encloser>` is eligible as the **source of synthesis**. A more distant wildcard cannot fill in if that source is missing. When the source has the requested type, DNS copies the data into the response with the queried name as the owner. If it has a CNAME and the requested type differs, the CNAME starts an alias chain. The alias target has its own resolution outcome.

<figure>
  <img src="{{ '/assets/diagrams/dns-wildcard-evidence-en.svg' | relative_url }}" alt="Check the exact name first. If it exists, evaluate the requested type there. If it is absent, find the closest existing ancestor and check only its wildcard child. A missing wildcard yields NXDOMAIN." width="480" height="410">
  <figcaption>Figure 1. Matching within one authoritative zone. Evaluate the requested type or CNAME at the chosen node after name selection. Delegations are a separate case.</figcaption>
</figure>

## 2. Work through a normal zone

This fictional zone has an apex SOA, `*.lab.example. A 192.0.2.20`, `api.lab.example. A 192.0.2.50`, `health.branch.lab.example. A 192.0.2.51`, and `*.svc.lab.example. CNAME api.lab.example.`. The table abbreviates names by omitting `.lab.example.`. No AAAA records or delegations are configured.

| Lookup | Result | Reason |
| --- | --- | --- |
| `api A` | `192.0.2.50` | Exact owner wins. |
| `api AAAA` | NODATA | Exact owner exists and lacks AAAA. |
| `fresh A` | `192.0.2.20` | Wildcard synthesis uses the zone apex as closest encloser. |
| `deep.fresh A` | `192.0.2.20` | Neither name below the apex exists. One DNS wildcard can synthesize answers for several missing labels. |
| `branch A` | NODATA | `health.branch` makes `branch` an existing empty non-terminal. |
| `new.branch A` | NXDOMAIN | The closest encloser is `branch` and it has no wildcard child. |
| `fresh AAAA` | NODATA | The wildcard exists and has no AAAA or CNAME. |
| `demo.svc A` | CNAME to `api` | The wildcard beneath `svc` supplies the alias. Follow the chain for the final address. |

NODATA describes a response state with no RRset of the requested type, typically `NOERROR` with no relevant answer in these no-alias cases. NXDOMAIN is a response code indicating that the name being resolved does not exist. Referrals and alias-target failures need their own handling. Account for cache lifetime and the resolver view when comparing answers recorded at different times or from different networks.

## 3. Gather evidence before classifying a hostname

A catch-all record can inflate asset inventories. Unauthorized changes to an existing wildcard can also redirect many unresolved names without creating a separate DNS record for each. A TLS-terminating ingress may route the returned IP differently by hostname. Treat DNS, certificate validity, HTTP routing and application identity as distinct evidence.

| Observation | Collection and response |
| --- | --- |
| Many names return the same IP or CNAME | Group observations by zone, view and target. Compare answers to a small set of unused names confirmed by the zone owner. A shared target is a clue and can also come from explicit records. |
| Previously working names suddenly point elsewhere | Preserve full responses and zone revisions. Compare authorized DNS changes, actor, time and affected views. If a change was unauthorized, coordinate rollback with the zone owner and assess residual cached answers and related TLS or HTTP activity. |
| Authoritative and recursive answers differ | Keep the queried name and type, server, UTC time, flags, response code, TTL and all answer sections. Check the same DNS view, resolver cache, forwarding policy and transport. Collect the CNAME chain before attributing the final result. |
| A signed positive answer appears synthesized | Compare owner label count with the matching RRSIG Labels field. Review the validator's authentication result and denial proof for a closer match. Preserve the full response rather than reducing the evidence to a Boolean. |

For a positive signed answer whose displayed owner contains no literal asterisk, count labels without the root. If `fresh.lab.example.` has three labels and the RRSIG covering its A RRset has Labels = 2, the signed wildcard owner is `*.lab.example.`. Compare the signature that covers the RRset in question, including a CNAME if that is the first hop. An authenticated wildcard answer also needs a valid denial proof for a closer match, typically NSEC or NSEC3. The label count in an unvalidated response is a clue. It provides no independent authentication.

**Approved observation.** With BIND 9.20 `dig` installed, compare a known explicit name with an owner-approved unused name in a test zone you administer. Replace the documentation IP and names in the following commands. Use the authoritative server for the relevant view, then compare with the recursive resolver used by affected clients. The first query requests no recursion. The second requests recursion by default. `+dnssec` requests DNSSEC records and leaves validation to the resolver or a separate validator.

```bash
dig @192.0.2.53 fresh.lab.example. A +norecurse +dnssec
dig @192.0.2.54 fresh.lab.example. A +dnssec
```

If either returns a referral, timeout or refusal, check server role, zone view and client access before interpreting the response as evidence of a wildcard. A trusted validating resolver's AD flag can support its authenticated result when the response and path are trusted. A missing AD flag or a missing RRSIG on this capture alone cannot determine synthesis in an unsigned zone. Use zone configuration or provider change records when available. Even a validated wildcard response leaves individual asset ownership and service behavior open.

## 4. Offline lab and failure checks

Download [dns-wildcard-lab.py]({{ '/assets/labs/dns-wildcard-lab.py' | relative_url }}){: download="dns-wildcard-lab.py"}. Run it from the download directory with Python 3.8 or later. It uses the standard library and the fictional zone above. It sends no packets and requires no credentials or external service.

```bash
python3 dns-wildcard-lab.py
```

Predict the source for `deep.fresh` and the result for `new.branch` before running. Expect `PASS 9/9 synthetic DNS cases`. The model shows the first CNAME hop and an internal source column. An ordinary DNS answer displays the synthesized owner, so you cannot expect this source column in packet logs. If Python cannot find the file, check the working directory and filename. If a result differs after editing the fixtures, recalculate the ancestors from all record owners before checking for a wildcard.

**Validation scope.** The nine cases ran on Python 3.12. The BIND commands and DNSSEC interpretation were checked against official documentation. The model does not emulate wire responses, a resolver cache, delegation or DNSSEC validation. No BIND server, managed provider or production zone was exercised.

## 5. Check your understanding

1. **Why can `deep.fresh` get an A answer when `new.branch` returns NXDOMAIN?** The deepest existing ancestor of the first is the apex, which has a wildcard. The second is under an existing `branch`, which has no wildcard child.
2. **Do two names resolving to the same IP establish wildcard synthesis?** Shared hosting and duplicate explicit records can produce that result. Ask for zone evidence or a validated wildcard signature and denial proof.
3. **Why is a 3-to-2 RRSIG label mismatch insufficient to add a host to inventory?** After validation it establishes the DNS expansion for that RRset. An application or host inventory needs independent service and ownership evidence.

Completion means correctly classifying all nine fixtures, explaining why an empty non-terminal prevents fallback to a higher wildcard, and naming the evidence that would confirm an unauthorized DNS change.

## Official references

Reviewed on 2026-12-08. The base specifications below date from 1998–2008. The command syntax was reviewed using ISC's BIND 9.20 documentation.

- [RFC 4592 (2006) · Existence, closest encloser and synthesis](https://www.rfc-editor.org/rfc/rfc4592.html)
- [RFC 4034 (2005) · RRSIG Labels](https://www.rfc-editor.org/rfc/rfc4034.html#section-3.1.3)
- [RFC 4035 (2005) · Authenticate a wildcard-expanded positive answer](https://www.rfc-editor.org/rfc/rfc4035.html#section-5.3.4)
- [RFC 5155 (2008) · Verify a wildcard answer with NSEC3](https://www.rfc-editor.org/rfc/rfc5155.html#section-8.8)
- [RFC 2308 (1998) · Negative responses and caching](https://www.rfc-editor.org/rfc/rfc2308.html)
- [ISC BIND 9.20 · dig options](https://bind9.readthedocs.io/en/v9.20.31/manpages.html#dig-dns-lookup-utility)
