---
title: "DNSSEC Denial of Existence · Read NSEC Proofs and Synthesized Answers"
description: "Compare NSEC intervals, type bitmaps and proof lifetimes to explain when a validating resolver can answer without a new upstream lookup."
category: network
tags: [DNS, DNSSEC, Network Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-13"
translation_url: /ko/wiki/dnssec-nsec-synthesis-evidence/
---

A DNS change adds a name, and an authoritative server already returns its address. A recursive resolver returns a validated NXDOMAIN even though you cannot find an earlier request for that exact name. Its cache may contain a proof that covers the name. This chapter shows what evidence would support that explanation.

Read [DNSSEC validation]({{ '/wiki/dnssec-validation-evidence/' | relative_url }}) for the trust chain. Use [DNS negative cache evidence]({{ '/wiki/dns-negative-cache-evidence/' | relative_url }}) for ordinary negative answer caching and [DNS wildcard evidence]({{ '/wiki/dns-wildcard-evidence/' | relative_url }}) for positive wildcard answers.

## 1. Read the proof before reading the response code

**Authenticated denial** uses signed records to establish that a name or record type is absent. An **NSEC** record has an owner name, the next name in canonical DNS order, and a **type bitmap** listing the DNS record types at the owner. A validator checks the NSEC RRset's signature and trust path before using it as evidence. The open interval between the owner and next name represents covered names in the relevant zone. The endpoints are not inside that interval. The last interval wraps back to the zone apex.

Canonical order sorts labels from the right toward the left. In the same parent zone, `alpha.lab.example.` sorts before `beta.lab.example.`, which sorts before `omega.lab.example.`. Case differences in DNS names do not change that order. The lab uses ordinary ASCII labels. It makes no claims about presentation syntax with escaped bytes or internationalized labels.

| Observation | What the evidence can support | Additional check |
| --- | --- | --- |
| Exact NSEC owner with the requested type absent from the bitmap | A **NODATA** result for an existing name. The wire response normally has `NOERROR` with no answer of the requested type. | Check for CNAME and whether the observed record is on the relevant side of a delegation. |
| NSEC interval covers a nonexistent name | One component of **NXDOMAIN**, which denies a name. | Verify the applicable wildcard could not answer and confirm the closest existing ancestor, delegation and empty nonterminal treatment. |
| Applicable wildcard exists | A missing exact name can still have an answer. | Check the wildcard's record types and the validated proof needed for wildcard synthesis. |
| NSEC3 proof | A different encoding that uses hashed names. It can support authenticated denial under its own rules. | Validate the closest encloser, next closer and wildcard as applicable. An Opt-Out covering record does not establish nonexistence for another query in aggressive synthesis. |
| Negative response but proof or trust state is unavailable | A response was received, and the cause is still open. | Check the resolver path, logging coverage, cache behavior, forwarding and policy before assigning a cause. |

The **closest encloser** is the nearest existing ancestor of the queried name. It may have descendants without its own ordinary RRsets, an **empty nonterminal**. The **next closer** is the name one label longer than that ancestor on the path to the query. In practice, aliases, empty nonterminals and zone cuts matter. The worked NSEC example limits itself to one label directly under an already known apex in an ordinary signed zone without delegation at that label.

<figure>
  <img src="{{ '/assets/diagrams/dnssec-nsec-synthesis-evidence-en.svg' | relative_url }}" alt="One validated NSEC interval covers beta between alpha and omega. A second validated interval covers the wildcard immediately under the zone apex. Together these provide the denial evidence in the one-label example while both proofs are current." width="640" height="418">
  <figcaption>Both denials are needed here. The second interval excludes the wildcard immediately below the known zone apex.</figcaption>
</figure>

## 2. Follow a normal answer across time

These are synthetic records for `lab.example.`. At 12:00 UTC a resolver validates and stores `alpha.lab.example. NSEC omega.lab.example.` and `lab.example. NSEC alpha.lab.example.`. The first interval covers `beta.lab.example.`. The second covers `*.lab.example.`. The apex exists and is the closest encloser in this example.

| UTC | Observation | What it tells you |
| --- | --- | --- |
| 12:00:00 | Both proofs validate. Their effective TTLs expire at 12:02. One covering signature expires at 12:01:30. | For this example, proof reuse is bounded by 12:01:30. It needs both records. |
| 12:00:20 | A client asks the resolver for `beta.lab.example. A`. The resolver can synthesize NXDOMAIN with the cached proofs. | There need not be an earlier cache entry for the exact question or a new upstream lookup for it. |
| 12:00:45 | An authorized zone change publishes the new A record. | The authoritative view has changed. A previously validated proof can still be reusable within its lifetime. |
| 12:01:30 | The signature has reached its expiry in this teaching example. | The old proof set is insufficient for reuse. What the resolver returns next depends on the available live data and policy. |

**Ordinary negative caching** reuses a stored negative result. **Aggressive use of DNSSEC-validated cache** (RFC 8198) can build an answer for a different name from validated covering proofs. **NXDOMAIN cut** (RFC 8020) uses an existing NXDOMAIN's implications for descendants. These mechanisms can affect the same investigation. The error code alone does not distinguish them.

Keep **record lifetime** and **signature expiry** separate. RFC 9077 updates the authoritative NSEC and NSEC3 TTL rule to use the lesser of the SOA record's TTL and its MINIMUM field in the returned proof. Earlier specifications used language tied to SOA.MINIMUM, which can overstate a proof's intended lifetime if the SOA TTL is smaller. Use captured effective TTL and validation timing to reconstruct what the resolver actually had. A fresh authority lookup does not reveal the expiry of a previously cached proof.

Implementation matters. The ISC BIND 9.20.31 manual documents `synth-from-dnssec` enabled by default, effective with DNSSEC validation enabled, and describes synthesis from NSEC in that version. It distinguishes planned NSEC3 synthesis from the NSEC3 rules defined in the RFC. Check deployed version, view and forwarding, especially when reasoning about a managed resolver.

## 3. Collect, detect and respond

1. **Establish the view.** Record QNAME, QTYPE, class, response code, time and trust path, resolver instance or anycast view, transport and flags. Preserve full authority and answer sections with SOA, NSEC/NSEC3 and RRSIG when available. A client requesting DNSSEC with the DO bit asks for DNSSEC data. An AD flag from a trusted validating resolver can report validation, while it does not identify the resolver's cache mechanism. An untrusted path cannot vouch for an observed AD bit.
2. **Find the earlier proof and its time bounds.** Retrieve resolver validation, cache or forwarding logs where supported, and correlate the client-facing answer with an authorized outbound observation point. Read both denial components, their signer names, trust result and expiry. Check coverage of the relevant interval and wildcard. Missing outbound telemetry by itself is weak evidence for local synthesis, since forwarders, sampling and alternate interfaces can hide it.
3. **Compare authorities consistently.** Coordinate a same-view check across the expected authoritative servers and compare SOA serial, answer, RRSIG and the rollout time. Capture the resolver and authority responses close together. A short-lived mismatch after a deployment fits cache reuse when the evidence agrees. Stale signers, split-horizon data, DNS policy replies, validation failures and reporting gaps can look similar. A NSEC record in a captured answer, without chain validation, does not authenticate the denial.
4. **Investigate unexpected scope or persistence.** Validate the original change and zone ownership, confirm DS and DNSKEY continuity as relevant, and check resolver clocks, TTL policy and exact software versions. If the difference persists beyond the observed proof lifetime, look for newer cached proofs, stale serving or upstream inconsistency before treating it as tampering. Record which systems were affected and the earliest verified recovery. Avoid a broad cache flush before preserving the evidence and coordinating any corrective change.

## 4. Offline defense validation

Download the [Python lab file]({{ '/assets/downloads/dnssec-nsec-synthesis-lab.py' | relative_url }}) and run it in a directory you control with Python 3.10 or later. The standard-library lab checks synthetic NSEC intervals and eligibility for proof reuse. It makes no network requests. Each fixture supplies a validation result, effective TTL, signature expiry and scope decision, rather than verifying real DNSSEC signatures.

~~~sh
python3 dnssec-nsec-synthesis-lab.py
~~~

The last line should read `11/11 cases passed`. The cases cover complete denial, wraparound, an exact-owner NODATA, a present type, CNAME, a present wildcard, missing wildcard proof, expiry by TTL, expiry by signature, unvalidated data and an out-of-scope query. If a fixture fails after editing, inspect the right-to-left sort key, exact endpoint matches, the separate wildcard interval, and both deadlines. The answer model accepts simple one-label queries under an already verified apex with a cached SOA assumed available. It leaves complex proofs, NSEC3, actual packet parsing and resolver policy outside the model.

**Validation scope.** The downloadable program was executed with synthetic records. RFCs and the versioned BIND manual were reviewed for protocol and implementation behavior. No live resolver, authoritative zone or DNS packet trace was exercised.

## 5. Review and completion

1. **An NSEC interval covers the queried name. Can you conclude NXDOMAIN?** In the simple case you still need to exclude the applicable wildcard. In a real zone, verify name structure and delegation as well.
2. **The name is the exact NSEC owner, and AAAA is absent. What is the likely denial?** NODATA for AAAA, assuming the relevant bitmap excludes CNAME and you have the correct validated zone view. The owner name exists.
3. **Why can a resolver answer before sending a query?** It may have complete, validated proofs for other names that cover the new question. Confirm the cache and upstream observation when attributing a real response.
4. **The TTL remains positive but the signature has expired. Can the old proof alone support synthesis?** Its useful validated lifetime is exhausted. Check the newly available proof or live response.

Complete the chapter by drawing the two denial intervals, running the eleven cases, and writing an investigation note with the observed resolver and authority views, observed proof expiry, and remaining coverage gaps.

## Official references

Reviewed 2026-12-13. RFC 4034, RFC 4035 and RFC 5155 define the proof formats and verification rules (2005–2008). RFC 8198 (2017) describes reuse. RFC 9077 (2021) updates proof TTL and aggressive-use requirements.

- Canonical order, NSEC and verification. [RFC 4034 §§4, 6.1](https://datatracker.ietf.org/doc/html/rfc4034) · [RFC 4035 §5.4](https://datatracker.ietf.org/doc/html/rfc4035#section-5.4) · [RFC 5155](https://datatracker.ietf.org/doc/html/rfc5155)
- Cached proof reuse, NXDOMAIN cut and TTL. [RFC 8198](https://datatracker.ietf.org/doc/html/rfc8198) · [RFC 8020](https://datatracker.ietf.org/doc/html/rfc8020) · [RFC 9077](https://www.rfc-editor.org/rfc/rfc9077.html)
- Resolver option and version-specific limits. [ISC BIND 9.20.31 Administrator Reference Manual](https://bind9.readthedocs.io/en/v9.20.31/reference.html#namedconf-statement-synth-from-dnssec)

Next, compare exact-question caching and recovery in [DNS negative cache evidence]({{ '/wiki/dns-negative-cache-evidence/' | relative_url }}).
