---
title: "DNSSEC Key Rollover · Trace the Parent DS and Child DNSKEY"
description: "Read parent DS, child DNSKEY and cached signatures together during a planned DNSSEC key rollover."
category: network
tags: [DNS, DNSSEC, Cryptography, Network Monitoring, Blue Team]
level: Intermediate
updated: "2026-12-16"
translation_url: /ko/wiki/dnssec-ds-rollover-evidence/
---

An authoritative server already shows the new DNSSEC key, yet some users still get `SERVFAIL`. A resolver can hold an older Delegation Signer (DS) record and fetch a newer key set, or hold older keys while learning the new DS. Follow these two timelines separately. For the basics of the validation chain, read [DNSSEC validation evidence]({{ '/wiki/dnssec-validation-evidence/' | relative_url }}).

## 1. What changes during rollover?

A **zone** is a portion of DNS administered as a unit. The **parent zone** publishes the child's DS record set to link the delegation to one or more child public keys. The **child zone** publishes its public keys in a DNSKEY record set at its apex. The validator authenticates the parent's DS set, uses a matching child key and a valid signature to authenticate the child's DNSKEY set, then validates the requested data with an authenticated child key.

A **KSK** (key signing key) signs the DNSKEY set. In a split-role configuration a **ZSK** (zone signing key) signs other zone data. The parent DS usually points to the KSK in that configuration. A combined signing key can do both jobs. This chapter follows a planned **same-algorithm KSK rollover** using double signatures on the child DNSKEY set. A ZSK change, combined key change, algorithm migration or root trust-anchor rollover has additional considerations.

| Record or signal | Where to collect it | What it establishes |
| --- | --- | --- |
| DS set and `RRSIG(DS)` | Parent authorities | The current DS publication at those endpoints. The parent signs the DS set. |
| DNSKEY set and `RRSIG(DNSKEY)` | Child authorities | Keys and key-set signatures served by those endpoints. Presence of a signature alone does not establish validity. |
| Key tag, digest type, digest | Parent and child inputs | The key tag and DNSKEY algorithm narrow candidates. Recompute the correct digest to test the binding. |
| TTL and signature validity | Each response and signature | TTL informs cache lifetime. Signature inception and expiration describe when the signature can validate. |
| RCODE, AD and Extended DNS Error | A trusted validating resolver | The behavior for that resolver and query. Resolver policy, cache, clock and view matter. |

For DS digest type 2, compute SHA-256 over the lowercase canonical DNS wire-format owner name followed by the DNSKEY RDATA made up of flags, protocol, algorithm and the public key bytes. The wire name uses length-prefixed labels and a root terminator. Hashing the displayed Base64 text by itself gives the wrong value. A tag is a short numeric hint and can collide. A digest match links the DS to a key. The parent signature, child key-set signature and answer signature still need validation.

## 2. Follow one planned overlap

<figure>
  <img src="{{ '/assets/diagrams/dnssec-ds-rollover-en.svg' | relative_url }}" alt="The child publishes and signs with both KSKs while the parent serves the old DS. After the old child key set ages out, the parent switches DS. Both child keys and signatures remain until the old parent DS ages out.">
  <figcaption>Observe publication on each authority and allow for cache lifetime before crossing either boundary.</figcaption>
</figure>

The following fictional timeline uses a 1-hour child DNSKEY TTL and a 24-hour parent DS TTL. Plan against the previous published lifetimes, provider publication delays and observed endpoints. The durations here are illustrative.

1. **Publish at the child.** Start with KSK A and DS A. Publish KSK B alongside A and sign the new DNSKEY set with both keys. Leave the parent on DS A. Verify the whole key set and both signatures on the child authorities.
2. **Wait out older DNSKEY inputs.** If all child authorities have stopped serving the A-only set by 09:10 UTC, the 1-hour TTL gives 10:10 UTC as an illustrative earliest boundary with normal cache aging. A resolver with an A-only key set could fail if it learned DS B too early.
3. **Verify the parent switch.** Confirm that the parent authorities serve signed DS B. If the last observed old publication ceased by 11:00 UTC, allow for the old 24-hour DS TTL from that boundary. Hold both child keys and signatures during this window. Some resolvers still have DS A while others have DS B. Both can use the double-signed set.
4. **Retire the old key.** After the old DS cache window and operational checks, remove the old key and signature under the change procedure. Verify validating resolution again. A registrar submission receipt records a control-plane action. A parent response establishes what was served.

A cache TTL is a planning input, not a promise that every vantage will change at the same second. Check clock, TTL reductions that have not yet aged out, packet loss, staggered publication and resolver cache policy before interpreting a lag.

## 3. Investigate mismatches and respond

- **Collect three views.** Record UTC and the endpoint for parent DS and child DNSKEY queries. Record their owner names, TTLs, full digests and relevant RRSIG validity. Record the failing resolver's status, AD and EDE if provided, checked against a healthy vantage. Compare authoritative and recursive viewpoints, product versions, split-horizon views and query transport. A response from one endpoint applies to that endpoint and time.
- **Test plausible combinations.** A new DS with a cached old-only key set and an old DS with a prematurely retired key both fail at the DS-to-key step in this scenario. A digest match with no usable `RRSIG(DNSKEY)` places the failure at a separate step. Also check missing signatures, clock errors, unsupported algorithms, truncation and retries. EDE 9 (DNSKEY Missing) is a clue when the resolver supplies it. Its absence leaves that field unknown.
- **Check change authorization.** An approved rollover, a publication error and an unauthorized delegation change can all produce mismatched views. Preserve parent and child snapshots, signer changes, registrar transaction IDs, administrator audit and approvals. A verified parent DS with no supported matching child key can cause a validating outage. the outage itself does not establish who changed the records. Authenticated denial of DS by the parent can instead make the delegation insecure under the usual chain. Distinguish that from a timeout or one empty response.
- **Respond with DNS and registrar owners.** Pause further retirement while the data disagree. Restore a supported, signed path compatible with still-cached DS and DNSKEY sets under the approved incident procedure. If an old private key may be compromised, follow the emergency procedure and do not reuse it as routine rollback. Retest multiple validating vantages and check services relying on DNSSEC, such as DANE.

### Read-only collection with BIND dig

On an approved environment with `dig` installed, substitute the child name, parent authority, child authority and validating resolver. The .example names and documentation addresses below are placeholders. Repeat for each relevant authority. Capture the full output, including flags, TTLs and server address, with the UTC timestamp.

```sh
date -u '+%Y-%m-%dT%H:%M:%SZ'
dig @192.0.2.10 rollover.example. DS +norecurse +dnssec
dig @192.0.2.20 rollover.example. DNSKEY +norecurse +dnssec
dig @192.0.2.53 rollover.example. SOA +dnssec
```

The DNSSEC request flag asks for DNSSEC records and does not make `dig` a validator. Check that the parent and child endpoints are actually authoritative for their respective zones. ISC BIND 9.20.31 documents that its `dnssec-policy` DS observation may use trusted parental agents and that BIND does not validate those DS responses for the rollover check. Corroborate publication with independent validation before interpreting automation state as validation success. Product behavior here was reviewed in official documentation.

## 4. Authorized offline exercise

[Download the Python exercise]({{ '/assets/labs/dnssec-ds-rollover-review.py' | relative_url }}). Run it in any authorized test environment with Python 3. The script checks a published RFC 4509 digest and key tag, then computes DS matches for fictional rollover inputs. The signature state is supplied by each fixture. The script performs no DNS queries, key generation, signing or resolver validation.

```sh
python3 dnssec-ds-rollover-review.py
```

| Case | Parent and child view | Expected |
| --- | --- | --- |
| R01 | Old DS and old key/signature | Compatible |
| R02 | Cached old DS and double-signed key set | Compatible |
| R03 | New DS and double-signed key set | Compatible |
| R04 | New DS and cached old-only key set | No digest match |
| R05 | Cached old DS and new-only key set | No digest match |
| R06 | Digest matches the new key but only the old signer is usable | Matching key, no usable signature |
| R07 | Same tag and algorithm with a wrong digest | No digest match |
| R08 | Fixture has no DS | DS absent in fixture, authenticated denial untested |

Expect the RFC check followed by eight passing cases. If the RFC check fails, check owner-name encoding, field byte order and the Base64 input. If R07 incorrectly passes, check the complete digest comparison. The published exercise ran under Python 3.12.16. Changing a test copy to compare only key tag and algorithm made R07 fail as expected. The authoritative-server commands and BIND rollover procedure were reviewed without a live deployment.

## 5. Questions and completion

1. **A signed new DS appears at the parent. Which old answer could still fail?** A resolver may still use an A-only child DNSKEY set, making the new digest unmatched.
2. **Both DNSKEYs appear. Can you immediately retire A?** Check when all parent authorities stopped serving DS A and how long caches can retain it. Keep a usable old-key signature while those caches still depend on it.
3. **A DS digest matches B but the resolver fails. What next?** Check `RRSIG(DNSKEY)` from a matching signer, its time, and the subsequent answer validation step.
4. **Does an empty DS display prove an unsigned delegation?** Check the response status and authenticated denial from the parent. An isolated empty display can result from an error or wrong view.

Finish by explaining R04–R06, then write the earliest retirement time for the fictional schedule and identify which authoritative change starts that clock.

[Previous · DNSSEC validation]({{ '/wiki/dnssec-validation-evidence/' | relative_url }}) · [Next · Extended DNS Error evidence]({{ '/wiki/dns-extended-error-evidence/' | relative_url }}) · [Related · DNS referrals and glue]({{ '/wiki/dns-delegation-glue-evidence/' | relative_url }})

## Official references

Reviewed December 16, 2026.

- RFC 4034 and RFC 4035 (March 2005), DS fields, key tags and chain validation. [RFC 4034 §5](https://www.rfc-editor.org/rfc/rfc4034.html#section-5) · [RFC 4035 §5](https://www.rfc-editor.org/rfc/rfc4035.html#section-5)
- RFC 6781 (December 2012), operational rollover patterns. [§4.1.2](https://www.rfc-editor.org/rfc/rfc6781.html#section-4.1.2)
- RFC 4509 (May 2006), SHA-256 DS calculation and known-answer example. Use the current IANA table for algorithm guidance under RFC 9904. As reviewed, SHA-256 is recommended for delegation and SHA-1 is prohibited for new delegation use. Legacy validation has different guidance. [RFC 4509 §2](https://www.rfc-editor.org/rfc/rfc4509.html#section-2) · [RFC 9904](https://www.rfc-editor.org/info/rfc9904/) · [IANA DS digest registry](https://www.iana.org/assignments/ds-rr-types/)
- RFC 8914 (October 2020), extended error context. [§4.10](https://www.rfc-editor.org/rfc/rfc8914.html#section-4.10)
- ISC BIND 9.20.31 manual, rollout management and parental-agent scope. [DNSSEC key rollover](https://bind9.readthedocs.io/en/v9.20.31/chapter5.html#key-rollover)
