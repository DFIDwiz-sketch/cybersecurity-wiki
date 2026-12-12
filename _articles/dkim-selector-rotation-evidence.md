---
title: "DKIM Selector Rotation · Trace the Key a Receiver Used"
description: "Follow a DKIM key rollover from outbound signature to DNS and receiver evidence, and test how stale answers affect the handoff."
category: network
tags: [DKIM, DNS, DNS Caching, Email Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-13"
translation_url: /ko/wiki/dkim-selector-rotation-evidence/
---

A billing system starts signing with a new DKIM key. The DNS administrator sees the new record, but some receiving gateways report a missing key. Follow one signature from the email to the DNS answer used at verification time. Start with [email sender authentication]({{ '/wiki/mail-auth-evidence/' | relative_url }}) for SPF and DMARC, then use [DKIM body hash evidence]({{ '/wiki/dkim-body-hash-evidence/' | relative_url }}) if the receiver reports a body mismatch.

## 1. Find the public key named in the signature

DKIM lets a signing domain associate itself with covered parts of a message. A mail service uses a private key to produce a digital signature. A receiving verifier retrieves the corresponding public key to check it. The **selector** is a DNS label or sequence of labels that lets one signing domain publish multiple keys at separate names. During a planned change, new and already-signed mail can therefore carry different selectors for the same domain.

Suppose a synthetic order confirmation has `From: orders@shop.example` and a signature with `d=shop.example; s=b2; a=rsa-sha256`. These are selected header fields, with signature and body hash values omitted. The receiver builds **`b2._domainkey.shop.example.`** from the selector and signing domain and requests TXT. It can obtain the TXT record directly or follow a CNAME to the provider's TXT record. It checks whether the key record can be used with the signature algorithm, checks the canonicalized body hash, and verifies the signature over the covered headers and signature metadata. The receiver can then evaluate DMARC alignment and apply its own delivery policy.

| Field or result | What it identifies | Where to read it |
| --- | --- | --- |
| `From:` | Author address shown to the reader | Original message header |
| `d=` and `s=` | Signing domain and selector for this signature | One `DKIM-Signature` header |
| `p=` | Public key data. An empty value explicitly marks the key as revoked. | DKIM TXT record at the final DNS name |
| `bh=` and `b=` | Canonicalized body hash and signature value, respectively | Same `DKIM-Signature` header |
| `dkim=pass` | Receiver says a particular signature verified | Trusted receiver header or gateway log |

Read each signature independently when a sender adds both a platform signature and a customer-domain signature. Use `d=` and `s=` from the signature under investigation. DMARC can count a passing DKIM signature when its signing domain aligns with the visible From domain under the applicable policy. A passing platform-domain signature may be irrelevant to that alignment.

## 2. Walk through a planned rollover

<figure>
  <img src="{{ '/assets/diagrams/dkim-selector-rotation-evidence-en.svg' | relative_url }}" alt="Publish the new key alongside the old key, compare DNS answers, switch signing, check old and new delivery paths, then retire the old key and check remaining cache." width="420" height="490">
  <figcaption>Figure 1. The routine rollover keeps old signatures verifiable while messages are still in transit.</figcaption>
</figure>

1. **Before the switch**, the billing service signs with `a1`. Publish the public key for `b2` while `a1` is still published. Keep each selector mapped to the key pair intended for that phase. Replacing the public key in place under a single selector leaves receivers unable to choose the correct key for delayed mail that reuses that selector.
2. **Confirm visibility** at the authoritative DNS and from a resolver used by an approved receiving test path. Record the alias chain, final TXT answer, TTL in seconds, query time in UTC, and name server or resolver identity. Direct authoritative results describe publication. A recursive query measures that resolver's view at that moment. Repeat on another relevant receiving path if the service has multiple regions or gateways.
3. **Switch outbound signing** after the new key is available on the measured paths. Run a normal test message through each authorized sender and verify that the receiver sees `s=b2` and reports a DKIM pass for the expected domain. Check whether aligned authentication and delivery look as expected. Previously signed mail can still arrive with `s=a1`, so preserve the old public record during the approved overlap.
4. **Retire the old public record** after obsolete signing nodes and queued or retried messages are accounted for. Use observed signer and queue behavior, agreed delivery windows and provider guidance. DNS TTL and SMTP retry or queue duration are separate clocks. Observe post-change results and allow for previously cached positive answers to age out.

Microsoft 365's cloud custom-domain procedure is one implementation. Microsoft Learn describes two CNAMEs and lists `RotateOnDate` and selector-before/after properties. It documents a 96-hour delay before the new private key starts signing when rotating through that procedure. Treat that value as a documented provider activation interval. Measure DNS and mail behavior separately. Product behavior here was reviewed in documentation.

## 3. Compare failures before forming a conclusion

| Evidence at verification time | What it supports | What to collect next |
| --- | --- | --- |
| Authoritative key B, resolver `NXDOMAIN` for the final name | A negative cache can outlast publication. An alias or resolver view can also differ. | Capture the exact QNAME, CNAME chain and SOA in the negative response. Compare resolver views and repeat after expiry. |
| `NOERROR` with no TXT at the resolved name and a negative SOA | NODATA for TXT. The name can exist while the key record is absent. | Check record type, alias target and last DNS change. |
| Valid DKIM key record with empty `p=` | The record explicitly advertises revocation. | Check the approved revocation event and affected selector. |
| `SERVFAIL` or timeout | The lookup failed or returned no response. Key presence remains unknown. | Check resolver health, delegation, DNSSEC validation and network reachability on the approved path. |
| TXT with key data, but signature failure | The verifier could still have received the wrong key, an unusable key or changed message bytes. | Compare public-key fingerprints, algorithm and trusted error details. If the body hash differs, compare captured message bytes. |

A long key can occupy several quoted strings within one TXT record. The verifier joins the strings without adding spaces. Multiple TXT records for a selector make DKIM results undefined under RFC 6376 §3.6.2.1. Check the record boundaries in the full response before diagnosing a duplicate. For cacheable name/type absence, the authoritative negative TTL is the lower of the SOA record's TTL and its MINIMUM field. A recursive reply can show a remaining TTL. New key publication and old key removal each have their own cache history.

A legitimate change can look like a broken deployment. An unauthorized DNS or provider change can also redirect a selector to an unexpected key. Compromise of a signing key or its signer can yield a valid signature for unauthorized messages. Compare public key changes with approved DNS and provider audit records, investigate unexpected use of the signer, and escalate suspected compromise to the key and domain owners. For compromise, stop the affected signing path and follow the incident revocation or removal plan. Treat the routine overlap above as planned maintenance. Previously cached keys may remain usable until receivers refresh their DNS view.

## 4. Build a timeline from sender, DNS and receiver

1. **From the sender**, record UTC time, sender stream, release or change ID, queue ID, final signing node and observed `d=`, `s=`, and `a=`. Obtain queue depth and retry age from the authorized mail transport or provider when available. Record only public-key fingerprints from key inventory.
2. **From DNS**, preserve the query time, qname, qtype, responder, response code, full alias chain, TXT record boundaries and TTLs. Include the authority SOA for negative responses if present. Use DNS audit records to find the actual publication time. Today's lookup cannot reconstruct a previous receiving resolver's cache.
3. **From the receiver**, collect approved raw headers and gateway results, message or correlation ID, receiver time, authentication service ID, DKIM, DMARC and transport disposition when available. Trust `Authentication-Results` from a known receiving service within its configured trust boundary. An external header with a plausible service name needs provenance.
4. **Compare rates by path**, using failures over observed verifications for a given domain, selector, receiver and time bucket, with a baseline for that stream. A rise isolated to the new selector on one gateway makes a cache or resolver issue worth checking. Failures across all receivers immediately after the switch warrant checking signer/key pairing and DNS publication. Through a planned rollback, switch back only to a known safe, still-valid selector, preserve evidence and retest. If coverage or sample size is thin, record the gap before attributing the cause.

A valid signature supports covered-content integrity and the signing-domain claim under the key returned to that verifier. Message safety, user identity and inbox placement require other evidence. A single failure reason can also hide independent problems, especially when a message has several signatures.

## 5. Offline lab · Compare ten synthetic observations

Use Python 3.9 or later on a system you own or have permission to use. Download the <a href="{{ '/assets/labs/dkim-selector-rotation-evidence.py' | relative_url }}" download>Python lab file</a> and run it from its download directory.

```sh
python3 dkim-selector-rotation-evidence.py
```

The fixture uses a virtual clock. At 00:00 resolver A has a 90-second negative entry for `b2`. The authority publishes key B at 00:30. At 01:00 the other path can retrieve key B, while A still returns the cached absence. At 01:30 A can retrieve the new key. Resolver B obtained the old `a1` key at 02:40 with a 120-second TTL. The authority retires it at 03:00. At 03:01 resolver B retains the old key, and at 04:40 that cache entry has expired. Two more rows contrast a TXT record with empty `p=` and a timeout. `via authority` in the script means the fixture answered from its authoritative timeline.

Expect `10 synthetic observations matched`. For a control, in a copy of the file change the `b2` publication threshold from `second < 30` to `second < 31` and rerun. The 00:30 check should now exit with a mismatch. Restore the value and rerun. If the unmodified script fails, confirm the Python version and filename, then inspect the first reported time and expected/observed pair. The original and the changed control were executed with Python 3.12.16. The fixture exercises evidence classification and exclusive expiration boundaries. It performs zero DNS queries, sends no mail and does no signature verification.

## 6. Check your reasoning

1. **The current authoritative TXT has key B. Can it explain a missing key ten minutes earlier?** It establishes current publication only. Use the historical receiver query, its resolver's response and the DNS change time to assess a negative-cache or propagation hypothesis.
2. **Can the old selector still verify after retirement?** A resolver that cached the old key could still return it. Compare the observation time with its remaining validity. The key's presence alone leaves message and receiver verification untested.
3. **DKIM passed for the provider's domain. Is an invoice genuine?** Check the specific signature, DMARC alignment, trusted receiver disposition and independent business records. Authentication supports a signing-domain claim within its scope.

Finish when you can derive the query name from an original signature, explain the four different observations of negative answer, revoked key, failed lookup and signature failure, reproduce the ten lab results and the changed control, and identify evidence needed before retiring a selector.

## Official references

Reviewed December 13, 2026. Protocol references describe the wire behavior. The Microsoft example reflects the cloud custom-domain procedure documented on the review date.

- IETF RFC 6376 (September 2011), §§3.1, 3.6 and 6.1. Selector overlap, DNS key records and verification. [RFC 6376](https://www.rfc-editor.org/rfc/rfc6376.html)
- IETF RFC 8301 (January 2018), §§3.1–3.2. Updates the base specification's RSA algorithm and key-size rules. RSA signing uses SHA-256, with a 1024-bit minimum and at least 2048 bits recommended for RSA signing keys. [RFC 8301](https://www.rfc-editor.org/rfc/rfc8301.html)
- IETF RFC 2308 (March 1998), §§2–5. Name/type absence and SOA-based cache duration. [RFC 2308](https://www.rfc-editor.org/rfc/rfc2308.html)
- IETF RFC 8601 (May 2019), §§1.2 and 2.7.1. Receiver trust boundaries and DKIM result values. [RFC 8601](https://www.rfc-editor.org/rfc/rfc8601.html)
- Microsoft Learn, Microsoft 365 cloud custom domains. Check the selector and rotation status for that service. [Microsoft 365 DKIM configuration](https://learn.microsoft.com/en-us/defender-office-365/email-authentication-dkim-configure)

Continue with [DNS negative caching]({{ '/wiki/dns-negative-cache-evidence/' | relative_url }}) for a deeper look at SOA and alias evidence.
