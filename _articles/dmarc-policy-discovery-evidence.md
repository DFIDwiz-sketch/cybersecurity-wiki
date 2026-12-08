---
title: "DMARC Policy Discovery and the DNS Tree Walk"
description: "Trace the DMARC policy owner, the organizational domain used for alignment, and the evidence behind a receiver’s decision."
category: network
tags: [Email Security, DMARC, DNS, Blue Team, DFIR]
level: Intermediate
updated: "2026-12-09"
translation_url: /ko/wiki/dmarc-policy-discovery-evidence/
---

A mail gateway shows DMARC pass for `From: updates@news.studio.example` with a DKIM signature from `sign.studio.example`. The parent domain publishes `p=reject`, but the exact From domain publishes `p=none`. All three observations can be true. This chapter follows the receiver’s two DNS decisions, explains what the policy can tell an investigator, and gives you a downloadable offline lab.

[Previous · Email sender authentication]({{ '/wiki/mail-auth-evidence/' | relative_url }}) · [Next · DMARC aggregate report evidence]({{ '/wiki/dmarc-aggregate-report-evidence/' | relative_url }})

## 1. Identify the three domains

DMARC builds on SPF and DKIM to assess whether the domain in the visible `From` address authorized a message. SPF authenticates the SMTP MAIL FROM identity used by DMARC, including the identity derived for an empty reverse path. DKIM authenticates the signing domain in a passing signature’s `d=` tag. A message passes DMARC when at least one passing authenticated domain aligns with the From domain and DMARC applies. The [email authentication chapter]({{ '/wiki/mail-auth-evidence/' | relative_url }}) covers the envelope and header distinction.

| Term | Where to find it | What it decides |
| --- | --- | --- |
| Author Domain | Address in the RFC 5322 `From` field | Where policy discovery starts and what authenticated domains must align with |
| Policy domain | DNS domain represented by the selected `_dmarc` TXT owner | Which record supplies policy and alignment settings |
| Organizational Domain | DNS boundary determined for each identifier under the RFC 9989 rules | Whether different domain names count as aligned in relaxed mode |
| Public Suffix Domain (PSD) | A suffix above distinct organizations, sometimes with a DMARC record marked `psd=y` | Where a Tree Walk can stop and where fallback policy may come from |

An **owner name** is the DNS name that carries the record. For example, the policy domain `news.studio.example` publishes at the owner name `_dmarc.news.studio.example`. A **label** is a dot-separated component. Walking toward the DNS root generally means removing the leftmost label and querying a new owner name.

<figure>
  <img src="{{ '/assets/diagrams/dmarc-policy-discovery-en.svg' | relative_url }}" width="440" height="340" alt="The policy lookup selects the author’s record first. Relaxed alignment can walk both the author and the authenticated domain to a shared organizational boundary.">
  <figcaption>For a direct policy record, the author supplies the settings. Relaxed alignment can still use a higher boundary shared by the author and the signing domain.</figcaption>
</figure>

## 2. Find the applicable policy record

1. Query TXT for `_dmarc.<author-domain>` first. A valid direct policy record takes precedence. A parent’s stronger policy does not replace it. In a Tree Walk, ignore TXT records that lack the correct first version tag. If the same owner returns multiple DMARC policy records, discard all DMARC candidates at that owner. Several character strings within one TXT record are segments of that one record.
2. With no usable direct record, look upward for the Author Domain’s Organizational Domain or PSD. If the author has eight labels or fewer, start at its immediate parent, when there is one. For longer names, jump to the rightmost seven labels after checking the full author name. Continue toward the root one label at a time. This limits the candidate names to eight, including the exact name. Resolver retries or a separate alignment walk are different counts.
3. Prefer an applicable organizational policy over the PSD fallback. Select the requested handling from the resulting record as shown below. This table assumes valid tags and a known DNS existence result where needed.
4. If the walk yields definite absence of an applicable record, the receiver does not apply DMARC to the message. A transient DNS error such as a timeout or `SERVFAIL` leaves the lookup unresolved. RFC 9989 leaves the receiver’s handling of DNS errors to local discretion, including temporary SMTP deferral. An invalid `p`, `sp`, or `np` also requires the handling described in §4.10.1. Record the raw answer before assigning a cause.

| Selected record and author status | Assessment policy tag |
| --- | --- |
| Direct record at the Author Domain | `p` |
| Inherited record, author subdomain exists | `sp` if present, otherwise `p` |
| Inherited record, author subdomain does not exist | `np` if present, otherwise `sp`, then `p` |

For the existence question, the name in scope is the **Author Domain itself**. An `NXDOMAIN` for `_dmarc.news.studio.example` is about that underscored name. It cannot establish whether `news.studio.example` exists. A `NOERROR` response with no requested record type is also different from `NXDOMAIN`. RFC 9989 §3.2.13 and Appendix A.4 discuss existence checks and practical limitations. If no contemporaneous evidence establishes existence, keep the policy-tag choice conditional.

## 3. Determine alignment separately

- **Strict** (`adkim=s` or `aspf=s`) compares the full author and authenticated domain names for that mechanism. **Relaxed** (the default `r` for each) compares Organizational Domains. Consider each passing DKIM signature on its own. An SPF pass or DKIM pass from an unrelated domain does not make DMARC pass.
- For relaxed alignment of different names, start a walk from each relevant identifier as needed. Retain valid policy answers. A `psd=n` record sets the boundary at its own domain. If a walk reaches `psd=y` above the starting point, use the domain one label below that PSD on the path back to the starting domain. Otherwise the valid record with the fewest labels sets the boundary. If there are no valid records for the alignment walk, its starting domain is the fallback boundary for that walk. This rule does not create a missing sender policy.
- When all authenticated domains are identical to the Author Domain and that domain publishes a valid DMARC record, RFC 9989 treats that common domain as the boundary without further alignment walks. With no applicable author policy, there is no DMARC alignment decision to make.

### Work through a normal delivery

The following DNS and authentication values are synthetic. The domain suffix `.example` is reserved for documentation.

| Input | Value |
| --- | --- |
| Visible From domain | `news.studio.example` |
| Direct DMARC record | `v=DMARC1; p=none` |
| DMARC record for `studio.example` | `v=DMARC1; p=reject; sp=quarantine; np=reject` |
| DKIM result | `pass` for `d=sign.studio.example` |
| Mail-path evidence | The gateway accepted the message in this example |

The direct record supplies `p=none`, and because it omits `adkim`, DKIM alignment is relaxed. Assume the walk finds no additional DMARC record. Both the author and signer reach `studio.example`, so DKIM aligns and DMARC passes. If the direct record specified `adkim=s`, this DKIM result would still be `pass` on its own but would not align. If there were no passing aligned SPF identity either, DMARC would fail. In both cases the recorded gateway action remains a separate observation.

If the direct record disappears, the existing author subdomain inherits `sp=quarantine` from `studio.example`. For a different hypothetical From domain below `studio.example` that definitely does not exist, the inherited `np=reject` applies. These values describe requested assessment policy for failures. The receiver decides final disposition using its own evidence and controls. Under RFC 9989 §7.4, DMARC failure and a published reject policy alone are insufficient grounds for rejection. With no additional evidence, the receiver treats the failure as quarantine.

## 4. Investigate a change or suspected misuse

A legitimate vendor migration may produce a passing signature for its own domain while losing alignment with the customer’s From domain. A DNS mistake can leave two competing DMARC records at one owner or introduce a subdomain policy that is weaker than the parent. A phishing message can also pass DMARC for a similar-looking domain it legitimately controls. DMARC establishes authorization at the domain level. It cannot identify the person behind the message or tell you whether the content is safe.

| Collect | Prerequisite | What the evidence can establish |
| --- | --- | --- |
| Original header and receiving gateway message trace | Locate the trusted receiver, its authentication service identifier and an internal queue or trace ID | Which author and passing identities the receiver saw and what happened to that message |
| Resolver logs or captured DNS answers, plus zone change history | Obtain data from the resolver or collector in use at event time and authorized DNS audit records for administered zones | Which owner names were queried, response codes, TTLs and record data, and whether changes matched approvals |
| Receiver DMARC aggregate XML | Confirm reporting window, reporting organization, ingestion deduplication and schema version | Whether cases cluster by receiver, policy domain, sender route or alignment result. RFC 9990 optionally reports `policy_published.discovery_method` as `psl` or `treewalk` |
| Outbound inventory and signing service records | Match authorized vendor, planned settings and rollout time | Whether a signer or envelope change is consistent with approved delivery |

1. For a message investigation, record the receiver and time in UTC. Start with findings from the trusted inbound receiver. Read the [Authentication-Results trust guide]({{ '/wiki/mail-authentication-results-evidence/' | relative_url }}) before attributing a header result to your own gateway.
2. For monitoring, establish a baseline per receiver and Author Domain. Investigate sustained increases in alignment failures following a DNS change, or a newly observed policy owner together with an unapproved DNS modification. Separate known forwarders, new vendors, resolver errors and policy overrides before treating a pattern as misuse. Confirm whether the receiver used Tree Walk or a legacy Public Suffix List (PSL) before comparing its result to this exercise.
3. Preserve original artifacts and change history. If evidence supports an unauthorized policy change, involve the DNS owner, restore approved data through the normal change process and verify authoritative data and the receiving resolver after allowing for cached answers. For suspicious messages, verify the actual delivery action, scope affected recipients, and apply the mail incident process. For a legitimate misalignment, coordinate with the authorized sender to restore aligned DKIM or SPF and confirm the result with a controlled delivery.

Current DNS cannot reconstruct an older receiver snapshot by itself. Cache, split DNS, resolver outages and DNS changes can all produce discrepancies. Record one of **confirmed at receipt**, **observed later**, or **unknown** alongside each DNS finding. Treat an absent report field as unknown. A recorded policy value, a report override, and a single-message disposition answer different questions.

## 5. Run the offline lab

Use your own environment or an authorized classroom environment. Download <a href="{{ '/assets/labs/dmarc-policy-discovery.py' | relative_url }}" download>dmarc-policy-discovery.py</a> to an empty working directory. Run it with Python 3.8 or newer. The script uses normalized synthetic answers and Python’s standard library. It sends no messages or DNS queries. Its existence values and successful SPF or DKIM identities are inputs. It does not parse raw DNS, resolve CNAMEs, model every receiver path, apply test mode or predict delivery.

```bash
python3 --version
python3 dmarc-policy-discovery.py
```

| Read this line | Expected result |
| --- | --- |
| `direct policy` | Policy domain `news.studio.example`, tag `p`, value `none` |
| `relaxed and strict` | `(True, False)` for the same author and signer |
| `existing subdomain` / `nonexistent subdomain` | `sp=quarantine` / `np=reject` |
| `nonexistent with no np` | `sp=quarantine` |
| `psd=n boundary` / `psd=y boundary and policy` | The explicitly marked domain / a tenant below the shared suffix, with a separate PSD policy owner |
| `separate tenants` / `no policy` | `False` / `None` |
| `unresolved` / `bounded walk` | A DNS failure at the exact owner / eight candidate names with a jump to seven labels |

All 11 assertions passed with Python 3.12.16 in the cloud workspace. Mail gateway behavior was checked against the RFC, with no live gateway used for this exercise. If Python cannot open the file, verify the download filename and working directory. If your local change triggers an assertion, read the expected and observed values, then check whether you changed the fixture, the selected policy, or the alignment comparison.

## 6. Check your reasoning

1. **The child has a valid `p=none`, the parent has `p=reject`, and the signer differs by one label. Which setting applies?** The direct child record supplies `p=none`. One differing label produces strict nonalignment. In relaxed mode, find each Organizational Domain before deciding.
2. **The exact DMARC owner returned `NXDOMAIN`. Can you select `np` now?** No. Find any inherited policy and establish nonexistence for the Author Domain itself.
3. **A receiver counted a failure under a published reject policy. Can you report that a specific message was blocked?** Look for the message-level gateway disposition or SMTP trace. Aggregate counts and a publisher’s policy do not resolve that question.
4. **Two senders share a suffix marked `psd=y`. Does that make every hosted sender align?** Compare each tenant boundary one label below that suffix. Sibling tenants have distinct boundaries.

Complete the chapter when you can draw the policy lookup and alignment paths for the normal example, predict the tag for an existing and a nonexistent subdomain, and distinguish an unresolved DNS error from definite absence. Record one additional artifact that would establish final disposition in a real investigation.

## Official references

Reviewed 2026-12-09. The May 2026 standard supersedes RFC 7489 (March 2015) and the experimental PSD extension RFC 9091 (July 2021). Use the older text to interpret evidence from a receiver using legacy discovery.

- Tree Walk, policy selection, identifier alignment and worked examples, May 2026. [IETF RFC 9989 §§4.7, 4.10 and B.4](https://www.rfc-editor.org/rfc/rfc9989.html#section-4.10)
- Receiver discretion and the limits of disposition inference, May 2026. [IETF RFC 9989 §5.3.6](https://www.rfc-editor.org/rfc/rfc9989.html#section-5.3.6)
- Aggregate report discovery method and schema, May 2026. [IETF RFC 9990 §3.1.1.5 and Appendix A](https://www.rfc-editor.org/rfc/rfc9990.html#appendix-A)
- DNS meaning of `NXDOMAIN`, November 2016. [IETF RFC 8020 §2](https://www.rfc-editor.org/rfc/rfc8020.html#section-2)
