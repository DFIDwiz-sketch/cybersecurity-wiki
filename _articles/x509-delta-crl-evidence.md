---
title: "X.509 Delta CRLs · Match the Base List and Verify the Decision"
description: "Read CRL scope, sequence numbers and client evidence. Run ten offline checks with signed lists and OpenSSL."
category: network
tags: [PKI, Certificates, CRL, X.509, Blue Team, DFIR]
level: Beginner
updated: "2026-12-17"
translation_url: /ko/wiki/x509-delta-crl-evidence/
---

**Learning path** · [Certificate revocation basics]({{ '/wiki/certificate-revocation-evidence/' | relative_url }}) → Delta CRL evidence → [Certificate path validation]({{ '/wiki/certificate-validation/' | relative_url }}).

A certificate authority reports that a leaf certificate was revoked, but one verifier still accepts it. The leaf is absent from the complete list you retrieved and present in a newer delta list. The next question is which lists the verifier actually used. A signed delta can only update an applicable complete list, and support varies across clients.

## Why a delta needs a complete list

A **certificate revocation list** (CRL) is a signed statement about certificates in a scope defined by the issuer and applicable distribution point, certificate classes or reasons. A **complete CRL** gives the revocation information for that scope as of its issue time. A **delta CRL** contains changes to the same scope since a referenced complete CRL. Publishing deltas can reduce transfer and processing overhead between complete publications.

| Field | What it means | What to check |
| --- | --- | --- |
| Certificate issuer and serial | Identify the certificate being evaluated | Compare the certificate from the affected path. Serial numbers are scoped to an issuer |
| CRL Number | Orders publications within a CRL issuer and scope | A complete list and delta in one scope share the numbering sequence |
| Delta CRL Indicator | Critical extension naming the `BaseCRLNumber` used to build the delta | Check the complete list number against both the base reference and the delta's own number |
| Issuing Distribution Point (IDP) | Can narrow the CRL's scope by distribution point, certificate class and reasons | The two IDP extensions must be absent on both lists or match field for field |
| `thisUpdate`, `nextUpdate` | Issuance and next expected publication times | Capture both lists and the client's verification clock. A download time is a delivery observation |
| Freshest CRL | Identifies where delta information can be obtained | A distribution URI tells you where to look. Confirm retrieval, trust and use separately |

RFC 5280 §5.2.4 permits a pair when the two lists have the same issuer and scope, and `BaseCRLNumber ≤ complete CRL Number < delta CRL Number`. The referenced base is one eligible complete list. A later complete list can also qualify if it precedes the delta and passes the other checks. The CRL issuer uses the same private signing key for lists that can be combined. The verifier also needs valid signatures, trusted and authorized signing material, timing and coverage for the specific certificate. A matching issuer name or key identifier is a clue. Verify the signature and authorization rather than inferring them from the name.

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/x509-delta-crl-evidence.en.svg' | relative_url }}" width="360" height="418" style="max-width:100%;height:auto" alt="Read the complete and delta CRL metadata. Compare issuer, signing key, scope and numbers. Apply the compatible changes and record the verifier's certificate decision.">
  <figcaption>Pair eligibility is one step in revocation checking. The last observation comes from the verifier that processed the affected certificate.</figcaption>
</figure>

## Follow a normal revocation and a release from hold

1. A fictional private CA publishes complete list 10 for its scope. Leaf serial 22 is on temporary hold. Leaf serial 21 is absent. Later complete list 11 still includes the hold.
2. The CA revokes serial 21 after a confirmed key compromise and releases serial 22 from hold. It issues delta 12 referencing base 10. The delta adds revocation for 21 and uses `removeFromCRL` for 22. RFC 5280 reserves that reason for deltas, where it can reflect release from hold or removal of an expired certificate. The entry does not extend a certificate's validity.
3. A delta-aware verifier retrieves compatible lists and checks their signatures and scope. Both complete 10 and 11 can satisfy the numbering rule here. If it combines complete 11 with delta 12, serial 21 is revoked and serial 22 is removed from the applicable list. The reconstructed CRL state takes the delta's number and update times.
4. A verifier using only complete 10 sees no entry for 21 and still sees the hold for 22. This discrepancy points to verifier capability, cache or publication coverage. Check certificate dates, names, purpose and the chain independently before making a trust decision.

| Observation | Plausible explanation | Best next evidence |
| --- | --- | --- |
| New revocation missing at a client | Delta not published, not fetched, unsupported or ineligible | Verify original list bytes, client cache and version, network fetch and effective validation policy |
| Same CA name, different list accepted elsewhere | Different CRL signer, scope or certificate path | CA and CRL signer chain, IDP, certificate distribution point and chosen path |
| A successful CRL-based check with an unlisted leaf | It passed the applied inputs and policy | Verify which list was used and whether newer status was available |
| No usable CRL | The client could not obtain or validate a list for that scope | Lookup, traffic, trust and timestamp evidence. An unavailable status is distinct from a revoked result |

## Collect, detect and respond

1. **Preserve the affected decision.** Record the endpoint and exact verifier version and policy, validation time in UTC, certificate chain and leaf issuer and serial. Capture the complete and delta bytes served at the relevant locations, hashes of those bytes, HTTP cache and delivery metadata if available, and verifier errors or cache evidence. Use an authorized collection point. Never collect CA private keys for this comparison.
2. **Compare content before assigning a cause.** Inspect list numbers, issuer, IDP, authority key identifier, update times, and the target serial entry with its reason. Check signatures and signing authority against trusted references. For a same-scope publication monitor, a number regression over time or sustained age can warrant investigation. Confirm the clock, publication schedule, scope and planned rollovers because the same number can occur on a simultaneous complete and delta publication. A successful HTTP response only establishes delivery, and caches or replica drift can serve different signed bytes.
3. **Reproduce the decision with the same inputs.** Test both a known revoked certificate and an unlisted control. If CA publication is correct but the verifier is stale, coordinate cache or distribution recovery and retest the affected application. For a confirmed compromise, also follow the certificate replacement and key incident process. Verify that the affected verifier actually rejects the revoked identity after recovery.

For an authorized local PEM copy, `openssl crl -in copy.pem -noout -text` displays metadata and entries. This is a decoding step. Use validation and the appropriate trusted signer to decide whether the decoded bytes can be relied on. Keep DER or PEM inputs as acquired and work on a copy.

## Offline exercise · ten signed-list checks

Download [the Python exercise]({{ '/assets/labs/x509-delta-crl-evidence.py' | relative_url }}) and run it in an authorized offline environment with Python 3.10 or later, OpenSSL 3.5 on `PATH`, and the `cryptography` package. The lab was verified with Python 3.12.16, OpenSSL 3.5.10 and cryptography 50.0.0. It makes a throwaway CA, three leaves and signed CRLs in a temporary directory. It keeps private keys in memory, uses a fixed validation time, and does not fetch the sample URIs or alter a trust store.

```bash
python3 x509-delta-crl-evidence.py
```

The script uses `openssl verify -crl_check` for the leaf and supplies local lists with `-CRLfile`. `-use_deltas` is enabled for the delta controls. Chain-wide CRL checking is a different option, `-crl_check_all`, and needs suitable lists along the chain. Predict the results for complete 11 plus delta 12, complete 9 plus delta 12, and the hold release. The deliberately mismatched scope fixture changes only the delta's IDP scope. In this OpenSSL run, the older-base and mismatched-scope cases passed the leaf check on the available complete list without applying the delta. `passes-this-check` describes that specific result. The same file set may produce another decision under different verifier policy. Delta alone returned OpenSSL error 3 (no usable CRL). The newly revoked leaf with an eligible pair returned error 23 (revoked). The final line should be `10/10 matched`.

If the package import fails, check your Python environment. If OpenSSL rejects an option, check `openssl version` and ensure the documented CLI is on `PATH`. For unexpected outcomes, compare the pair, fixed validation time and error output. The lab exercised local OpenSSL validation. Browser, Windows and deployed CA distribution behavior were outside the execution scope.

## Check your understanding

1. **Delta 12 references base 10. Is complete 11 acceptable?** Its number is inside the required interval. Verify the same issuer, signer, scope and applicable validity before combining.
2. **What does `removeFromCRL` mean for an expired leaf?** It can remove the leaf's revocation entry from the applicable scope. Expiration remains a separate check.
3. **Both lists have valid signatures. Their IDP extensions differ. Can you combine them?** Their scope differs under the pairing rule. The delta cannot update that complete list.
4. **The application said “OK”. Did it apply the delta?** The result alone does not identify the selected lists. Compare policy and collected list evidence and reproduce the decision with a newly revoked control.

**Completion criteria** · Reproduce all ten results, calculate the allowed complete-list number range, and write an incident note with the applied list, certificate outcome and remaining evidence gap.

## Official references

Reviewed 17 December 2026. Use the PKIX profile and its updates with the documentation for the actual verifier.

- IETF [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280.html), May 2008, §§4.2.1.15, 5.2.3–5.2.6, 5.3.1 and 6.3. See the [status and updates](https://www.rfc-editor.org/info/rfc5280/).
- OpenSSL 3.5 [verification options](https://docs.openssl.org/3.5/man1/openssl-verification-options/), [verify](https://docs.openssl.org/3.5/man1/openssl-verify/) and [crl](https://docs.openssl.org/3.5/man1/openssl-crl/).
- PyCA cryptography 50.0.0 [X.509 reference](https://cryptography.io/en/50.0.0/x509/reference/), certificate and CRL construction APIs.
