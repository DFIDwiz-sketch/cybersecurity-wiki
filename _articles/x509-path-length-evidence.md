---
title: "X.509 Path Length · Diagnose CA Delegation and Rollover"
description: "Read Basic Constraints and keyCertSign, count intermediate CAs on the verified path, and separate delegation failures from missing certificates or local policy."
category: network
tags: [PKI, Certificates, TLS, OpenSSL, Blue Team, DFIR]
level: Beginner
updated: "2026-12-14"
translation_url: /ko/wiki/x509-path-length-evidence/
---

A server may present a leaf certificate and several CA certificates. Every signature can be mathematically correct while path validation still fails. The verifier also checks which public keys may act as certification authorities (CAs), whether a CA imposed a delegation limit, and whether the selected path reaches a configured trust anchor. These distinctions matter during CA rollover and incident response because replacing a leaf, fixing a chain bundle, and changing verifier policy are different actions.

Start with [certificate validation and the offline PKI lab]({{ '/wiki/certificate-validation/' | relative_url }}). This chapter follows one path from a configured trust anchor to a TLS server leaf. It adds controlled comparisons for deeper delegation, a same-name key rollover and an independent OpenSSL depth limit.

## Read the controls on the selected path

A **trust anchor** is an input trusted by the verifier. It often comes from a root certificate in the trust store. An **intermediate CA** is a certificate on the path between that anchor and the leaf. The **leaf**, or end-entity certificate, is the certificate being validated for the service in this chapter.

| Control | Question it answers | What to look for |
| --- | --- | --- |
| Basic Constraints `CA:TRUE` | Can this certificate act as an intermediate CA? | In an ordinary RFC 5280 v3 path, check each intermediate's signed Basic Constraints. A displayed issuer name alone gives no evidence of CA authority. |
| Key Usage `keyCertSign` | If Key Usage is present, may the key sign certificates? | A valid signature cannot compensate for a missing `keyCertSign` bit in a present Key Usage extension. The lab uses strict OpenSSL checks. |
| Basic Constraints `pathLenConstraint` | How many non-self-issued intermediate CA certificates may follow this CA on the selected path? | Count toward the leaf. `0` allows a directly issued leaf. A qualifying constraint can still apply farther down the path even if a later CA omits the field. |
| OpenSSL `-verify_depth` | How many intermediate CA certificates does this verifier allow for this invocation? | This is local verification policy, independent of the signed extension. Neither the trust anchor nor the leaf counts toward this CLI limit. |
| Leaf purpose and name | Does this certificate fit the service the client intended to reach? | Check the intended purpose and service identifier separately. The lab uses a TLS server purpose and a DNS SAN. |

A certificate is **self-issued** when its subject and issuer distinguished names are the same under the validation rules. A **self-signed** certificate also verifies using its own public key. During key rollover, an existing CA can sign a certificate for a new key while retaining its name. The rollover certificate can therefore be self-issued and signed by the prior key. RFC 5280 does not decrement the path-length state for a self-issued intermediate. The rollover certificate's own constraints can still tighten the remaining path. A same-name certificate gains no trust from its name. Check signature linkage and the verifier's trust input.

The trust anchor is outside the prospective certification path in the RFC algorithm. Treat anchor configuration, implementation-specific anchor restrictions, and issued intermediate constraints separately. A server handing you a root does not add it to the trust store.

<figure>
  <img src="{{ '/assets/diagrams/x509-path-length-en.svg' | relative_url }}" width="640" height="410" alt="Starting from a trusted root, an issuing CA with path length zero can issue a leaf directly. An additional distinct subordinate CA exceeds that limit. A same-name rollover signed by the prior CA can preserve the limit when all other checks pass.">
  <figcaption>The signed limit concerns intermediate CA delegation along the path. A local depth limit can still reject the rollover path.</figcaption>
</figure>

## Follow the path during a rollover

Assume the verifier trusts the training root and checks `app.example.test` as a TLS server. These are fictional paths from the local lab. Their leaf names, dates, signatures and keys are suitable except where the exercise deliberately changes a condition.

1. **Routine issuance.** The root signs an issuing CA whose certificate says `CA:TRUE,pathlen:0`. The issuing CA signs a leaf for `app.example.test`. No counted CA follows the issuing CA, so its limit is met.
2. **Unexpected delegation.** The same issuing CA signs a certificate for a distinctly named delegated CA, which signs the service leaf. Now one counted CA follows the zero-limit CA. OpenSSL reports `path length constraint exceeded` in this exercise. Reordering the transmitted bundle cannot make that path compliant.
3. **Planned rollover.** The original issuing CA signs another certificate for a new key under the same CA name. That key signs the service leaf. The selected path contains a self-issued intermediate and meets the signed constraint. An OpenSSL invocation with `-verify_depth 1` still rejects the lab path, since it has two intermediates under that local limit.

A single leaf can have alternative paths, especially near cross-signing or rollover. Treat the bundle as a set of candidates and the validation result as evidence about the path and policy used by that verifier. A failed candidate path does not prove every possible path fails.

## Investigate safely from the verifier's view

1. **Preserve the presenting and validating contexts.** On an authorized system, record the target name, destination, port, time, and any proxy or TLS termination point. Keep the presented certificate bytes, in order, and the client's error and application version. Record the trust-store source or a fingerprinted authorized snapshot and whether extra intermediates can be fetched or cached. A server-side capture alone cannot tell you what an application trusted.
2. **Identify the actual candidates.** Record SHA-256 fingerprints, subject and issuer, serial, SKI/AKI where present, Basic Constraints, and Key Usage for the leaf and intermediate certificates. SKI identifies a subject key; AKI helps identify the issuer key. Use them as path-building clues, then confirm linkage with signature checking. Name equality is common in rollovers and unsuitable as a sole join key.
3. **Keep the trust anchor and intermediate inputs distinct.** In an offline OpenSSL 3.x replay, use the known trust anchor file with `-CAfile`, the presented candidate intermediates with `-untrusted`, and disable default lookup locations when you need a controlled reproduction. `-show_chain` reports the built chain on success. The lab includes `-x509_strict`, `-purpose sslserver` and `-verify_hostname`. Compare with the original client's actual behavior if it builds paths or enforces policy differently.
4. **Triage the failure that was evidenced.** Missing issuer material, a prohibited intermediate, a verifier's local depth cap and a service name mismatch call for different fixes. If an unapproved intermediate appears in a validated path, correlate with CA issuance records, approval history and the deployed trust policies. Key compromise requires independent evidence. Preserve the observed chain before coordinating certificate replacement, revocation, or trust changes with the PKI and service owners. Avoid adding a trust anchor merely to eliminate a validation error.

[Name Constraints]({{ '/wiki/certificate-name-constraints-evidence/' | relative_url }}) complements this chapter by restricting which identities a CA can certify on a path. Passing Basic Constraints and Key Usage alone does not establish that a name, purpose, time, or revocation policy passes.

## Run the offline lab

Use Python 3.9+ and an OpenSSL 3.x CLI on an environment you own or are authorized to use. The script needs no network, installed trust changes, or existing certificates. It creates fresh EC keys and short-lived lab certificates in a temporary directory, runs verification against that lab root, and removes the temporary files on exit.

[Download the Python lab]({{ '/assets/labs/x509-path-length-evidence.py' | relative_url }}).

```bash
openssl version
python3 x509-path-length-evidence.py
```

Expect eight `PASS` lines and `8 synthetic checks passed.` The cases include direct issuance, excessive delegation, self-issued rollover, allowed depth one, local depth rejection, missing issuer, missing signing usage, and hostname mismatch. Verified with OpenSSL 3.5.10 and generated certificates only. A browser, enterprise trust store or live TLS endpoint was outside the execution test.

If certificate generation fails, check that the `openssl` on PATH is OpenSSL 3.x and that your temporary directory is writable. Check wall-clock accuracy if validity errors appear. If a verification case fails, keep the exact diagnostic and compare the installed version and policy with the lab. Error wording may differ between versions. A `PASS` for a negative case means the intended rejection occurred.

## Check your understanding

1. **Does `pathlen:0` prohibit a server leaf directly under the issuing CA?** The leaf is the verification target. It does not consume an intermediate CA position.
2. **Two CA certificates have the same subject. What establishes a rollover relationship?** Check subject and issuer in the rollover certificate, distinguish its new key from the prior key, verify that the prior key signed it and confirm the anchored path.
3. **Why can the lab rollover pass the signed constraint and fail `-verify_depth 1`?** The self-issued intermediate does not consume the RFC path-length count, while the OpenSSL CLI applies its own cap to the number of intermediate certificates.
4. **A leaf fails with `hostname mismatch` after a normal-length chain was presented. What should you check first?** Compare the requested service identifier with the leaf SAN and check the name actually used by the verifier.

Finish when you can trace the selected path, count the relevant CA certificates, reproduce all eight outcomes, and describe which evidence distinguishes an issuer gap, a delegation constraint, and a local policy failure.

## Official references

Reviewed 2026-12-14. References cover the May 2008 PKIX profile and the OpenSSL 3.5 documentation used for the December 2026 lab run.

- Key Usage, Basic Constraints and the path validation algorithm. [RFC 5280 §4.2.1.3](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.2.1.3) · [§4.2.1.9](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.2.1.9) · [§6](https://www.rfc-editor.org/rfc/rfc5280.html#section-6)
- Trust inputs, local depth, strict mode and purpose. [OpenSSL 3.5 verification options](https://docs.openssl.org/3.5/man1/openssl-verification-options/)
- Chain display and extension configuration. [OpenSSL 3.5 verify](https://docs.openssl.org/3.5/man1/openssl-verify/) · [X.509 extension configuration](https://docs.openssl.org/3.5/man5/x509v3_config/)
