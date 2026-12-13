---
title: "X.509 Name Constraints · Trace the Namespace a CA May Certify"
description: "Separate certificate path scope from TLS hostname matching, reproduce seven OpenSSL outcomes offline and collect the right chain evidence."
category: network
tags: [Cryptography, PKI, Certificates, TLS, OpenSSL, Blue Team, DFIR]
level: Beginner
updated: "2026-12-04"
translation_url: /ko/wiki/certificate-name-constraints-evidence/
---

A new intermediate CA signs a certificate for a service. The DNS name appears in the certificate, and the signature verifies. The client still rejects the connection. A parent CA can narrow the names that certificates below it may represent. A client has to validate that scope as part of the certification path, then determine whether the service identity matches the name it intended to reach.

## 1. Three independent checks

A **trust anchor** is a trusted CA key and associated information configured on the verifier. An **intermediate CA** provides a link between it and a **leaf** certificate, which represents a service in this chapter. **Subject Alternative Name** (SAN) carries typed identities, such as DNS names or IP addresses. **Name Constraints** is a critical X.509 extension in a CA certificate. It restricts the specified types of names in certificates below that CA on the validated path.

| Check | It answers | It does not establish |
|---|---|---|
| Basic Constraints and key usage | Can this certificate act as a CA and sign certificates? Is path depth within policy? | Which DNS names that CA can certify on this path |
| Name Constraints | Are the names below this CA inside permitted subtrees and outside excluded ones? | Whether one of those names is the service the client requested |
| TLS reference identity | Does the client's intended identity match the certificate's relevant typed SAN? | Whether the chain is trusted, in scope or valid at verification time |

RFC 5280 applies the extension by name form. A DNS constraint does not impose rules on an IP address or URI SAN. A permitted subtree restricts names of its type when present. It does not require a SAN of that type to exist. The verifier intersects multiple permitted constraints for a name form and accumulates excluded constraints along the path. An excluded match is rejected even when a permitted subtree includes it. The RFC makes an exception for self-issued certificates except the final certificate in a path. For TLS service identity, RFC 9525 directs clients to typed identifiers and excludes the Common Name. The OpenSSL CLI's documented hostname option can consider the Common Name. Every leaf in the lab has a DNS SAN and a Common Name that is just a lab label.

## 2. Read a normal path and its alternatives

![A trusted root supports a constrained intermediate. Its permitted subtree includes apps.example, with blocked.apps.example excluded. The verifier checks the full path and then compares the client reference name to the leaf's SAN.]({{ '/assets/diagrams/certificate-name-constraints-evidence.svg' | relative_url }})

*The suffix match compares DNS labels. Permission for apps.example includes that name and names with labels to its left under RFC 5280.*

Suppose a locally trusted root signs an intermediate and the intermediate declares `permitted DNS: apps.example` and `excluded DNS: blocked.apps.example`. A TLS leaf whose only DNS SAN is `api.apps.example` is in scope. A client using that reference name can pass the identity check as well. A DNS SAN `api.blocked.apps.example` is within the permitted subtree yet excluded by the narrower rule. The exact `blocked.apps.example` name is also excluded. `api.other.example` is outside the permitted subtree even if the client intended to connect to that name. A leaf containing both `api.apps.example` and `api.other.example` can fail path validation even for requests to the permitted name.

Compare the client and issuer responsibilities. The extension supplies a **verifier-side** safeguard. A CA tool can produce a signed certificate whose names the path validator later rejects. An issuer still needs an enrollment policy that authorizes every requested name. An overly broad policy, a replacement intermediate with different constraints, or a client using an unexpected path can change the security outcome. A constrained path protects only the paths and validators that actually enforce the constraint.

## 3. Collect the effective path and investigate

1. **Preserve client context.** Record the time, URL or application reference identity, server address and SNI if applicable, application and library versions, trust configuration and the reported error. Save the public certificates supplied by the server and the chain actually selected by the verifier when available. The sent chain can differ from the validated path because the client may provide a trust anchor locally or have other issuers available. Record fingerprints and policy settings. Do not collect private keys.
2. **Check the correct boundary.** Inspect the SANs on relevant certificates, the constraints on each applicable intermediate, issuer signatures and the effective trust anchor. Compare the DNS labels rather than doing a substring check. Treat valid time, purpose, revocation and service-identity matching as separate questions. In OpenSSL 3.5, `permitted subtree violation`, `excluded subtree violation` and `hostname mismatch` identify different classes of checks. Other clients may expose only a generic failure. A path validation failure cannot show that a successful request reached the service.
3. **Compare with normal change.** A new SAN, a missing or changed intermediate during deployment, and differences in application trust configuration can all explain conflicting reports. For suspected unauthorized issuance correlate certificate fingerprints and SANs with approved issuance logs, change tickets and deployed inventory. If you verify out-of-policy deployment, coordinate replacement using the approved path and confirm behavior from affected clients. If key compromise or uncontrolled issuance is suspected, preserve evidence and use certificate incident and revocation procedures. Do not treat a generic TLS error or a failed lab comparison as proof of interception. See [certificate validation]({{ '/wiki/certificate-validation/' | relative_url }}) and [certificate revocation evidence]({{ '/wiki/certificate-revocation-evidence/' | relative_url }}).

## 4. Authorized offline lab

Download <a href="{{ '/assets/labs/certificate-name-constraints-evidence/name-constraints-lab.py' | relative_url }}" download>name-constraints-lab.py</a>. Use Python 3.9 or later and an OpenSSL 3.x executable. The script generates a disposable root, intermediate and leaves using reserved `.example` DNS names. It signs all test objects within a private temporary directory so the verifier has both positive and negative controls. It uses an explicit lab root and intermediate, does not modify an operating system trust store and makes no connections. Keys are removed when the temporary directory is cleaned up. Run this only as an offline validation exercise, without existing CA material.

~~~sh
python3 name-constraints-lab.py
~~~

| Case | Expected | Reason |
|---|---|---|
| `allowed` | Accept | One in-scope SAN matches the reference identity. |
| `apex` | Accept | `apps.example` itself is permitted. |
| `excluded` | Excluded subtree violation | An excluded descendant is denied. |
| `outside` | Permitted subtree violation | The DNS SAN is outside the allowed subtree. |
| `mixed` | Permitted subtree violation | The extra SAN is out of scope even with a matching in-scope SAN. |
| `wrong-host` | Hostname mismatch | The only SAN is in scope but belongs to a different service name. |
| `excluded-apex` | Excluded subtree violation | The root of the excluded subtree is denied too. |

The exact script passed seven cases in Python 3.12 and OpenSSL 3.5.9. The same named error strings are asserted in the script, so a different result reports the failing command output or the verifier's output. If the executable is missing, confirm `openssl version`. A validation-time error can indicate an incorrect system clock. If certificate generation fails, check write access to the temporary directory and that the configured OpenSSL provider supports P-256. Path and hostname checks were executed offline. No live TLS handshake, browser trust store, enterprise CA enrollment or revocation service was tested.

## 5. Check your reasoning

1. **An excluded SAN and a permitted SAN coexist. Can the client use the permitted SAN?** Validation checks the names below the CA against the constraint. An excluded name can invalidate the path regardless of which name the client asked for.
2. **Does a DNS constraint restrict an IP SAN?** DNS and IP have distinct name forms. Determine the configured constraints and the verifier's identity rules for the relevant form.
3. **One application fails and another succeeds with the same leaf. Is the constraint ignored?** Establish each application's selected path, configured anchor, reference identity, verification time and implementation. Different results alone cannot prove which control differed.

**Completion criterion.** Predict all seven outcomes, explain the difference between `mixed` and `wrong-host`, and write a handoff listing the chain, requested identity and validation errors that would let a colleague repeat your investigation.

## Official references

Reviewed 2026-12-04. The PKIX extension is described by the May 2008 profile and the TLS service identity rules by the November 2023 specification. OpenSSL behavior was checked in the 3.5 documentation and tested with 3.5.9.

- [RFC 5280 §4.2.1.10](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.2.1.10) and [§6.1](https://www.rfc-editor.org/rfc/rfc5280.html#section-6.1) · name forms, permitted and excluded subtrees and validation state.
- [RFC 9525](https://www.rfc-editor.org/rfc/rfc9525.html) · TLS service identity and the use of typed identifiers.
- [OpenSSL 3.5 X.509 extension configuration](https://docs.openssl.org/3.5/man5/x509v3_config/), [verification options](https://docs.openssl.org/3.5/man1/openssl-verification-options/) and [validation errors](https://docs.openssl.org/3.5/man3/X509_STORE_CTX_get_error/) · syntax and implementation-visible evidence.

[X.509 path length and CA rollover]({{ '/wiki/x509-path-length-evidence/' | relative_url }}) compares direct issuance, subordinate CA delegation, and same-name key rollover.
