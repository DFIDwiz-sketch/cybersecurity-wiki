---
title: "ACME Order Evidence · From Domain Validation to Issuance"
description: "Read ACME order, authorization, challenge and listener evidence separately, then verify eleven offline cases."
category: network
tags: [ACME, PKI, Certificates, TLS, DNS, Blue Team]
level: Intermediate
updated: "2026-12-12"
translation_url: /ko/wiki/acme-order-validation-evidence/
---

**Learning path** · [Public-key cryptography]({{ '/wiki/public-key-cryptography/' | relative_url }}) → ACME orders → [CAA issuance policy]({{ '/wiki/dns-caa-issuance-evidence/' | relative_url }}) and [certificate renewal and deployment]({{ '/wiki/certificate-renewal-evidence/' | relative_url }}).

A certificate automation job says that domain validation succeeded, and users still see an expiring certificate. Decide which step the job observed before retrying. Domain authorization, issuance and the certificate presented by a client-facing listener have different evidence.

## 1. Who does what?

**ACME** automates requests to a **certificate authority (CA)**. The ACME client uses an account key to authenticate its protocol requests. The certificate key is the one whose public key goes into the **certificate signing request (CSR)** and eventual certificate. Track these keys separately using permitted identifiers or public-key fingerprints. Private keys and external account binding secrets belong in the existing secrets workflow.

| Object | Meaning | What to collect |
| --- | --- | --- |
| Account | Identity recognized by one ACME service | CA directory or environment, account reference, job identity |
| Order | Requested identifiers and overall issuance state | Order reference, exact DNS names, state, timestamps and any problem object |
| Authorization | An account's authorization for one identifier | Authorization reference, identifier, wildcard flag, validity and expiry |
| Challenge | One method the CA can use to validate an identifier | Type, state, problem type and relevant observations. Avoid collecting token values by default |
| Issued leaf and listener leaf | CA-issued end-entity certificate and the one presented on a fresh connection | Public certificate fingerprints, SANs, expiry, listener region or node, SNI, address and capture time |

A DNS name in an ACME order is an **identifier**. Use a wildcard flag and the order's full identifier set when correlating it with the authorization objects. A wildcard authorization can show the base name plus a separate wildcard flag. A valid authorization can also be reused by the CA, so a new order may not produce a new external validation request.

## 2. Follow a routine renewal

1. The client creates a fictional order for `app.example` and `api.example`. The CA returns authorization references. One authorization is already valid. The order remains pending while the other needs attention.
2. The client arranges the approved validation response for the remaining name. The CA checks the challenge endpoint, and the challenge and authorization become valid. When every required authorization is valid, the order becomes **ready**.
3. The client submits the signed CSR to finalize. The CSR must request the same identifiers as the order. **Processing** indicates issuance work is underway. **Valid** indicates issuance. Collect the certificate reference and retrieved leaf from the order.
4. Automation deploys the certificate and reloads the affected service as needed. Check a fresh full TLS handshake with the intended SNI and client-facing route. A fingerprint match establishes which leaf that listener served. Chain validation, service identity and other listeners still require their own checks.

<figure>
  <img src="{{ '/assets/diagrams/acme-order-evidence-en.svg' | relative_url }}" width="344" height="326" alt="Order identifiers link to authorizations. The order is ready when all required authorizations are valid. Finalize with a CSR and observe issuance, then check a client-facing TLS listener separately.">
  <figcaption>Domain authorization, certificate issuance and deployment leave different records. <a href="{{ '/assets/diagrams/acme-order-evidence-en.svg' | relative_url }}">Open the full-size diagram</a>.</figcaption>
</figure>

## 3. Read challenge evidence at the right location

| Method for DNS names | CA validation surface | Common evidence gap |
| --- | --- | --- |
| `http-01` | HTTP starting on port 80 at the ACME challenge path, comparing the response with the expected account-bound value | An internal health check or HTTP 200 can succeed while public edges, response bodies or redirects differ |
| `dns-01` | TXT at the challenge name under `_acme-challenge`, containing a digest derived from the challenge and account key. This method supports wildcard DNS validation | A DNS provider API success or one resolver's answer does not show what all relevant authorities and the CA observed |
| `tls-alpn-01` | TCP 443 with the requested SNI and ALPN `acme-tls/1`, inspecting a challenge certificate with the expected identifier and extension | A normal HTTPS probe can land on a different TLS path and see only the service certificate |

For HTTP, correlate the expected hostname, path, response status, response-match result and validation window across the responsible edge routes. For DNS, confirm authoritative delegation and TXT visibility for the relevant name and timestamps. If multiple authorized orders run at once, a TXT RRset can contain multiple values. Preserve comparisons and change identifiers, and review old values only with the DNS and issuance owners. Apply the CA's documented redirect, validation and retry behavior. Let's Encrypt documents checks from multiple vantage points, and its staging and production accounts are separate. Historical `tls-sni-01` examples describe a retired method at Let's Encrypt. The standardized TLS challenge discussed here is `tls-alpn-01`. IP identifier validation has a separate extension and lies outside this chapter.

## 4. Triage a failure or unexpected issuance

1. **Start with the resource and exact problem.** Record the directory, account, order and authorization references, UTC interval, name set, validation method, and problem `type`, `detail` and any per-identifier subproblems. Redact secrets and sensitive values from shared copies. A DNS problem attached to the challenge points to validation evidence. A finalization `badCSR` calls for checking the CSR and order. A `caa` problem calls for reviewing the effective issuance policy. CAA is separate from the result of a domain challenge.
2. **Identify the responsible control plane.** Compare an unexpected order with automation, DNS change audit, edge deployments and account usage. Excessive DNS API permissions or unauthorized control of a validation surface can expand issuance risk. Restrict those permissions to the approved unit and monitor changes. Where the CA supports it, CAA can bind issuance to a specific account or validation method. Verify the CA policy and authorized dependencies before any production change.
3. **Corroborate and contain if authorized.** Preserve the public certificate and check Certificate Transparency when public issuance is relevant. A CT entry corroborates public logging of a certificate or precertificate. It does not explain which account requested it or which listener served it. For confirmed unauthorized issuance, coordinate with the CA, DNS and application owners on revocation, scoped credential rotation and restoration. For a valid order with an old listener leaf, check deployment and reload along the intended routes before opening another order. A CDN edge and the origin can deliberately use different certificates.

## 5. Approved offline exercise

Save the [Python exercise]({{ '/assets/labs/acme-order-evidence-lab.py' | relative_url }}){: download="acme-order-evidence-lab.py" } and run it with Python 3.10+ on a system you own or have permission to use. The script compares embedded fictional observations. It makes no network requests, creates no certificate orders and uses no credentials.

```bash
python3 acme-order-evidence-lab.py
```

| Cases | Expected interpretation |
| --- | --- |
| Two identifiers, DNS problem and rejected HTTP content | Pending authorization, challenge DNS error and challenge unauthorized, respectively |
| Ready, rejected CSR, CAA refusal and processing | Review finalization, check the CSR, review CA policy, or wait for an issuance result |
| Valid with an incomplete export or without a fresh probe | Collect the issued leaf evidence or observe the listener |
| Old edge leaf and matching edge leaf | Compare the two fingerprints; they differ in the first case and match in the second |

On 2026-12-12 this ran on Python 3.12.16 and matched **11/11 synthetic cases**. The script's `problem_stage`, short problem labels and leaf nicknames are normalized training values. An ACME log may use a full problem URI and separate records. A valid order without a certificate reference in this lab represents incomplete evidence in the export. The lab does not implement a CA, inspect real DNS or validate a live certificate chain. Provider behavior was reviewed against official documentation.

If the script reports a mismatch, check the phase, whether a probe was fresh and which leaf belongs to which source. For an additional negative control, change only `served_leaf` from `leaf-new` to `leaf-old` in `edge-matches`. Keep the expected result unchanged. It should report a differing leaf and exit with status 1.

## 6. Check your reasoning

1. **One of two authorizations is valid. Can you conclude that the order is ready?** Check the second authorization and the order status. All required authorizations must be valid for readiness.
2. **No validation request appears in the edge logs. Did the CA fail to validate?** Check authorization reuse, validation method and coverage. A fresh HTTP request may be unnecessary when authorization already exists.
3. **An order is valid and the leaf is available, but a user sees the old certificate. Where do you investigate?** Compare the retrieved leaf with a fresh handshake on the same SNI and route. Check the intended deployment, reload and individual listeners.
4. **Does CT identify the ACME account?** Use CT as evidence of public logging and consult CA/account and issuance records for authorization history.

**Completion criteria.** Reproduce 11 outcomes. Explain readiness, issuance and deployment as separate evidence, name the source required for each, and document one unresolved question when only an HTTP 200 or a TXT record is available.

## Official references

Reviewed 2026-12-12. RFC 8555 dates to March 2019, RFC 8657 to November 2019, and RFCs 8737 and 8738 to February 2020. The Let's Encrypt challenge and staging pages were updated in February and April 2026, respectively. Product-specific details apply to the documented service.

- [RFC 8555 · ACME objects, issuance and validation](https://www.rfc-editor.org/rfc/rfc8555.html)
- [RFC 8737 · TLS-ALPN-01](https://www.rfc-editor.org/rfc/rfc8737.html) · [RFC 8738 · IP identifier validation](https://www.rfc-editor.org/rfc/rfc8738.html) · [RFC 8657 · ACME account and method binding in CAA](https://www.rfc-editor.org/rfc/rfc8657.html)
- [Let's Encrypt challenge types](https://letsencrypt.org/docs/challenge-types/) · [CAA guidance](https://letsencrypt.org/docs/caa/) · [Staging environment](https://letsencrypt.org/docs/staging-environment/)
