---
title: "RFC 3161 Timestamps · Verify When Evidence Existed"
description: "Verify a timestamp against the original bytes and request, test the TSA trust chain, and decide what the signed time supports in an investigation."
category: blue-team
tags: [Cryptography, PKI, OpenSSL, Code Signing, Software Supply Chain, DFIR]
level: Beginner
updated: "2026-12-05"
translation_url: /ko/wiki/rfc3161-timestamp-evidence/
---

**Learning path:** [Certificate validation]({{ '/wiki/certificate-validation/' | relative_url }}) → RFC 3161 timestamp evidence → [Windows Authenticode policy evidence]({{ '/wiki/windows-authenticode-evidence/' | relative_url }}). For release authorization and build identity, continue with [build provenance]({{ '/wiki/artifact-provenance-evidence/' | relative_url }}).

A release manifest has a filesystem modification time of 12:10 UTC. A time-stamping authority says it stamped the manifest's digest at 12:04 UTC. Which time can an analyst use, and for what? A file timestamp comes from local metadata and can change during a copy or restore. An RFC 3161 token binds a digest to a time asserted and signed by a **time-stamping authority (TSA)**. Once the verifier establishes that the digest matches, the TSA was trustworthy for that purpose, and its time and policy are acceptable, the token supports that the corresponding data existed by the asserted time, within the applicable time accuracy. The artifact may be older.

## The request, the response and the trust decision

1. **Hash the intended bytes.** A **message imprint** holds a hash algorithm identifier and the resulting digest. The bytes can be a manifest, a log export, or the signature value specified by a signed-artifact format. For a direct file timestamp, hash the exact bytes. Encoding, line endings and archive repackaging all matter.
2. **Send a request.** The requester can ask for a TSA policy by **OID** (a numeric identifier) and include a **nonce** (a fresh random number). The service receives the imprint. Its protocol input needn't contain the file, but the digest of a publicly guessable file is still potentially correlatable.
3. **Read the response.** The response has a status and, for a successfully issued timestamp, a token. The token is a CMS signed object containing **TSTInfo**, including the imprint, policy OID, token serial number, generation time (`genTime`) and the same nonce when requested. Accuracy may be reported. If the optional accuracy field is missing, consult the TSA policy. The TSA's certificate uses the critical `timeStamping` extended key usage (EKU).
4. **Verify before interpreting.** Check the status, token signature, signer certificate and chain against an independently approved trust anchor, the imprint against your evidence, and the policy against your use case. When retaining the original request, compare its nonce and the requested policy if present. A certificate supplied with a token supports chain building. Trust comes from the verifier's approved configuration.

<figure>
  <img src="{{ '/assets/diagrams/rfc3161-timestamp-en.svg' | relative_url }}" alt="The client hashes exact bytes and submits the imprint and a nonce. The TSA signs the imprint, time and policy. The verifier checks the file, request and independently trusted TSA chain.">
  <figcaption>Verification brings together the original evidence, the request and the trust configuration. The TSA signs its own statement about the imprint.</figcaption>
</figure>

| Item | What it establishes | What to check next |
|---|---|---|
| SHA-256 digest | Byte identity against an independently trusted reference digest | Where the reference came from and which bytes were hashed |
| Publisher signature | The signature verifies for the bytes under the publisher's key | Publisher identity, authorization and applicable signing policy |
| RFC 3161 token | A trusted TSA asserts a time for the exact imprint | TSA trust, timestamping purpose, accuracy and policy for this evidence |
| Nonce match | The token matches the nonce in the saved request | Exact bytes and required trust remain separate checks |
| File mtime or HTTP Date | Time recorded by a filesystem or HTTP endpoint | Clock, source, event semantics and independent records |

## From a normal release to an investigation

For a fictional release, at 12:04 UTC a TSA stamps the SHA-256 imprint of the exact release manifest. At 12:06 the release workflow approves that same manifest and publishes it. At 12:10 a mirror copies the file with a new mtime. As an analyst, verify the response against the manifest and any saved request. Then match the manifest's artifact hashes against the delivered payloads and match the release approval against the pipeline record. Record the token time and approval time separately. The token's `genTime` describes issuance, while the pipeline record establishes when that workflow approved the release.

| Observation | Plausible explanations | Collection and response |
|---|---|---|
| Imprint mismatch | Repacked archive, changed line endings, wrong file, or altered evidence | Preserve both byte streams and their hashes. Recover the authoritative release manifest and restrict promotion until reconciled. |
| Nonce mismatch with identical imprint | Wrong request-response pair, archived receipt for the same digest, or response replay | Keep both DER files. Compare the approved client's transaction time and request identifier with the TSA or pipeline audit trail. |
| Trusted chain fails | Missing intermediate, wrong root, purpose or time problem | Keep the signer chain, trust policy/version, validation time and verifier diagnostics. Compare against the approved TSA configuration before retrying. |
| Signature verifies but issuance is anomalous | Unexpected TSA policy, clock problem, or signing key compromise | Compare TSA identity and policy with the allowlist and check clock health and issuer incident notices. Escalate and hold time-dependent approval when the TSA assertion is in doubt. |

Start with original bytes, their collection time and source, the timestamp response as received, any saved request, and the exact verifier/version and policy. For incidents, also preserve the signer/intermediate certificates, approved root identifier, applicable revocation material where available, and release-job or evidence custody records. A correlation rule should group by artifact digest, TSA signer fingerprint and policy OID and compare `genTime` to an independently timestamped release window with explicit clock tolerance. An unknown fingerprint or missing data is a reason to review the evidence. Investigate planned TSA rollover, missing certificates, and collection gaps alongside misuse. Restrict access to originals, since the underlying records can contain sensitive metadata.

For older signatures, keep the timestamp validation result separate from the publisher signature validation and the product's historical policy decision. A token cannot repair a bad publisher signature or retroactively supply missing revocation evidence. A timestamp alone does not identify the requester, certify that a build was approved, or show the exact time a file was created. Legacy Authenticode countersignatures and RFC 3161 tokens are different formats. For example, Microsoft's SignTool distinguishes `/t` and `/tr`. This lab covers detached RFC 3161 responses. Use the platform verifier and its policy for an embedded signature.

## Offline lab · test the same response against different evidence

Use a disposable directory on a system you own or are authorized to use. Download [timestamp-lab.sh]({{ '/assets/labs/rfc3161-timestamp-evidence/timestamp-lab.sh' | relative_url }}){: download="timestamp-lab.sh"}. The lab requires a POSIX shell, `mktemp` and OpenSSL 3.x with the `ts` command. It creates short-lived local RSA keys and certificates in a fresh subdirectory, generates two requests for the same training text, and issues a single response. It uses the system clock, a documentation OID and a private lab trust root. It makes no network requests and adds nothing to the system trust store.

```sh
sh timestamp-lab.sh
```

| Control | Expected verdict | Reason |
|---|---|---|
| `original-request` | VERIFIED | The response matches the original request, including the nonce |
| `original-bytes` | VERIFIED | The exact file hashes to the signed imprint |
| `modified-bytes` | REJECTED | The different text produces a different imprint |
| `mismatched-nonce` | REJECTED | A fresh request for identical bytes has a different nonce |
| `unrelated-root` | REJECTED | The TSA does not chain to that root |

In the printed lab directory, open `response.txt`. Find the imprint algorithm, nonce, token serial number, policy and issuance time. Read the three rejection logs and map each error to the control that produced it. Compare `openssl ts -query -in original.tsq -text` and `openssl ts -query -in another.tsq -text`. Their imprints should match and their nonces should differ. `openssl ts -reply -in response.tsr -text` decodes the response. Its `Granted` status is issuance evidence, while `ts -verify` checks validity. The `-data` path checks bytes and `-queryfile` checks request context. OpenSSL treats those inputs as mutually exclusive, so run both when you possess both kinds of evidence.

If generation fails, read `issue.log` and the certificate logs, check the OpenSSL version and inspect `openssl x509 -in tsa.pem -noout -text` for the critical timestamping EKU. If the positive chain check fails, verify the clock, the two-day lab certificate window and root selection. Work from a new directory if the certificates expired. Cleanup consists of removing the generated training directory after recording your results. Never import its CA or reuse its private keys.

**Validation record:** The five controls ran in a cloud Linux shell with OpenSSL 3.5.9. The lab uses genuine local cryptographic operations and synthetic training bytes. Public TSA issuance, Windows Authenticode verification, and historical revocation were reviewed as concepts or product documentation and were outside the executed lab.

## Knowledge check and completion criteria

1. **The original bytes verify, but another request for those bytes fails. Why?** The imprint matches both requests, but the response carries the original nonce. The two results make distinct evidence claims.
2. **Can the 12:04 token establish the publisher's 12:06 approval?** The TSA attests to the imprint at its issuance time. The approval requires a separate authorized pipeline record.
3. **What if the TSA's accuracy field is absent?** Consult the identified TSA policy and supporting clock evidence before asserting a time tolerance. If unavailable, record the uncertainty.

Finish when you can explain all five control results, write down what `genTime` establishes with the appropriate trust and clock assumptions, and name one independent record for publisher authorization or incident timeline corroboration.

## Primary references

Reviewed December 5, 2026. The protocol applies to version 1 of TSP, with the later signer-certificate identifier update. The OpenSSL commands refer to the 3.5 branch, and the Windows distinction refers to the documented Windows SDK SignTool interface.

- TSP request and response, nonce, TSA signing-certificate EKU and trust considerations. [RFC 3161 (August 2001)](https://www.rfc-editor.org/rfc/rfc3161.html)
- Updated signer-certificate identifier supporting hashes other than SHA-1, distinct from the message imprint algorithm. [RFC 5816 (March 2010)](https://www.rfc-editor.org/rfc/rfc5816.html)
- Local request, response inspection, and verification options. [OpenSSL 3.5 openssl-ts](https://docs.openssl.org/3.5/man1/openssl-ts/)
- Product distinction between Authenticode timestamp and RFC 3161 timestamp server options. [Microsoft Windows SDK SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool)
