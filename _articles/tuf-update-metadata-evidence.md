---
title: "TUF Update Evidence · Verify Freshness and Repository Consistency"
description: "Follow root, timestamp, snapshot, and targets metadata. Distinguish expired metadata, a version decrease and a mismatched download in thirteen fictional cases."
category: blue-team
tags: [Software Supply Chain, TUF, Digital Signatures, Integrity, Blue Team, DFIR]
level: Beginner
updated: "2026-12-13"
translation_url: /ko/wiki/tuf-update-metadata-evidence/
---

A software update can have a valid signature and still fail policy because a client has already trusted a newer version, the metadata expired, or the downloaded file belongs to a different repository view. **The Update Framework (TUF)** defines how an updater builds and checks that view before accepting a release.

[Previous · APT repository integrity]({{ '/wiki/apt-repository-integrity/' | relative_url }}) · [Next · Artifact provenance and release decisions]({{ '/wiki/artifact-provenance-evidence/' | relative_url }})

## 1. Read the four roles

TUF **metadata** is signed information about who is trusted, which versions belong together, and which byte sequences a client may install. A **role** has designated signing keys and a **threshold**, the minimum number of distinct authorised keys whose signatures must verify. Metadata roles and software versions use different number sequences. An earlier valid signature does not by itself show that the client should accept the metadata now.

| Role | What it describes | Evidence to retain |
| --- | --- | --- |
| Root | Authorised keys and signing thresholds for the top-level roles | The locally trusted root version and configured repository trust, plus key or root rotation records |
| Timestamp | The expected snapshot metadata version and its optional digest and length | Its own version and expiry, the embedded snapshot reference and the client's previously trusted timestamp |
| Snapshot | A consistent set of targets and delegated targets metadata versions | Snapshot version and expiry, plus metadata references with their digests and lengths where present |
| Targets | Expected artifact paths, lengths and hashes, and delegations where configured | Selected target path and role, expected target digest and the exact bytes checked |

<figure>
  <img src="{{ '/assets/diagrams/tuf-update-metadata-en.svg' | relative_url }}" alt="A client uses trusted root keys to check the roles, follows the fresh timestamp to the expected snapshot and targets metadata, then compares the artifact length and hashes.">
  <figcaption>Follow the signed metadata references and compare them with the files the updater actually received. <a href="{{ '/assets/diagrams/tuf-update-metadata-en.svg' | relative_url }}">Open the full-size diagram</a>.</figcaption>
</figure>

## 2. Follow a normal update

Consider a fictional client with trusted timestamp version 41 pointing to snapshot version 18. The snapshot it trusted earlier lists targets metadata version 9. At the start of the next update cycle, the client records UTC 00:00 on 13 December 2026 as the **fixed update start time** used for expiry decisions within that cycle.

1. It starts from a known trusted root. If it updates root, it validates the next sequential root and the signatures required by both the previous and candidate root metadata. A root copy supplied by a mirror cannot establish its own initial trust.
2. It verifies timestamp 42 against the trusted timestamp role keys, checks the previous trusted versions, and confirms timestamp 42 expires after the cycle's start. Timestamp 42 points to snapshot 19. When a snapshot digest is included, the client compares it with the downloaded snapshot bytes.
3. It checks the snapshot's required signatures, expected version and expiry, and compares references to previously trusted targets metadata. Here snapshot 19 lists targets version 10. The client checks targets metadata against that reference and the appropriate authorised keys, delegation rules and expiry.
4. It selects a permitted target path and verifies the artifact's exact size and expected hashes. Passing the metadata checks alone does not show that the updater downloaded, verified or installed the target. Deployment and runtime evidence can be collected separately.

A metadata version match is an explicit protocol condition. Timestamp or snapshot references to other metadata can omit digests and lengths. In that case follow the version and signature rules and configured download limits. The final target descriptor supplies length and hashes. A digest over re-serialised JSON can differ from a digest over the actual file, even if parsed field values match.

## 3. Distinguish three failures

| Observation | What the updater is protecting against | Other plausible explanations to check |
| --- | --- | --- |
| Candidate timestamp 40 when the client already trusts 41 | Rollback to older metadata, even when its signatures verify | A stale mirror, delayed publication or a client pointing at another repository |
| A new timestamp expires at or before the fixed update start time | An expired view that would otherwise prevent the client learning about newer releases | Clock error, failed metadata renewal, repository outage or a cache continuing to serve old bytes |
| Timestamp 42 names snapshot 19 but the received file has different bytes or the wrong version | Mixing incompatible pieces of repository state | A partially completed release, mirror lag, stale caching or conditional retrieval of an older object |
| Candidate timestamp version equals the trusted timestamp version | TUF treats the equal-version check as a normal end to this refresh attempt after the signature check | Check rollout timing and whether the client ever fetched a newer version if it persists. Equality by itself does not show an attack. |

An untrusted source or intermediary can present stale material or a mixture of files. A well-operated publisher can also leave a mirror briefly out of sync. Use **potential rollback**, **expiry failure** or **inconsistent metadata** as evidence descriptions. Attributing an incident requires comparing publisher records, repository views and client observations.

## 4. Collect, detect and respond

1. **Capture the trust context.** Record the app and updater version, repository/base URL, client or cohort, locally trusted root version and the trusted timestamp and snapshot references relevant to the attempt. Preserve the client error stage, operation ID, update start time and estimated clock offset. Use authorised local collection and record which files were present before any retry or repair.
2. **Capture the served view.** Preserve the relevant received metadata bytes and cryptographic hashes under your evidence policy. Correlate observation times with release publication, CDN or mirror deployment and cache records, where available. Record the requested resource and upstream identity with any transport evidence. TLS helps protect the transport and does not substitute for the signed metadata chain.
3. **Compare like for like.** Follow expected versions and hashes across the timestamp and snapshot from the same refresh, including delegated metadata where used. An HTTP 200 only shows a successful HTTP response. When a checkout, registry or artifact pin is involved, compare the authorised target descriptor with the exact file that the updater downloaded.
4. **Respond to verified discrepancies.** Prioritise persistent exceptions for one mirror or customer cohort beyond the expected propagation time, repeated expiry failures outside scheduled renewal, and signature failures. Check trusted time and publisher status first. If investigation supports unauthorised repository or key changes, coordinate an approved pause, root/key recovery if necessary, and a publisher-led release validation. Preserve failing metadata and trusted state. Clearing trusted version state or disabling expiry checks can remove the very controls under investigation.

TUF validates trust and consistency of update material under its configured policy. A separately verified artifact attestation can add build-context evidence. Neither mechanism proves that the software is bug-free or that an installation ran successfully.

## 5. Offline defensive validation

Run the [Python lab file]({{ '/assets/labs/review-tuf-metadata.py' | relative_url }}){: download="review-tuf-metadata.py" } in a sandbox you control. It requires Python 3.10+ and only the standard library. It models a subset of timestamp and snapshot processing with fictional in-memory records and a fixed UTC clock. SHA-256 uses the actual fixture bytes. The signature results are inputs, not cryptographic checks. The lab opens no network connections and is not a TUF verifier. Root updates, full metadata schema, delegated roles and target installation are outside the exercise.

```bash
python3 review-tuf-metadata.py
```

The cloud run used Python 3.12.16 and produced `13/13 fictional cases matched.` Compare the valid chain, equal timestamp version, backward snapshot reference, expiration at the start boundary and digest mismatch even though the only byte difference is a space. For a negative control, change the initial `stamp = Timestamp(...)` fixture's `snapshot_sha256` value to `"0" * 64` without changing the expected results. The matching chain should fail and the program should exit 1. Restore the original for all thirteen passes. If real results differ from a manual check, confirm the update start time, stored trusted versions, role, and exact downloaded bytes before changing policy.

## 6. Check your understanding

1. **A valid signature accompanies a lower timestamp version. Is that enough to accept the update?** The signature establishes signing authority after verification. The timestamp must still satisfy rollback and freshness checks against the client's trust state.
2. **Why can two files with the same parsed snapshot values produce a hash mismatch?** The expected digest binds the file bytes. Whitespace or other representation changes can alter those bytes.
3. **A timestamp with the same version ends the refresh. Did the client report a rollback?** The equal-version path is normal. Check the trusted state and whether newer metadata has been published if the state persists.
4. **Timestamp and snapshot both pass. Can you say the release was installed?** The selected targets metadata and target bytes need verification. Installation and execution need independent evidence.

**Completion criterion.** Pass all thirteen fixtures, reproduce the deliberate digest failure and explain how to distinguish a stale response, a clock issue and a mixed repository view.

## Official references

Reviewed 2026-12-13 against TUF specification v1.0.33 and the maintainer documentation available on that date. Real TUF client behaviour was reviewed from the specification. Execution covered only the Python exercise and its fictional data.

- [TUF specification v1.0.33 · Roles and metadata](https://theupdateframework.github.io/specification/v1.0.33/)
- [TUF specification v1.0.33 · Client update workflow](https://theupdateframework.github.io/specification/v1.0.33/#detailed-client-workflow)
- [The Update Framework · Metadata concepts](https://theupdateframework.io/docs/metadata/)
- [The Update Framework · Security model](https://theupdateframework.io/docs/security/)
