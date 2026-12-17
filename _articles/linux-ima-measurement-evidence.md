---
title: "Linux IMA Measurement · Read the Event Log, PCR and Appraisal Evidence"
description: "Separate Linux runtime measurements, local file appraisal and TPM-backed attestation with ten offline replay controls."
category: blue-team
tags: [Linux, IMA, TPM, File Integrity, Blue Team, DFIR]
level: Beginner
updated: "2026-12-17"
translation_url: /ko/wiki/linux-ima-measurement-evidence/
---

**Learning path** · [Filesystem read integrity with fs-verity]({{ '/wiki/linux-fs-verity-evidence/' | relative_url }}) → IMA measurement evidence → [Executable and runtime evidence]({{ '/wiki/linux-elf-runtime-evidence/' | relative_url }}).

An inventory agent's pathname appears in an integrity log. An analyst asks whether that file was approved, whether it executed, and whether the log has been changed. These questions require different evidence. Linux Integrity Measurement Architecture (IMA) supplies runtime information about objects selected by policy. Some deployments also use a Trusted Platform Module (TPM) to attest to the sequence of measurements.

## What the kernel does

A **hook** is a point where the kernel can evaluate an operation, such as a binary execution check or a file mapping. An IMA policy selects which hooks and objects to measure, appraise or audit. The three actions have independent matching rules. Which one applied depends on the installed kernel, boot configuration and effective policy at the time. A file can match a measurement rule without matching an appraisal rule.

| Evidence | What it tells you | What to verify separately |
| --- | --- | --- |
| IMA measurement entry | The kernel recorded a policy-selected measurement and template data | Whether an appraisal applied, whether access succeeded, and whether a process ran |
| IMA appraisal and related audit result | An applicable policy evaluated a file hash or signature, and may deny access when enforcing | The effective mode, trust material, exact object, and recorded operation result |
| IMA audit entry | A configured audit rule added measurement context to the audit stream | Audit rules, delivery and event completeness |
| fs-verity digest | A file identity for Merkle-tree-based read verification when fs-verity is enabled | Whether this object was measured by IMA or approved by release policy |
| TPM quote | Signed attestation data binds a digest of selected PCRs and the freshness challenge | Trust in the attestation key, device identity, log replay and the release baseline |

A measurement record contains a **PCR index**, a **template data digest**, a **template name**, and the **template data**. For example, the `ima-ng` template includes a digest and name. The `ima-sig` template includes a signature field in addition. Read the fields using the observed template and policy. The file-related digest can differ in meaning from an ordinary file hash, such as when the policy measures a verity digest. The template digest normally covers the encoded template data. Hashing the printed ASCII line or extending the file digest directly will generally give a different result.

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/linux-ima-measurement-evidence.en.svg' | relative_url }}" width="360" height="418" style="max-width:100%;height:auto" alt="The kernel policy selects measurements. The kernel logs template data and can extend a TPM PCR. A verifier checks a fresh signed quote, replays the recorded entries and evaluates their approval policy.">
  <figcaption>This flow shows measurement and remote verification. Local appraisal uses its own policy and evidence.</figcaption>
</figure>

## Follow a normal service start

1. The team deploys an approved inventory agent. On this fictional host, an applicable IMA rule measures the executable as it reaches the configured execution hook. If the kernel records a row, the file digest and name help identify the observed candidate. A complete process record provides the independent evidence of execution.
2. When a supported TPM is available, IMA can extend a selected **Platform Configuration Register** (PCR). A **bank** is the group of PCRs for one hash algorithm. PCR 10 is a common IMA default. Check the actual PCR and bank because policy and platform settings can differ. An ordinary SHA-256 extend takes the prior PCR bytes followed by the 32-byte event digest and hashes that concatenation. Order matters. A local list can exist without a TPM-backed quote.
3. An enrolled TPM signs a quote containing the verifier's fresh challenge, also called a nonce, and the digest of the selected PCR values. The verifier checks the signer, nonce and selection, then replays measurements with the correct bank, initial state, template encoding and event rules. It compares the reconstructed PCR state through the quote's selected digest. Live measurements can continue during collection. A valid matching prefix can explain extra records, which are outside that quote's evidence.
4. The verifier compares the measured file identity with independently trusted release evidence. Matching the quote establishes consistency for the covered state. A valid quote can include a measured file that violates the deployment's policy. A local enforcement decision is checked separately using appraisal configuration and operation evidence.

## Investigate mismatches and apparent gaps

| Finding | Plausible explanation | Evidence to obtain |
| --- | --- | --- |
| Unfamiliar digest and a valid replay | Approved upgrade, unexpected file, or incorrect reference | Signed release metadata, actual file and digest type, workload role, package and process records |
| No row for an expected file | Rule did not match, unchanged entries were deduplicated, or wrong boot, view or log scope | Effective policy and hook, boot ID, mount context, log origin and completeness |
| Only a prefix matches | New rows arrived after the quote's PCR state | Verified nonce, quote time and complete ordered prefix. Collect a fresher checkpoint to cover later rows |
| Replay fails | Missing data, wrong encoding or bank, PCR extend errors, mismatched boot or tampering | Raw log, policy, PCR selection, kernel errors, and attestation artifacts |

A changed binary can still be measured when a host only measures it. Conversely, a familiar digest can belong to a signed but outdated release that is no longer approved. Investigate unexpected measurements against a versioned baseline independent of the device under review. Unknown hashes and path strings can prioritize triage. To tie a row to activity, compare process and audit evidence and account for mount namespaces, aliases, and object replacement. A measurement list can include objects other than files. It is ordered evidence of recorded measurements, with policy-dependent deduplication, and is unsuitable as a per-access timeline by itself.

## Collect and respond

1. **Preserve the boot and policy context.** Record the source host, kernel and distro build, boot ID, collection time, effective IMA configuration and policy if readable. Confirm `securityfs`, permissions and the actual log files. Relevant paths include `/sys/kernel/security/integrity/ima/` and the compatibility path `/sys/kernel/security/ima/`. Names can carry a bank suffix. The binary log preserves the serialized bytes. Keep a copy for replay and the ASCII view for triage. Protect paths, signatures and buffer content according to the evidence scope.
2. **Keep the quote with its context.** Preserve the attestation key identity, challenge, signed quote, signature and PCR selection together with the measurement snapshot and collection times. Keep the verified checkpoint from the same boot or obtain the initial measurement sequence. Follow the deployment's collection model if it carries entries across `kexec` or stages them externally. Compare a fresh quote to the applicable sequence, and avoid treating a separately timed live PCR read as the state signed by the quote.
3. **Corroborate before escalation.** Investigate errors or unexpected entries with audit, kernel, package and process logs. Compare versions and the scope of appraisal enforcement. Stabilize collection if the documentable cause is a coverage or parsing problem. If independent evidence supports unauthorized change, preserve the affected host state and follow approved containment and recovery procedures. Verify the restored release, active policy and fresh measurements.

On an approved Linux host, a read-only first look is to check the mounted `securityfs` and list the actual IMA directory. These examples require util-linux `findmnt`, the relevant kernel features and sufficient access. The directory listing can fail when the installation uses the compatibility path, the filesystem is absent, or the caller lacks permissions. Use the actual source and preserve the binary evidence before drawing conclusions from the listing.

```bash
findmnt -t securityfs
ls -ld /sys/kernel/security/integrity/ima /sys/kernel/security/ima
```

## Offline exercise · replay ten controls

Download [the Python exercise]({{ '/assets/labs/linux-ima-measurement-evidence.py' | relative_url }}) and run it in an authorized environment with Python 3.10 or later. It uses invented event digests for one SHA-256 bank with an all-zero initial value and supplied checkpoint bytes. The checkpoints were independently calculated with OpenSSL. The exercise assumes a verified checkpoint except where the fixture explicitly marks it unverified. It neither parses real IMA records nor verifies TPM signatures. Real IMA violation records require documented special handling. The lab stops instead of replaying a zero violation marker as a regular digest.

```bash
python3 linux-ima-measurement-evidence.py
```

Predict the outcomes for a late row, a reordered log and a checkpoint with the wrong width. Confirm the final line is `10/10 matched`. After editing a fixture, compare the byte lengths, initial state, order, and expected quote boundary before investigating a mismatch. Python 3.12.16 and OpenSSL 3.5.10 were used for these offline checks. Live kernel collection and TPM operation were reviewed in documentation.

## Check your understanding

1. **A row exists for an unapproved file. Did appraisal block it?** Check whether an appraisal rule applied, its enforcement mode and the relevant operation outcome. A measurement row alone gives none of those.
2. **The quote matches after row two, but the log has three rows. Is all three-row content covered?** The matching prefix reaches the quoted PCR state. Verify later measurements with a newer checkpoint.
3. **Can you replay the file digest from the printed row directly?** Use the bank's event digest derived according to the template and event rules. The file-related digest and the template digest have different inputs.
4. **What makes a quote from a prior collection unsuitable as fresh evidence?** Its signed freshness challenge must match the current verifier request, and its key and PCR selection must match the enrolled device and policy.

**Completion criteria** · Reproduce ten cases, explain measurement versus appraisal and build a finding that names the observed object, trusted reference and quote coverage boundary.

## Official references

Reviewed 17 December 2026. Examples use the Linux 6.12 documentation as a versioned reference for templates and kernel parameters. Check distro-specific backports and enabled features on the system you investigate.

- Linux kernel 6.12, [IMA templates](https://docs.kernel.org/6.12/security/IMA-templates.html) and [kernel parameters](https://docs.kernel.org/6.12/admin-guide/kernel-parameters.html).
- Linux Integrity project documentation, [IMA and EVM concepts](https://ima-doc.readthedocs.io/en/latest/ima-concepts.html), [policy syntax](https://ima-doc.readthedocs.io/en/latest/policy-syntax.html), and [IMA event log](https://ima-doc.readthedocs.io/en/latest/event-log-format.html). Measurement, appraisal and audit, path and bank variations, quote timing and record layout.
- TPM2 Tools, [tpm2_checkquote reference](https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_checkquote.1/). Signature, nonce and PCR validation inputs. Check the man page shipped with the installed release.
