---
title: "AWS KMS Grant Evidence · Creation, Key Use and Removal"
description: "Trace one KMS grant across CloudTrail and inventory, test scope against a Decrypt event, and verify ten synthetic outcomes offline."
category: cloud
tags: [AWS, AWS KMS, CloudTrail, IAM, Blue Team, DFIR]
level: Intermediate
updated: "2026-12-09"
translation_url: /ko/wiki/aws-kms-grant-lifecycle-evidence/
---

**Learning path** · [AWS KMS key policy and key-use evidence]({{ '/wiki/aws-kms-evidence/' | relative_url }}) → grant lifecycle → [CloudTrail log integrity and coverage]({{ '/wiki/cloudtrail-log-integrity/' | relative_url }}).

A KMS alert says someone created a grant and a batch role later called `Decrypt`. One event describes a change in potential permissions. The other records an API call. To relate them, identify the exact key, the recipient, the allowed operation, the request context and the order of events.

## 1. The terms you need

A **KMS grant** gives a grantee permission to perform selected operations on one KMS key. Services often need that scoped access for the lifetime of a resource or task. The key policy and applicable IAM policies remain part of authorization. A grant adds an allow path and has no deny statement. Grants can remain until retired or revoked, so check their lifecycle even after a workload has stopped.

| Term | Meaning | Evidence |
| --- | --- | --- |
| Issuer | Principal that requests creation | `CreateGrant.userIdentity`, including session details |
| Grantee | Principal that receives the listed permissions | Grant request and inventory. Compare with the actual caller on subsequent use |
| Grant ID | Identifier for managing that grant | `responseElements.grantId` on creation. Pair it with the full key ARN |
| Grant token | Handle returned by the API for immediate use while creation propagates | AWS documents that the token is absent from the CreateGrant event and grant listings. Use the grant ID for audit joins |
| Encryption context | Nonsecret string pairs that can bind data to its intended context in symmetric KMS operations | Compare the grant constraint with the observed request context. Avoid putting confidential values in it |

`EncryptionContextEquals` requires exactly the specified pairs. `EncryptionContextSubset` permits extra pairs provided all specified pairs match. For example, a constraint requiring `Workload=training` and a request containing both `Workload=training` and `Batch=12` is compatible with Subset. Equals requires a request containing only the specified pair. The comparison concerns a grant condition. For symmetric decryption of ciphertext bound to a context, the actual decrypt context still needs to match the context used to encrypt it. These constraints apply to operations that take an encryption context. For service-principal grants created with `GranteeServicePrincipal`, AWS requires a `SourceArn` constraint and a retiring principal or retiring service principal. Interpret that resource binding explicitly. The offline lab models only IAM role grants on symmetric keys.

## 2. Follow the normal sequence

1. **Creation.** In a fictional training account, an approved deployment session creates a grant for the batch role on one symmetric key. It allows `Decrypt` with `EncryptionContextEquals` requiring `Workload=training`. The create response identifies the grant. The issuer and the batch role are distinct principals.
2. **Use.** The batch runs as an assumed-role session and calls KMS for its wrapped data key with the expected context. Save both the assumed session identity and its role. The grant is a candidate when key, role, operation, time and constraint all line up. A successful call may also be authorized through key policy, an applicable IAM policy, or another grant.
3. **Removal.** An authorized workflow calls `RetireGrant` for normal cleanup, or an authorized key administrator calls `RevokeGrant` to terminate that grant. Either removes its allow path. The rights to call the two APIs differ. AWS documents propagation delays for all three lifecycle changes. Use an inventory snapshot and controlled verification to evaluate what access remains.

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/aws-kms-grant-lifecycle-en.svg' | relative_url }}" width="344" height="320" alt="Creation and removal form the grant lifecycle. Decrypt is a separate request and outcome. Investigators compare request scope and timestamp with the recorded lifecycle.">
  <figcaption>Two evidence streams for the same key. Compare the scope and time of the use event with the grant lifecycle.</figcaption>
</figure>

## 3. Read the records before joining

| Record | Fields and prerequisites | What it establishes |
| --- | --- | --- |
| Successful `CreateGrant` | `eventSource=kms.amazonaws.com`; review the event outcome, `responseElements.grantId`, grant recipient, operation list and constraints in `requestParameters` | A grant was created with the observed scope |
| `Decrypt` | Read management event. Preserve `eventTime`, `eventID`, `requestID`, caller and session issuer, target key, context and any `errorCode` | Key-use attempt and its recorded result. AWS's successful example has `responseElements: null` |
| `RevokeGrant` or `RetireGrant` | Retain the outcome and resolve the affected grant and key when identifiable. A retire request can use a grant token | A successful lifecycle call was accepted, with a possible delay before its effect is visible everywhere |
| Authorized `ListGrants` inventory | Requires `kms:ListGrants` on the key. Collect all pages for the exact key and time-stamp the snapshot | Grants visible at collection time. Use CloudTrail for earlier history |

Prefer the full key ARN. In the CreateGrant CloudTrail format AWS documents `responseElements.keyId` as the key ARN for records from December 2022 onward. For older or incomplete records, check the KMS resource ARN or resolve a key ID with the correct account and Region. Skip a definitive join when the key remains ambiguous. For IAM role grants, `userIdentity.sessionContext.sessionIssuer.arn` can identify the issuing role on a later assumed-role event. Retain `userIdentity.arn` and session details to identify the particular session, and interpret different identity shapes for service callers or grants to a specific session.

CloudTrail event history provides 90 days of management events per Region. An organizational trail, event data store or collector can have different coverage. Include the relevant key and calling accounts where applicable, verify access to the Regions and check the read/write selectors, AWS KMS exclusions, retention and downstream ingestion. A write-only trail can show creation while omitting `Decrypt`. For cross-account investigations collect both sides when available and use `sharedEventID` where AWS supplies it to relate copies of an action. Keep one logical occurrence when counting and retain both views for corroboration.

## 4. Find an unexpected grant and validate containment

- **Compare scope with the deployment baseline.** Start with successful `CreateGrant` records. Prioritize an unexpected issuer or grantee account, new operations such as `Decrypt` or `CreateGrant`, or a broader or absent constraint relative to the approved change. An authorized service rollout can also create many grants. Compare with the expected resource, role, ticket and service-specific behavior. Treat a missing field as unknown until the original record or inventory confirms its meaning.
- **Look for use separately.** Search the read events for the same key, actual caller, operation, UTC interval and context. Preserve mismatches as useful negative controls. If a matching call succeeded, corroborate with the job or workload record and, where needed, object-access evidence. KMS success establishes that operation's outcome. It supplies neither an object download nor data volume evidence.
- **Check remaining access after removal.** Coordinate with the key and service owners before changing production permissions. Preserve original events, inventory and relevant policies. When authorized, remove the identified grant and measure propagation against your incident procedure. Inspect overlapping grants and policy paths if use continues. Verify with a disposable, preapproved control in the affected scope and confirm that the expected workload still has its necessary access separately. A request observed shortly after removal can reflect propagation, timestamp precision or another permission path. No fixed wait proves containment.

## 5. Run the offline evidence exercise

Save the [Python analyzer]({{ '/assets/labs/aws-kms-grant-correlation.py' | relative_url }}){: download="aws-kms-grant-correlation.py" } and the [synthetic JSON]({{ '/assets/labs/aws-kms-grant-cases.json' | relative_url }}){: download="aws-kms-grant-cases.json" } in one directory. Use Python 3.9 or newer on a system you own or have permission to use. The inputs are normalized, independent training scenarios, with times represented as relative seconds. The script reads local data only. It performs no AWS calls or policy evaluation.

```bash
python3 aws-kms-grant-correlation.py aws-kms-grant-cases.json
```

| Cases | Expected result | Investigation lesson |
| --- | --- | --- |
| `equals-match`, `equals-extra`, `subset-extra` | One compatible grant, none, one | Extra pairs distinguish Equals from Subset |
| `unknown-context`, `overlap` | Context unknown, two compatible grants | Missing data and overlapping grants limit attribution |
| `different-key`, `access-denied` | No compatible grant, recorded failure | Sharing a role is insufficient. An attempted operation can fail |
| `after-revoke` | Success after removal was recorded | Check propagation and other access paths |
| `creation-only`, `write-only-collection` | No use observed, read coverage gap | The source coverage changes what an absent event supports |

The analyzer compares the grant lifetime and scope. “Compatible” means the input evidence matches the modeled grant. Even a single compatible candidate does not identify the authorization path. In `after-revoke`, the lab uses removal time as a comparison boundary and flags a later success for investigation. It deliberately does not model propagation latency. The script also has no service-principal, cross-account authorization, or policy simulator. On 2026-12-09, the exercise matched **10/10** outcomes on Python 3.12.16. AWS API behavior and CloudTrail formats were verified from provider documentation. The cases were generated offline.

If the parser exits with an error, confirm both filenames, the working directory and the fixture format. If an outcome differs, inspect the case's key ARN, phase and context before changing the expected result. For an additional negative control, copy the JSON locally and change only the key ARN in the `equals-match` use event. It should report `no-compatible-grant` and exit with status 1 while the saved expectation remains unchanged.

## 6. Check your reasoning

1. **A CreateGrant event is successful. What additional evidence would show key use?** A separate KMS use event with its outcome, identity and scope. First verify read management coverage.
2. **A successful Decrypt matches one compatible grant. Can you name the authorization path?** The matching fields establish compatibility. Review other grants and policies before making any claim about the path.
3. **A grant disappears from a snapshot, yet a later call succeeds. Where do you look?** Check timestamps, propagation, the exact key and session, and other ways the caller can get access. Corroborate with a safely controlled verification.
4. **What does the difference between Equals and Subset change for a request with an extra pair?** An otherwise matching Subset permits extra pairs. Equals requires all and only the declared pairs.

**Completion criteria.** Reproduce ten results, explain why grant ID is a lifecycle join key, identify two prerequisites for attributing a use event to a compatible grant, and describe one check that distinguishes incomplete collection from a confirmed lack of observed activity.

## Official references

Reviewed 2026-12-09. Scope is the current AWS KMS and CloudTrail documentation. AWS dates the CreateGrant key ARN field to December 2022. Older sample events illustrate log structure and should be compared with the raw records and schema you actually collect.

- [AWS KMS grant concepts and eventual consistency](https://docs.aws.amazon.com/kms/latest/developerguide/grants.html) · [Grant best practices](https://docs.aws.amazon.com/kms/latest/developerguide/grant-best-practices.html)
- [CreateGrant API](https://docs.aws.amazon.com/kms/latest/APIReference/API_CreateGrant.html) · [ListGrants API](https://docs.aws.amazon.com/kms/latest/APIReference/API_ListGrants.html) · [RetireGrant API](https://docs.aws.amazon.com/kms/latest/APIReference/API_RetireGrant.html) · [RevokeGrant API](https://docs.aws.amazon.com/kms/latest/APIReference/API_RevokeGrant.html)
- [CreateGrant CloudTrail fields](https://docs.aws.amazon.com/kms/latest/developerguide/ct-creategrant.html) · [Decrypt CloudTrail examples](https://docs.aws.amazon.com/kms/latest/developerguide/ct-decrypt.html)
- [CloudTrail management event selection](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-management-events-with-cloudtrail.html) · [Regional event history](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html) · [CloudTrail event record fields](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html)
