---
title: "AWS Web Identity Evidence · From an EKS Service Account to API Use"
description: "Trace an IRSA session from its OIDC subject through AWS STS issuance to downstream CloudTrail events."
category: cloud
tags: [AWS, EKS, IAM, OIDC, CloudTrail, Blue Team, DFIR]
level: Beginner
updated: "2026-12-07"
translation_url: /ko/wiki/aws-web-identity-evidence/
---

**Learning path** · [Kubernetes service accounts]({{ '/wiki/kubernetes-service-account-evidence/' | relative_url }}) → web identity federation → [AWS IAM role evidence]({{ '/wiki/aws-iam-role-evidence/' | relative_url }}).

A CloudTrail event shows that the role `ReportsReader` called S3. Which workload obtained that session? In **IAM roles for service accounts (IRSA)**, Amazon EKS connects a Kubernetes service account to an IAM role through **OpenID Connect (OIDC)**. The workload presents a signed token, and AWS Security Token Service (**STS**) can exchange it for temporary AWS credentials. Investigate the token’s reported identity, the issuance of credentials and their subsequent use separately.

## The trust chain

1. The Pod uses a Kubernetes service account. A compatible SDK using the intended credential provider can use its projected service account token. Claims describe the issuer (`iss`), subject (`sub`), audience (`aud`) and expiry. In IRSA, a typical subject is `system:serviceaccount:reporting:reader`. Multiple Pods can share this subject.
2. STS validates the web identity token and evaluates the IAM role’s trust policy. An IRSA trust policy typically names the cluster’s IAM OIDC provider as federated principal, restricts the audience to `sts.amazonaws.com`, and restricts the subject to an approved namespace and service account. The trust policy controls who can obtain the role. The policies governing its session govern what the resulting credentials can do.
3. If issuance succeeds, the client can use the temporary credentials for AWS API calls. A valid session can still be denied by the applicable IAM, resource or organizational policy. An existing Pod might also use another credential source depending on its SDK configuration. Inspect the observed session instead of inferring the source from a service account annotation alone.

<figure>
  <img src="{{ '/assets/diagrams/aws-web-identity-en.svg' | relative_url }}" alt="An EKS Pod presents its service account token to STS. STS evaluates role trust and issues temporary credentials. CloudTrail issuance and downstream API-use records are correlated by a credential identifier and session context.">
  <figcaption>The OIDC subject belongs to the issuance evidence. Correlate that event to the later API use before attributing the call.</figcaption>
</figure>

| Record | Question answered | Limitation |
|---|---|---|
| EKS workload and service account | Which cluster, namespace, account and Pod UID were intended? | A shared subject cannot identify one Pod by itself. |
| STS `AssumeRoleWithWebIdentity` | Was issuance recorded and which provider, role and subject did AWS report? | Issuance gives no evidence that a resource was accessed. |
| Downstream `AssumedRole` event | Which temporary session made the call, and did the logged API operation succeed? | Fields can be absent. S3 object operations need separate data-event coverage. |
| EKS Pod Identity | A distinct EKS credential path via the Pod Identity Agent and EKS Auth API | Do not apply an IRSA-only join to every assumed role used by EKS. |

## A normal session and a suspicious difference

In a fictional deployment, the `reporting:reader` service account obtains `ReportsReader/batch`. In AWS’s published example schema, the issuance event includes `userIdentity.type=WebIdentityUser`, `requestParameters.roleArn`, `responseElements.subjectFromWebIdentityToken`, `responseElements.audience`, `responseElements.assumedRoleUser` and a credential access key ID. When available, join the returned ID at `responseElements.credentials.accessKeyId` to the downstream `userIdentity.accessKeyId`. Check the role/account, session ARN or principal, and issuance-to-expiry window. Scope the example to the same direct session; role chaining requires a separate issuance link. Preserve request/event IDs for deduplication, rather than expecting them to match across APIs.

Now a separate issuance reports `staging:reader` under the same session name. That name does not distinguish the sessions. A too-broad subject condition can admit a workload outside the intended namespace. A sanctioned change or another approved issuer may also explain the difference. Compare the exact provider, audience, subject and role relationship against an approved baseline. Review role trust-policy changes and the Kubernetes workload and service account history before attributing the event to a specific Pod.

## Collect, detect and respond

- **Collect the originating event.** Use CloudTrail management events for `sts.amazonaws.com / AssumeRoleWithWebIdentity`. Preserve event time, account, STS Region/endpoint context, error fields, federated principal, role, subject, audience, and expiration when recorded. AWS documents that some malformed or insufficiently valid unauthenticated STS requests may be absent. An error shows the recorded request failed, while a missing event leaves the outcome uncertain.
- **Collect what the session did.** Preserve the downstream API, resource, error fields, session issuer and available access key ID. Compare the role’s account from the session issuer or ARN; a resource’s receiving account can differ. For S3 `GetObject`, verify that data-event selectors included the bucket/object scope at the relevant time. An absence without coverage does not establish non-use. Use a scoped candidate when only an ARN or session name survives.
- **Act on corroborated differences.** Alert on successful issuance for an unapproved provider/subject/audience/role combination. Review changes to the role trust and provider configuration, preserve the Pod UID and audit context where available, and scope downstream calls by the confirmed session. Coordinate correction of role trust and containment of existing sessions. A trust-policy change governing future issuance does not itself prove already issued credentials were invalidated. Treat raw tokens, session tokens and secrets as sensitive; omit them from investigation exports used for training.

## Offline lab · link issuance and use

In an authorized training directory, download [review-sessions.py]({{ '/assets/labs/aws-web-identity-evidence/review-sessions.py' | relative_url }}){: download="review-sessions.py"} and run Python 3.8+. All records are synthetic normalized fixtures. The key labels are placeholders, and time values are seconds on an artificial clock. The script makes no AWS calls.

```sh
python3 review-sessions.py
```

| Cases | Expected result | Lesson |
|---|---|---|
| normal-read / downstream-denied | `linked/success` / `linked/denied` | Issuance is linked in both cases. API outcome is separate. |
| different-namespace | `linked-unexpected-subject/success` | The confirmed session came from an unexpected subject in this fixture. |
| reused-name-only / single-candidate | `session-name-ambiguous` / `session-name-candidate` | A name is weak evidence even when it has only one observed candidate. |
| different-account / out-of-window / denied-issuance | `issuance-unresolved` | Wrong account, expired interval, and failed issuance cannot confirm the join. |

Check the filename and Python version if the command fails. The script exits nonzero on an unexpected verdict. **Validation scope** · Eight cases ran on cloud Linux with Python 3.12. AWS STS, EKS and CloudTrail were reviewed through AWS documentation and were not run.

## Knowledge check and completion

1. **Two sessions share a name. Can you attach both calls to the first issuance?** Compare a unique credential identifier where present, the role context and the valid time window.
2. **What does downstream `AccessDenied` say about the STS call?** It describes the downstream request. The independent issuance record can still show success.
3. **Does the OIDC subject identify the exact Pod?** It identifies the service account in this example. Corroborate the workload and Pod UID using cluster evidence.

Finish when you can explain all eight results, identify the direct issuance-to-use evidence, and state which selectors would make a missing object-access event meaningful.

## Primary references

Reviewed December 7, 2026. This chapter follows the current AWS IRSA and CloudTrail documentation. The published STS example uses a July 2024 event and illustrates field shape.

- [AWS STS API](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html) · [IAM and STS CloudTrail logging](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [IRSA overview](https://docs.aws.amazon.com/eks/latest/userguide/iam-roles-for-service-accounts.html) · [IRSA trust conditions](https://docs.aws.amazon.com/eks/latest/userguide/associate-service-account-role.html) · [EKS Pod Identity](https://docs.aws.amazon.com/eks/latest/userguide/pod-id-how-it-works.html)
- [CloudTrail userIdentity](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html) · [CloudTrail data events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html)
