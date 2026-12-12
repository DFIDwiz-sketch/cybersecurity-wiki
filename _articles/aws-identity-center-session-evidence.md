---
title: "AWS IAM Identity Center Evidence · Sign-In, Portal and API Activity"
description: "Trace CloudTrail evidence across authentication, portal access and target-account API calls with eleven offline controls."
category: cloud
tags: [AWS, IAM Identity Center, CloudTrail, Identity, Blue Team, DFIR]
level: Beginner
updated: "2026-12-13"
translation_url: /ko/wiki/aws-identity-center-session-evidence/
---

CloudTrail shows a successful AWS IAM Identity Center sign-in at 09:00 and an S3 object read two minutes later. Both events identify the same directory user. To establish whether the read came from that exact sign-in, check what each record identifies and whether a supported link spans the two.

## 1. Know which stage you are investigating

**IAM Identity Center** gives workforce users access to AWS accounts and applications. An **identity source** supplies users and groups. An external identity provider (**IdP**) can authenticate the person and send a SAML assertion to IAM Identity Center. An **Identity Store** supplies directory identifiers. An AWS account **assignment** connects a user or group to an account and a **permission set**, which defines the access to provision through a role in that account. AWS Security Token Service (**STS**) issues temporary credentials for role sessions. A portal session and an IAM role session have different lifetimes and appear in different records.

| Record or field | What it helps establish | Where the link stops |
| --- | --- | --- |
| `CredentialChallenge`, `CredentialVerification`, `UserAuthentication` from `signin.amazonaws.com` | The challenges, individual results and completion of a sign-in. Group by `additionalEventData.AuthWorkflowID` within the appropriate account and logging scope. | Verification of one factor can precede a failure of another. A completed workflow does not establish use of an account role. |
| Access-portal records from `sso.amazonaws.com`, such as `ListAccounts` and `GetRoleCredentials` | A portal operation. In the AWS-documented portal contexts, `userIdentity.credentialId` can group actions by the same portal session or identify the access token in OIDC-invoked portal events. | Sign-in `credentialId` has internal use. AWS advises against joining it to portal activity. An STS access key ID is a separate identifier. |
| `userIdentity.onBehalfOf.identityStoreArn` and `userId` | A directory user within the named store, where both fields are emitted. | The same scoped user can have several active sessions. A username or a user ID without its store is weaker identity evidence. |
| Target-account event, such as `s3.amazonaws.com` / `GetObject` | The reported API request, resource, role and result when CloudTrail collected that event. | A request is distinct from its result. A successful read does not establish who was physically at a device, how the bytes were used or whether the activity was approved. |

<figure>
  <img src="{{ '/assets/diagrams/aws-identity-center-session-en.svg' | relative_url }}" alt="Sign-in events share a workflow identifier within sign-in. Portal events use a portal session or OIDC access token identifier within the documented portal context. A target-account service records the API action and role. Where supported, the Identity Store ARN and user ID link the identity across observations, while a session link requires separate evidence.">
  <figcaption>The arrows follow the stages of access. The identifiers on each stage answer different questions.</figcaption>
</figure>

## 2. Walk one normal account access

This example is fictional. Times are UTC. Labels stand in for actual identifiers and no credentials are included.

1. **09:00 at the directory.** A support analyst who normally uses a read-only permission set signs in. `CredentialChallenge` and `CredentialVerification` tell you which requirement was checked and how the check went. A `UserAuthentication` record on the same workflow indicates successful completion. When an external IdP handles the login, Identity Center records its assertion-verification flow. Inspect the IdP's records to determine what MFA or device conditions the IdP actually enforced.
2. **09:01 in the portal.** In a documented OIDC-backed AWS CLI flow, `ListAccounts` and a successful `GetRoleCredentials` are associated with the same portal access-token context. The latter operation returns temporary STS credentials for an assigned role. Review the requested account, role and result where the records expose them. The API's response schema describes returned credentials, but the CloudTrail record may omit or redact response details. Do not put secret access keys, session tokens or bearer tokens in notes.
3. **09:02 at the resource.** The workload account records an accepted S3 `GetObject` request on an approved test object, with a role session and a matching `onBehalfOf` store/user pair in a supported deployment. That shows a successful request on behalf of that scoped user. It can support the proposed timeline. Establishing that the particular CLI issuance caused this action requires a supported session-level link. If authoritative issuance evidence includes the STS access key identifier, compare it with the target event's `userIdentity.accessKeyId` and corroborate account, role and times. Where that evidence is missing, report the gap rather than using the portal token identifier or time proximity as a substitute.

## 3. Account for schema changes and suspicious look-alikes

AWS announced changes to IAM Identity Center CloudTrail events and marked deployment complete on **2025-11-26**. For the affected Identity Center events AWS retired the old top-level identity fields `userIdentity.userName` and `userIdentity.principalId`. Use the store ARN and user ID when present. Historical records and different event families can present usernames differently. AWS's documented **simplified experience for trusted identity propagation** can add `subject`, `subjectType` and `issuer` in `userIdentity.onBehalfOf` for supported requests with identity context. The applicability depends on the service, credentials and instance configuration. Check an actual event from the relevant period before requiring these fields. `AssumedRole`, `IdentityCenterUser` and a role session name convey different kinds of context. An `AWSReservedSSO_` role name can point to a permission-set-backed role without identifying which employee used it.

- **Stolen or misused session.** Activity from issued credentials can show up without a fresh sign-in in the same window. Compare first use of an account, role or resource with the expected job, approved change, directory assignment and endpoint or IdP evidence. A scheduled job or ordinary cached session is an alternative explanation.
- **Log gap versus no action.** A missing resource event can reflect a data-event selector, account or Region scope, event delivery, or retention. A missing `onBehalfOf` is also possible for paths with no propagated identity context. Compare the actual collection and credential path before drawing an absence conclusion.
- **Label collision.** Different directory stores may contain identical usernames or user ID text. Compare the complete pair. A mapping obtained today can give a current username, which might differ from the incident-time name. Source IP or user-agent can guide a pivot, while neither alone establishes the actor or compromise.

## 4. Collect, detect and respond

1. **Preserve raw events by scope.** Export original records for the account that recorded IAM Identity Center activity in the relevant Region and for the member accounts and Regions holding target activity. Preserve `eventTime`, `eventID`, `requestID`, `recipientAccountId`, source/name, event category, response/error and identity fields. Record ingestion delay, export filters and which sources were unavailable. For external authentication, obtain the approved IdP audit records and capture the effective assignment and policy history from the incident window.
2. **Reconstruct each stage first.** Group sign-in events by workflow and portal events only by documented in-context identifiers. For resource calls, verify session issuer, object or action, account and result. For S3 object reads, confirm that a trail or event data store selected the relevant object scope as a **data event** at the time. Ordinary Event history covers the past 90 days of management events per account and Region and cannot supply those object reads. Preserve raw records so an omitted field can be distinguished from a parser dropping a nested field.
3. **Estimate unusual activity with a baseline.** In scoped collections, look for successful account credential retrieval followed by unexpected account/resource activity for the same store/user, unusual access following an assignment change, and denied attempts after containment. Keep the strength of identity and exact-session matches visible. Establish resource effects from target-side results rather than counting sign-ins as reads. Corroborate a confirmed read with service evidence when the investigation needs transfer size or subsequent use.
4. **Contain portal and role access as separate tasks.** Coordinate IdP and AWS changes through the incident runbook. Review other affected accounts and preserve audit records. AWS documents that ending the access-portal session does not end active IAM role sessions in the console or CLI. Assess existing role sessions separately and use the approved AWS procedure for active permission-set role sessions when required. Verify both new issuance and access with previously issued role sessions within the authorized scope and account for session duration. Record scope and time for actions taken, then confirm the affected access is denied where telemetry permits.

## 5. Authorized offline exercise

Download the <a href="{{ '/assets/labs/review-identity-center.py' | relative_url }}" download>Python lab file</a> and run it in your own workspace with Python 3.10 or later. The script uses normalized, fictional records in memory. Its `plane`, `portal_context` and `result` labels are fixture fields, not AWS field names. It opens no network connection and requires no AWS credentials, accounts, packages or exported logs.

```bash
python3 review-identity-center.py
```

| Compare the output rows | Expected observation |
| --- | --- |
| `one login workflow`, `OIDC portal pair` | One workflow and one portal session/token context, each in its own stage. |
| `login vs portal`, `browser vs OIDC`, `portal vs resource` | The scoped user matches but the exact session link is unproven, even when identifier text is deliberately identical across contexts. |
| `same label in different stores`, `resource without scoped identity` | A different scoped user or insufficient identity evidence. |
| `observed read`, `observed denial`, `credential issuance alone` | A successful object request, a denied request and an unproven object read, respectively. |

Expect `11/11 controls passed.` A mismatch prints its expected label and exits nonzero. Check your Python version and the unmodified script if the result differs. To see why the store scope matters, change `store="STORE-B"` in the `different_store` fixture to `store="STORE-A"` in a copy. That control should fail because the directory identity now matches. The script passed under Python 3.12.16. AWS service behavior and field applicability were reviewed in official documentation. No live AWS account or production CloudTrail telemetry was used.

## 6. Check your understanding

1. **A credential verification succeeded but no `UserAuthentication` is present. What can you conclude?** One challenge may have succeeded. Review the rest of that workflow, identity source and log coverage before inferring either completed sign-in or sign-in failure.
2. **The sign-in and portal records use the same `credentialId`. Can that establish the link?** No. AWS documents the sign-in value as internal. Preserve the same-user link separately from exact session evidence.
3. **A portal session ended before a successful S3 call. Does that prove the portal was used again?** No. Previously issued role credentials can still work. Check the role session, issuance evidence and authoritative containment history.
4. **An object data event has no `onBehalfOf`, but it has a role ARN. What remains open?** You can investigate the role session and action. User attribution may need trustworthy issuance or independent identity evidence and can remain unresolved.

Finish when you can reconstruct the three stages, describe each join's scope and identify a missing capture or field without converting the gap into an attack finding. Continue with [AWS IAM role evidence]({{ '/wiki/aws-iam-role-evidence/' | relative_url }}), [STS source identity]({{ '/wiki/aws-sts-source-identity-evidence/' | relative_url }}) and [S3 object read evidence]({{ '/wiki/s3-object-read-evidence/' | relative_url }}).

## Official references

Reviewed 2026-12-13. Scope is the current AWS documentation for CloudTrail and IAM Identity Center. The 2025 deployment notice explains a historical schema transition.

- [AWS · Understanding IAM Identity Center sign-in events](https://docs.aws.amazon.com/singlesignon/latest/userguide/understanding-sign-in-events.html) and [sign-in event examples](https://docs.aws.amazon.com/singlesignon/latest/userguide/sign-in-events-examples.html).
- [AWS · CloudTrail use cases and correlation boundaries](https://docs.aws.amazon.com/singlesignon/latest/userguide/sso-cloudtrail-use-cases.html) and [CloudTrail identity fields and portal events](https://docs.aws.amazon.com/singlesignon/latest/userguide/sso-info-in-cloudtrail.html).
- [AWS Security Blog · CloudTrail event changes](https://aws.amazon.com/blogs/security/modifications-to-aws-cloudtrail-event-data-of-iam-identity-center/), with the November 2025 deployment update.
- [AWS · GetRoleCredentials API](https://docs.aws.amazon.com/singlesignon/latest/PortalAPIReference/API_GetRoleCredentials.html) and [CloudTrail userIdentity](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html).
- [AWS · CloudTrail data events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html), [Event history scope](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html) and [IAM Identity Center authentication session lifetimes](https://docs.aws.amazon.com/singlesignon/latest/userguide/authconcept.html).
- [AWS · Revoke active permission-set sessions](https://docs.aws.amazon.com/singlesignon/latest/userguide/revoke-user-permissions.html), for authorized incident responders with the appropriate prerequisites.
