---
title: "Google Cloud Workload Identity Federation · Trace the Token Exchange"
description: "Follow an external workload through STS, optional service account impersonation, and the target API using audit evidence."
category: cloud
tags: [Google Cloud, Workload Identity Federation, IAM, Audit Logs, Blue Team, DFIR]
level: Beginner
updated: "2026-12-09"
translation_url: /ko/wiki/gcp-workload-identity-federation-evidence/
---

A build job in an external CI system creates a new Pub/Sub topic on Google Cloud. The target log shows a service account. Which external workload acted, and what does the Security Token Service (STS) exchange actually prove? This chapter follows the trust decision at the identity provider boundary, then links the records you need to investigate the resource change.

**Learning path** · [OAuth and OpenID Connect]({{ '/wiki/oauth-oidc-evidence/' | relative_url }}) → Workload federation → [Service account impersonation evidence]({{ '/wiki/gcp-service-account-impersonation-evidence/' | relative_url }}) → [IAM Deny investigation]({{ '/wiki/gcp-iam-deny-evidence/' | relative_url }})

## 1. Follow an external workload into Google Cloud

**Workload Identity Federation (WIF)** lets a workload use externally issued credentials to obtain temporary Google Cloud access. A CI job is a workload. Its **identity provider (IdP)** issues a credential with claims, which are statements about the identity or job. In this chapter the external credential is an OpenID Connect (OIDC) token. The **workload identity pool** identifies the namespace for external principals, and a **provider** in that pool defines which external issuer to trust and how to handle its claims. **STS** evaluates an exchange against the provider and returns a federated token on success.

1. The job obtains an external credential. The issuer identifies the system that signed it. The audience indicates the intended recipient. The subject identifies an entity under that issuer’s naming rules.
2. The provider checks the configured trust requirements, maps claims to Google attributes such as `google.subject`, and checks any attribute condition. A condition narrows what the provider accepts, such as a particular CI organization. For an accepted exchange, the mapped subject identifies the federated principal within the pool.
3. With **direct access**, the federated principal uses its credential for a supported target API and the resource evaluates permissions for that principal. With **service account impersonation**, the federated principal must be authorized on the service account, then requests a short-lived service account credential through IAM Credentials. The target API evaluates the service account’s access. Each stage can succeed or fail separately.

| Item | Question it answers |
| --- | --- |
| Issuer and audience | Who issued the external credential and was it intended for this trust relationship? |
| Attribute mapping and condition | What identity does the provider derive, and which assertion attributes qualify for exchange? |
| Service account binding, if used | May this federated principal act as this account? |
| Target resource policy | May the effective principal perform this operation on this resource now? |

<figure>
  <img src="{{ '/assets/diagrams/gcp-wif-evidence-en.svg' | relative_url }}" width="440" height="360" alt="A CI credential enters STS. The federated identity can reach a supported target API directly, or obtain a temporary service account credential first.">
  <figcaption>STS exchange, optional service account credential issuance and the target API call are separate audit observations.</figcaption>
</figure>

## 2. Read the evidence in an approved change

This example is fictional. The provider is `ci` in a pool called `build-demo` in the identity project. An approved job has the external subject `workload-42`. The provider maps it to a principal ending in `/workloadIdentityPools/build-demo/subject/workload-42`. Keep the full principal URI, including the project number and pool ID, in evidence. A separate deployment project holds the service account. The intended Pub/Sub topic is in a third project.

| UTC | Evidence source | What the event supports |
| --- | --- | --- |
| 14:00:10 | Identity project STS Data Access entry for `google.identity.sts.v1.SecurityTokenService.ExchangeToken` | `authenticationInfo.principalSubject` holds the external subject for this OIDC case, `metadata.mapped_principal` holds the mapped URI, and `resourceName` identifies the provider. An empty or absent `status` in this record indicates a successful exchange |
| 14:00:12 | Service account project `GenerateAccessToken` Data Access entry | The recorded `authenticationInfo.principalSubject` is the federated requester. Where populated, `resource.labels.email_id` identifies the service account. A successful result supports issuance |
| 14:00:30 | Target project Pub/Sub topic-create Admin Activity entry | The recorded service account performed the operation if the API outcome confirms success. When the service records `serviceAccountDelegationInfo`, use the recorded principal subject to connect the operation to the federated identity |

In this example, a deployment record names the approved job and expected topic, and the identifiers match across all three stages. The records support the intended explanation. Two exchanges for the same principal can both precede a target operation. A match on principal and time gives candidate events, even when only one candidate was collected. Without independent request or job evidence, avoid claiming an exact token-to-request match. A supported direct call can have a target event without any service account credential issuance.

**Read the STS status first.** A row for `sts.identityProviders.checkLogging` with `granted=false` is a logging-related permission check. Google documents that it does not cause the exchange to fail. Its presence in `authorizationInfo` can coexist with success. A nonzero request status reports an exchange error in the documented records. Google also documents that token exchanges failing due to client errors, such as invalid credentials or arguments, are not recorded by these STS audit logs. For a reported failure with no STS entry, check the client and IdP job logs as well as log availability.

## 3. Collect, detect and respond

1. **Establish coverage before querying.** For exchange visibility, Google documents Data Access **Admin Read** for IAM and STS in the pool/provider project. For the impersonation path, verify Data Access coverage for short-lived credential issuance in the service account project and use the target service’s documentation for the specific method and project. Confirm which log bucket or view is queried, whether a sink filter or exclusion removed a class, who can read Data Access logs, and how long the records are retained. A project’s Logs Viewer role alone does not grant read access to Data Access logs in its `_Default` bucket.
2. **Keep identity and policy history.** Preserve original entries with `logName`, `insertId`, event timestamp, provider, external subject, mapped principal, target account and resource. Preserve the relevant provider condition and mapping as they were at event time, along with deployment approvals and IdP run identity. IDs identify entries within their logging context. They do not by themselves join different services. Some target services omit the original caller, so missing delegation can constrain attribution.
3. **Look for combined signals.** With an approved baseline, investigate successful exchanges from a new provider or an unexpected external subject, especially after an unapproved provider or policy change and when there are unexpected downstream actions. A shared issuer URL can cover multiple tenants. Check tenant restrictions as well as issuer and audience. Names can be reused, and two outside identities can map to the same `google.subject`. For GitHub Actions, Google recommends using stable numeric identity claims such as `repository_owner_id` and `repository_id` rather than relying on repository names. Review provider separation and subject uniqueness during a trust review.
4. **Contain confirmed changes.** Preserve provider and resource IAM history and coordinate with the CI, identity and service owners. Restore the approved condition or binding through change control when evidence identifies an unauthorized change. Investigate already-issued credentials and affected resource calls separately. Verify the intended job and resource access after the change, and document any remaining visibility gaps.

For a read-only starting point in **Logs Explorer**, select an authorized view with the identity project’s Data Access records and set a narrow UTC time window. This example retrieves documented STS exchange entries. Widen the view or correlate other services separately when required. The query is reviewed against documentation and was not executed against a live Google Cloud project.

```text
log_id("cloudaudit.googleapis.com/data_access")
protoPayload.methodName="google.identity.sts.v1.SecurityTokenService.ExchangeToken"
```

A zero-result search can also reflect the wrong project, view or time range, disabled collection, routing, retention, or the documented client-error gap. Never interpret it in isolation as evidence of no attempts.

## 4. Run the offline evidence lab

In your own or explicitly approved environment, download <a href="{{ '/assets/labs/gcp-wif-log-review.py' | relative_url }}" download>gcp-wif-log-review.py</a> and run it with Python 3.8 or later. It reads embedded mock exchange entries and normalized downstream identities. It makes no cloud requests and exchanges no credentials. The 120-second lookback belongs to this fixture. In an investigation choose the search window based on job timing, clock skew and available records.

```bash
python3 --version
python3 gcp-wif-log-review.py
```

| Controls | Expected result |
| --- | --- |
| `logging check and omitted status`, `explicit zero status`, `nonzero status` | Success, success and error, respectively |
| `one candidate`, `two exchanges for one identity` | List the matching exchanges as candidates |
| `distinct external subjects` | Flag that more than one source identity maps to the observed identity in the supplied window |
| `missing delegation` | Leave the downstream external caller unattributed |
| `only failed exchange`, `outside lookback`, `different pool` | Report no candidate in the sample |

All ten controls passed with cloud Python 3.12.16. Live provider configuration, query execution and access were reviewed against Google’s documentation. If the script will not open, check the directory and filename. If a modified case fails, compare the full principal, the request status and the fixture’s relative seconds. The mock records omit production log fields that the exercise does not need.

## 5. Check your reasoning

1. **Does a successful STS exchange establish that a topic was created?** It establishes the exchange. For creation, use the target method, resource, identity and outcome.
2. **Why can an STS exchange succeed with `granted=false`?** Read which permission the row refers to. The documented `sts.identityProviders.checkLogging` check does not decide the request outcome.
3. **Can two providers with the same visible subject be treated as the same external source?** Use the provider and external subject together and verify the full mapped principal and mapping history. Collisions can hide the distinction in downstream logs.
4. **What if the target entry has only a service account?** It identifies the recorded effective identity. Preserve the ambiguity about the external caller and seek separate issuance and IdP records.

Complete the chapter when you can draw both access paths, name the projects where you would collect records, and explain why missing STS events, a matching principal, and a successful resource operation support different conclusions.

## Official references

Reviewed 2026-12-09. The Google Cloud WIF pages below reported an update on 2026-12-07 UTC. The log examples describe current product evidence. For older incidents, use the settings and collected fields that applied at the time.

- Direct access, pool and provider definitions, and impersonation. [Google Cloud Workload Identity Federation](https://docs.cloud.google.com/iam/docs/workload-identity-federation)
- Exchange status, log configuration and downstream examples. [Google Cloud WIF audit-log examples](https://docs.cloud.google.com/iam/docs/audit-logging/examples-workload-identity)
- Tenant restrictions, immutable mappings and subject collisions. [Google Cloud WIF best practices](https://docs.cloud.google.com/iam/docs/best-practices-for-using-workload-identity-federation)
- CI claim availability and numeric identifiers. [Google Cloud deployment pipeline guidance](https://docs.cloud.google.com/iam/docs/workload-identity-federation-with-deployment-pipelines)
- Configuration and reader access. [Google Cloud Data Access settings](https://docs.cloud.google.com/logging/docs/audit/configure-data-access) · [Cloud Audit Logs overview](https://docs.cloud.google.com/logging/docs/audit)
