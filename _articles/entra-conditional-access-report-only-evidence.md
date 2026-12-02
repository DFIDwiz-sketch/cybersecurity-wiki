---
title: "Entra Conditional Access Report-only · Compare Policy and Sign-in Outcomes"
description: "Read the four report-only outcomes, distinguish missing policy data, and validate rollout impact from sign-in evidence."
category: cloud
tags: [Microsoft Entra ID, Conditional Access, Identity, Blue Team, DFIR]
level: Intermediate
updated: "2026-12-03"
translation_url: /ko/wiki/entra-conditional-access-report-only-evidence/
---

A sign-in succeeds while a pilot policy reports **Report-only: Failure**. Both observations can be true. The sign-in outcome describes what happened with the controls actually in effect. The policy result describes how one policy evaluated that sign-in. A rollout review needs both, plus evidence that the target policy and population were actually visible.

## 1. Understand scope, controls and policy state

**Conditional Access (CA)** evaluates identity, target resource and contextual signals such as device or client conditions. **Assignments and conditions** determine whether a policy applies. **Grant controls** can block or require a condition for access. **Session controls** restrict aspects of an allowed session. A policy set to **On** can enforce its controls, while a **Report-only** policy can record what its evaluation would do for eligible sign-ins. **Off** disables the policy. Several policies can be evaluated for one sign-in.

| Result in the sign-in report | Graph v1.0 policy result | What you can conclude about this policy |
| --- | --- | --- |
| Report-only: Success | `reportOnlySuccess` | Conditions matched and the required controls were satisfied in this sample. Previously satisfied MFA can account for it |
| Report-only: Failure | `reportOnlyFailure` | Conditions matched, but a control was unmet or the policy called for a block |
| Report-only: User action required | `reportOnlyInterrupted` | Conditions matched and a user step would be needed under enforcement |
| Report-only: Not applied | `reportOnlyNotApplied` | The policy did not match this sign-in's scope or conditions. Check the specific reason |
| Policy array omitted | No field to inspect | Policy telemetry is unavailable in this copy. Check API permissions, projection or export |

Ordinary `success`, `failure` and `notApplied` refer to the corresponding recorded policy outcomes outside the report-only variants. `notEnabled` indicates a disabled policy in the Graph schema. Unknown results need review. A correctly read policy result still describes an individual policy, regardless of the sign-in outcome.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/entra-conditional-access-report-only-en.svg' | relative_url }}" alt="One sign-in record provides its overall outcome and individual policy evaluation rows. Compare the overall outcome with the result for the intended policy ID.">
  <figcaption>Read the overall sign-in status alongside the individual policy result. The policy ID distinguishes policies with the same display name.</figcaption>
</figure>

## 2. Follow a normal pilot sign-in

In this **fictional** example, a finance pilot logs in to a test resource. A report-only policy targets that user and resource and requires MFA. The session has no qualifying MFA claim and satisfying the control would require user action. The policy row is `reportOnlyInterrupted`. Assume existing enforced controls allow the request. The sign-in may succeed without a new MFA challenge from the pilot policy. An authorized second sign-in with a qualifying MFA claim already present can produce `reportOnlySuccess` without a fresh prompt. Check authentication details before recording a new MFA challenge.

Now consider a compliance pilot. A device does not meet its configured requirements, resulting in `reportOnlyFailure`. If an existing enforced policy blocks that sign-in, review the enforced row and actual error separately. If the sign-in succeeds, the report-only failure signals potential rollout impact. Widespread shortfalls might reflect device readiness, incorrectly scoped assignments or failed telemetry. Unexpected exclusions or policy changes can also leave intended coverage gaps. A single successful sign-in does not establish that a user intentionally avoided a control.

Microsoft documents two important scope limits. Report-only evaluation does not cover policies using the **User Actions** scope. Also, a report-only compliant-device policy may trigger device certificate selection on macOS, iOS and Android during evaluation. This is distinct from enforcing the compliance requirement. Plan the pilot with those platform effects in mind.

## 3. Collect evidence and decide what it supports

1. **Retrieve the event.** In an authorized tenant, locate the sign-in in the Entra admin center and preserve its UTC time, sign-in/request ID, correlation ID, user ID, client application ID, resource ID and sign-in type. Store the actual sign-in status and error, overall CA summary, and every relevant policy row separately. A client app and the resource it requests can differ. Review audience information and event details when scope is unclear.
2. **Reconcile the policy revision.** Record policy ID, state, effective assignments and exclusions, target resources, platform/client conditions and controls. If configuration changed, match admin audit records and approved change history to the sign-in time. Current policy settings alone cannot describe an earlier sign-in. Restrict retained exports to authorized investigators and avoid carrying tokens or unrelated user details into work notes.
3. **Check export coverage.** For Graph v1.0 `/auditLogs/signIns`, Microsoft lists `AuditLog.Read.All` for the sign-in list and separate permissions for CA data. For example, `Policy.Read.ConditionalAccess` is a documented application permission for viewing policy rows, and delegated callers also need a supported role such as Security Reader. Check licensing, retention, request projection and pagination. Send `Prefer: include-unknown-enum-members` when retrieving the evolvable policy result enum. Without CA read visibility, Graph can omit `appliedConditionalAccessPolicies`. Check against the portal or another approved collection before interpreting absence. A present array without the target ID establishes only that no matching row was returned.
4. **Measure the pilot.** Within a stated time window, group eligible sign-ins by policy ID, target resource, sign-in type and pilot cohort. Keep counts for known preview outcomes, absent/unreadable rows and unknown results. State whether totals are sign-ins or unique users. Inspect expected positives and deliberate nonmatches. Use a representative time window and keep validation evidence for critical flows. Look for unexpectedly frequent `reportOnlyNotApplied` in the intended cohort and policy changes coinciding with the gap before treating coverage as lost.
5. **Respond and verify.** Compare the results to approved assignments, readiness and change records. Resolve unexplained exclusions and collection gaps before relying on the preview. Microsoft recommends testing a new report-only policy alongside existing controls. Moving an existing policy from On to Report-only removes its enforcement. For rollout, use approved pilot and recovery procedures, verify actual enforced outcomes after change, and compare resource activity separately when access to a resource is in question.

**What If** simulates conditions you supply against policies under evaluation. It is useful for reasoning about scope, but it is not a record of a real past sign-in and does not evaluate service dependencies. A report-only row comes from a real sign-in if the source is genuine. The row still does not establish what an enforced policy and changed user behavior would produce.

## 4. Approved offline lab · nine synthetic sign-ins

Download <a href="{{ '/assets/labs/review_conditional_access.py' | relative_url }}" download>review_conditional_access.py</a>. Run it with Python 3 in a dedicated work directory. It compares synthetic Graph-shaped records by policy ID. It uses no credentials, network or tenant changes.

~~~bash
python3 review_conditional_access.py
~~~

| Cases | Expected finding |
| --- | --- |
| `satisfied`, `failed-preview`, `needs-action`, `not-applied` | Same successful sign-in result across four distinct report-only results |
| `denied-elsewhere` | Overall sign-in error while the target's preview was satisfied |
| `enforced-failure` | Overall sign-in error and a recorded failure for the target policy |
| `omitted-array`, `same-name-other-id`, `future-enum` | Missing policy telemetry, missing target row and unrecognized result remain distinct |

Expect `9 controls passed.` If a check fails, compare the displayed values to the table and verify the downloaded file. In the lab, `53003` is a synthetic CA blocking error. It demonstrates that the sign-in error by itself does not select which policy caused the block. The synthetic comparison was run on Python 3.12.16 in cloud Linux. Portal access, Graph calls and tenant enforcement were reviewed from documentation.

## 5. Check your reasoning

- **A policy returns `reportOnlyFailure`, but the sign-in succeeded. Did the policy block the attempt?** Its preview recorded an unsatisfied evaluation. Inspect enforced policy rows and the sign-in result for the actual decision.
- **Does `reportOnlySuccess` prove a new MFA challenge?** No. The requirement can already be satisfied by an MFA claim. Review the sign-in's authentication details and their collection limits.
- **Are an omitted field and `reportOnlyNotApplied` equivalent?** No. The former is missing policy data. The latter is a result from a policy row that was returned.
- **Can two equal display names be joined safely?** Use the policy IDs and account for revision or recreation. The lab includes a second policy with the same name.

**Completion criterion.** Run all nine cases. For a fictional rollout summary, document one actual sign-in result, one policy's evaluation and one collection limitation, then state which evidence would justify changing the rollout.

[Previous · Entra sign-in evidence]({{ '/wiki/entra-signin-evidence/' | relative_url }}) · [Continue · Entra session revocation evidence]({{ '/wiki/entra-session-revocation-evidence/' | relative_url }})

## Official references

Reviewed December 3, 2026. Entra documentation reflects the cloud service at review. The Graph links specify the v1.0 schema.

- Microsoft Learn, [Report-only policy impact](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-report-only) (June 2026) and [Conditional Access troubleshooting](https://learn.microsoft.com/en-us/entra/identity/conditional-access/troubleshoot-conditional-access).
- Microsoft Learn, [Microsoft Graph v1.0 list signIns](https://learn.microsoft.com/en-us/graph/api/signin-list?view=graph-rest-1.0) and [appliedConditionalAccessPolicy](https://learn.microsoft.com/en-us/graph/api/resources/appliedconditionalaccesspolicy?view=graph-rest-1.0) (policy resource documentation dated December 2025).
- Microsoft Learn, [What If tool](https://learn.microsoft.com/en-us/entra/identity/conditional-access/what-if-tool) and [Conditional Access insights workbook](https://learn.microsoft.com/en-us/entra/identity/conditional-access/howto-conditional-access-insights-reporting).
