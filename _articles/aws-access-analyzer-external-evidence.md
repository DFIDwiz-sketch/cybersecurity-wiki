---
title: "IAM Access Analyzer External Access · From Policy Finding to Request Evidence"
description: "Read the trust boundary, finding status and analysis time, then correlate potential S3 access with recorded requests."
category: cloud
tags: [AWS, IAM Access Analyzer, CloudTrail, Amazon S3, Blue Team]
level: Beginner
updated: "2026-12-02"
translation_url: /ko/wiki/aws-access-analyzer-external-evidence/
---

An analyzer reports external `s3:GetObject` access to an archive bucket. Did the vendor download a file? First explain the access path the analyzer found. Then look for an actual request and outcome in the logs.

## 1. Identify the trust boundary and the two kinds of evidence

A **resource-based policy** is attached to a resource, such as an S3 bucket. Its **principal** is the identity or account to which a statement applies. An external-access analyzer reasons over supported resource access configurations and reports paths that cross its chosen **zone of trust**. The zone can be one AWS account or an organization. An organization analyzer treats member accounts as inside the boundary, while an account analyzer can flag another member account as external. Verify the analyzer type, ARN, Region, and scope before interpreting the result.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/aws-access-analyzer-external-evidence.svg' | relative_url }}" width="360" height="390" alt="Read the analyzer scope and resource policy to identify an external path. Separately, use request logs to find the actor, action, resource and outcome. Combine the two records on a timeline." />
  <figcaption>The finding describes a policy path. Request telemetry supplies evidence of use at a particular time.</figcaption>
</figure>

| Evidence | What it supports | What to verify next |
| --- | --- | --- |
| External finding | A public or outside-scope path in the analyzed configuration | Review resource, principal, action, conditions, status and analysis time. |
| `isPublic: false` on an external finding | The documented finding is outside the zone without the analyzer classifying it as public | Check the specific outside account or principal, and any conditions. |
| CloudTrail request event | A recorded API call, identity and reported success or error | Match account or session, resource or relevant object prefix, operation and time. |
| No matching finding or request | An absence in the selected sources and time window | Confirm analyzer coverage and freshness separately from data-event logging coverage. |

Internal-access findings address possible paths inside the configured scope. Unused-access findings address observed inactivity in their own configured scope and period. This chapter uses an external-access analyzer. The analyzer can report an outside account without having visibility into that account's identity policies or SCPs. A specific cross-account authorization can still require a permit on both sides and be blocked by other controls.

## 2. Follow one normal vendor delivery

In this fictional example, the owner of `archive-demo` authorizes a vendor role in account `222222222222` to read `deliveries/`. The external analyzer reports the bucket, principal, action and conditions available in the finding. The bucket owner confirms the exact prefix in the policy and preserves the approval. A covered S3 `GetObject` data event later records a request for `deliveries/report.csv` by the matching assumed-role session. Its outcome provides evidence of that operation. The finding alone cannot establish which object was requested or whether it was delivered. For claims about transferred bytes, corroborate with available service telemetry and its collection limits.

If the owner archives a finding after documenting an exception, the archive changes its review status. The authorization has its own lifecycle. If the owner later removes the permission that produced the finding, reanalysis can mark it `RESOLVED`. A previously recorded request still belongs in the timeline. Also check for other findings or equivalent policy paths.

| Status | Read it as | Evidence needed |
| --- | --- | --- |
| `ACTIVE` | Open finding for the analyzed configuration | Review the current policy and scan time. |
| `ARCHIVED` | A review decision or archive rule applied | Check the exception, its owner, expiry and actual policy. |
| `RESOLVED` | The access that generated this finding is no longer reported after analysis | Check the analyzed time, related findings and evidence of earlier use. |

## 3. Collect, detect and respond

1. **Verify scope.** Identify analyzer ARN, type, trust boundary, Region, resource owner and supported resource type. External analysis is Regional. For a general-purpose S3 bucket, match the bucket and object ARN scope and any access-point configuration to the finding sources and owner. A blank console in another Region or under a filtered status is a coverage question.
2. **Preserve the finding.** Record ID, resource ARN, `principal`, `action`, `condition`, `isPublic`, `sources` when present, and `status`. Preserve `createdAt`, `analyzedAt` and `updatedAt` separately. None of these timestamps is a request time. AWS currently documents up to 30 minutes to update a finding after a policy modification. An RCP change does not trigger a rescan by itself and is evaluated on a periodic scan within 24 hours. Compare analysis time with the approved policy change and check any analysis error.
3. **Verify request coverage.** S3 object operations such as `GetObject` are CloudTrail data events. Confirm that collection selected the relevant bucket or prefix and reads, and that retention and delivery cover the interval. The default CloudTrail event history shows management events. Search the configured data-event destination for object reads. Compare the identity or session issuer, bucket/key, action, time and reported outcome. Keep failed and successful requests distinct. A query with no matching record supports only the searched scope.
4. **Respond to drift and potential misuse.** Flag unapproved outside principals, wider action or resource scope, or an expired exception. Verify ownership before changing policy. Use the approved change process, verify the revised policy and wait for a fresh analysis. Separately preserve request records and investigate actual activity. A denied request may reflect the requester’s policy, an unmet condition, an applicable explicit deny or a service restriction. Use the request details and control records to locate the restriction.

### Read one existing finding

Run this read-only command with AWS CLI v2, approved credentials with `access-analyzer:GetFinding` on the analyzer, and the analyzer Region, ARN and finding ID from the approved environment. Check the caller account and role before collection. Preserve the raw response within the investigation boundary. The example is documented and was reviewed without calling AWS.

```bash
aws accessanalyzer get-finding \
  --region "$ANALYZER_REGION" \
  --analyzer-arn "$ANALYZER_ARN" \
  --id "$FINDING_ID"
```

## 4. Replay eight offline cases

Use Python 3 in a directory you own or have approval to use. Download <a href="{{ '/assets/labs/aws-access-analyzer-external-evidence/analyzer-cases.csv' | relative_url }}" download="analyzer-cases.csv">analyzer-cases.csv</a>, save the code as `review_analyzer.py` beside it, and run `python3 review_analyzer.py`. The CSV is normalized and fictional. `coverage` means the analyzer covered the resource and boundary. `analysis_after_change` represents a verified post-change analysis. `matching_request` already encodes a scoped correlation. `coverage_for_request` means the sources searched cover the requested API and interval. This code does not evaluate AWS policies, infer scope from raw logs, or query AWS.

```python
import csv
from pathlib import Path
import sys

POLICY = {
    "ACTIVE": "reported-path",
    "ARCHIVED": "archived-review",
    "RESOLVED": "resolved-path",
}


def policy_evidence(row):
    if row["coverage"] != "yes" or row["status"] == "ERROR":
        return "analyzer-coverage-gap"
    if row["status"] == "NONE":
        return "no-matching-finding"
    if row["analysis_after_change"] != "yes":
        return "recheck-scan"
    return POLICY[row["status"]]


def request_evidence(row):
    outcome = row["matching_request"]
    if outcome == "success":
        return "recorded-success"
    if outcome == "denied":
        return "recorded-denial"
    if outcome not in {"none", "other"}:
        raise ValueError(f"Unknown request outcome: {outcome}")
    if row["coverage_for_request"] != "yes":
        return "request-coverage-gap"
    return "no-matching-record"


def main(path):
    with path.open(newline="", encoding="utf-8") as fixture:
        rows = list(csv.DictReader(fixture))
    if not rows:
        raise SystemExit("Empty exercise fixture")
    for row in rows:
        observed = (policy_evidence(row), request_evidence(row))
        expected = (row["expected_policy"], row["expected_request"])
        if observed != expected:
            raise SystemExit(f'{row["case"]}: expected {expected}, observed {observed}')
        print(f'{row["case"]}: {observed[0]} / {observed[1]}')


if __name__ == "__main__":
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("analyzer-cases.csv")
    main(path)
```

| Cases | Expected distinction |
| --- | --- |
| `allowed_vendor`, `denied_vendor` | Both have a reported path. The recorded outcomes differ. |
| `accepted_exception`, `removed_after_use` | Archive is a review status. A resolved path can coexist with an earlier observed success. |
| `scan_pending`, `wrong_region` | Inspect scan time and region coverage before drawing a policy conclusion. |
| `no_matching_finding`, `findings_error` | Keep an absence in the searched scope distinct from an analyzer error. An unrelated request cannot supply a match. |

Expect one result per case. If the file cannot be opened, run in the download folder or pass its path. In a copy, change the expected request outcome in `removed_after_use` from `recorded-success` to `no-matching-record`. The checker should report the mismatch with exit status 1. The local replay was executed. AWS analysis and log behavior were checked against documentation.

## 5. Check your understanding

1. **Can a finding prove a file was downloaded?** Use request and transfer evidence to establish the activity. The finding supplies the policy path.
2. **An archive exception expired. What should be checked first?** Review ownership, the documented exception and the effective path. Then handle the policy and finding through their respective mechanisms.
3. **A result is missing one minute after a policy change. Is the investigation done?** Check analyzer scope, analysis time, errors and expected scan timing. Query the API telemetry independently.

Complete the chapter when you can state the configured boundary, describe a finding’s principal/action/conditions, and show what evidence supports use or a coverage gap.

## Official references

Reviewed **2026-12-02**. Scope is AWS external-access findings, AWS CLI v2 read-only retrieval and S3 request telemetry at review time. Product capabilities and supported resources can change.

- [AWS IAM · Access Analyzer findings](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-findings.html)
- [AWS IAM · How findings work](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-concepts.html)
- [AWS IAM · Regional analyzer setup](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-getting-started.html)
- [AWS CLI v2 · get-finding and output fields](https://docs.aws.amazon.com/cli/latest/reference/accessanalyzer/get-finding.html)
- [AWS IAM · Cross-account policy evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic-cross-account.html)
- [AWS CloudTrail · Logging data events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html)
- [AWS S3 · CloudTrail events](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)

[Previous · AWS roles and CloudTrail]({{ '/wiki/aws-iam-role-evidence/' | relative_url }}) · [Next · S3 public-access controls]({{ '/wiki/s3-block-public-access-evidence/' | relative_url }}) · [Compare S3 object read evidence]({{ '/wiki/s3-object-read-evidence/' | relative_url }})
