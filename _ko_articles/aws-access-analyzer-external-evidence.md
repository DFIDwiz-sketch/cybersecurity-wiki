---
title: "IAM Access Analyzer 외부 접근 · 정책 파인딩과 실제 요청 구분하기"
description: "신뢰 경계, 파인딩 상태, 분석 시각을 읽고 S3의 외부 접근 가능성을 실제 요청 기록과 대조합니다."
category: cloud
tags: [AWS, IAM Access Analyzer, CloudTrail, Amazon S3, Blue Team]
level: Beginner
updated: "2026-12-02"
translation_url: /wiki/aws-access-analyzer-external-evidence/
---

분석기가 보관 버킷에서 외부 `s3:GetObject` 접근을 보고했습니다. 외부 업체가 파일을 내려받은 걸까요? 먼저 분석기가 찾은 접근 경로를 설명하고, 로그에서 실제 요청과 처리 결과를 찾으세요.

## 1. 신뢰 경계와 두 종류의 증거 이해하기

**리소스 기반 정책**은 S3 버킷 같은 리소스에 붙는 정책입니다. **주체(principal)**는 정책 문장이 적용되는 신원이나 계정입니다. 외부 접근 분석기는 지원하는 리소스의 접근 설정을 평가해 설정된 **신뢰 영역(zone of trust)** 바깥으로 이어지는 경로를 보고합니다. 신뢰 영역은 AWS 계정 하나 또는 조직으로 설정합니다. 조직 분석기는 멤버 계정을 내부로 보지만, 단일 계정 분석기는 조직 내 다른 계정도 외부로 볼 수 있습니다. 결과를 해석하기 전에 분석기 유형, ARN, 리전, 범위를 확인하세요.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/aws-access-analyzer-external-evidence-ko.svg' | relative_url }}" width="360" height="390" alt="분석기 범위와 리소스 정책으로 외부 경로를 찾습니다. 요청 로그에서는 주체, 작업, 리소스, 결과를 따로 찾습니다. 두 기록을 시간순으로 대조합니다." />
  <figcaption>파인딩은 정책상 경로를 설명합니다. 특정 시점의 사용 여부는 요청 기록에서 확인합니다.</figcaption>
</figure>

| 증거 | 무엇을 뒷받침하나요? | 다음에 확인할 것 |
| --- | --- | --- |
| 외부 접근 파인딩 | 분석한 설정에 퍼블릭 또는 신뢰 영역 밖으로 이어지는 경로가 있음 | 리소스, 주체, 작업, 조건, 상태, 분석 시각을 확인합니다. |
| 외부 파인딩의 `isPublic: false` | 분석기가 퍼블릭으로 분류하지 않은 외부 경로 | 구체적인 외부 계정이나 주체와 조건을 확인합니다. |
| CloudTrail 요청 이벤트 | 기록된 API 호출, 요청 신원, 보고된 성공 또는 오류 | 계정·세션, 리소스나 객체 접두사, 작업과 시각을 맞춰 봅니다. |
| 일치하는 파인딩이나 요청이 없음 | 조회한 출처와 시간 범위에서 찾지 못함 | 분석 범위와 최신성, 데이터 이벤트 수집 범위를 각각 점검합니다. |

내부 접근 분석은 설정된 범위 안의 가능 경로를 다룹니다. 미사용 접근 분석은 별도 범위와 기간에 관측된 미사용 상태를 다룹니다. 이 문서의 범위는 외부 접근입니다. 분석기는 외부 계정을 보고할 수 있지만 해당 계정의 신원 정책이나 SCP를 볼 수는 없습니다. 실제 교차 계정 호출은 양쪽의 허용이 필요할 수 있고, 다른 제어에 의해 거부될 수도 있습니다.

## 2. 정상적인 업체 전달 한 건 따라가기

가상의 `archive-demo` 버킷 소유자가 계정 `222222222222`의 업체 역할에 `deliveries/` 읽기를 허용했다고 가정합니다. 외부 분석기는 파인딩에서 제공하는 버킷, 주체, 작업, 조건을 보고합니다. 버킷 소유자는 정책에서 정확한 접두사를 확인하고 승인 기록을 보존합니다. 나중에 수집 대상이었던 S3 `GetObject` 데이터 이벤트에서 일치하는 역할 세션이 `deliveries/report.csv`를 요청한 사실을 확인합니다. 그 이벤트의 결과는 해당 작업의 증거입니다. 요청한 객체나 전달 여부는 파인딩에만 의존해 판단할 수 없습니다. 전송 바이트까지 주장하려면 서비스 기록과 그 수집 한계를 대조합니다.

소유자가 승인 예외를 문서화한 뒤 파인딩을 아카이브하면 검토 상태가 바뀝니다. 권한 자체는 별도의 수명 주기를 따릅니다. 이후 파인딩을 발생시킨 권한을 제거하면 다시 분석한 뒤 `RESOLVED`가 될 수 있습니다. 전에 기록된 요청은 여전히 타임라인의 일부입니다. 관련 파인딩이나 동등한 정책 경로가 남았는지도 확인합니다.

| 상태 | 어떻게 읽나요? | 함께 확인할 증거 |
| --- | --- | --- |
| `ACTIVE` | 분석한 설정에 대한 열린 파인딩 | 현재 정책과 분석 시각을 확인합니다. |
| `ARCHIVED` | 검토 결정이나 아카이브 규칙이 적용됨 | 예외, 책임자, 만료일, 실제 정책을 확인합니다. |
| `RESOLVED` | 다시 분석한 결과 이 파인딩을 만든 접근이 더 이상 보고되지 않음 | 분석 시각, 관련 파인딩, 과거 사용 여부를 확인합니다. |

## 3. 블루팀 수집·탐지·대응

1. **분석 범위를 확인합니다.** 분석기 ARN, 유형, 신뢰 경계, 리전, 리소스 소유자와 지원 유형을 기록합니다. 외부 접근 분석은 리전별로 동작합니다. 범용 S3 버킷은 버킷과 객체 ARN의 적용 범위, 액세스 포인트 설정을 파인딩 출처 및 리소스 소유자와 맞춰 봅니다. 다른 리전에서 열거나 상태 필터가 적용된 빈 목록은 수집 범위부터 확인합니다.
2. **파인딩을 보존합니다.** ID, 리소스 ARN, `principal`, `action`, `condition`, `isPublic`, 제공될 때의 `sources`, `status`를 남깁니다. `createdAt`은 생성, `analyzedAt`은 분석, `updatedAt`은 갱신 시각입니다. API 요청 시각은 별도로 확인합니다. AWS 문서에 따르면 정책 변경 뒤 파인딩을 갱신하기까지 최대 30분이 걸릴 수 있습니다. 리소스 제어 정책(RCP) 변경 자체는 재검사를 시작하지 않으며 24시간 이내의 정기 검사에서 반영됩니다. 분석 시각과 승인된 변경 시각을 비교하고 분석 오류가 있는지 확인합니다.
3. **요청 로그 수집 범위를 검증합니다.** `GetObject` 같은 S3 객체 작업은 CloudTrail 데이터 이벤트입니다. 대상 버킷이나 접두사, 읽기 작업이 수집 선택기에 포함됐는지 확인합니다. 조사 구간의 보관과 전달 상태도 봅니다. 기본 CloudTrail 이벤트 기록은 관리 이벤트를 보여 줍니다. 객체 읽기는 설정된 데이터 이벤트 저장소에서 찾습니다. 신원이나 세션 발급자, 버킷·키, 작업, 시각, 보고된 결과를 대조합니다. 실패·성공을 분리하고 찾지 못한 결과는 검색 범위에 한정해 해석합니다.
4. **승인 범위를 벗어난 변경과 오용을 조사합니다.** 승인되지 않은 외부 주체, 넓어진 작업이나 리소스 범위, 만료된 예외를 검토합니다. 정책을 바꾸기 전에 소유자를 확인하고 승인된 절차로 수정합니다. 수정 정책과 새 분석 결과를 확인하세요. 요청 기록은 별도로 보존해 실제 활동을 조사합니다. 거부는 요청자 정책, 충족되지 않은 조건, 적용된 명시적 거부, 서비스 제한 등으로 발생할 수 있습니다. 요청의 세부 정보와 제어 기록으로 원인을 좁힙니다.

### 기존 파인딩 하나 읽기

AWS CLI v2와 승인된 자격 증명을 사용합니다. 해당 분석기에 `access-analyzer:GetFinding` 권한이 필요합니다. 승인된 환경에서 분석기 리전, ARN, 파인딩 ID를 확인하고 호출 계정과 역할도 확인하세요. 읽기 전용 응답은 조사 범위 안에 보존합니다. 이 명령은 AWS 공식 문서로 대조했습니다.

```bash
aws accessanalyzer get-finding \
  --region "$ANALYZER_REGION" \
  --analyzer-arn "$ANALYZER_ARN" \
  --id "$FINDING_ID"
```

## 4. 가상 사례 여덟 건 재생하기

본인 소유 또는 사용 승인을 받은 폴더에서 Python 3을 사용합니다. <a href="{{ '/assets/labs/aws-access-analyzer-external-evidence/analyzer-cases.csv' | relative_url }}" download="analyzer-cases.csv">analyzer-cases.csv</a>를 내려받고 아래 코드를 같은 폴더의 `review_analyzer.py`로 저장한 뒤 `python3 review_analyzer.py`를 실행하세요. CSV는 가상의 정규화 자료입니다. `coverage`는 분석기가 리소스와 경계를 포함하는지, `analysis_after_change`는 변경 이후 분석을 확인했는지 나타냅니다. `matching_request`는 이미 조사 범위와 일치하는지 확인한 결과입니다. `coverage_for_request`는 조회 출처가 해당 API와 시간 구간을 포함하는지 나타냅니다. 이 코드는 AWS 정책이나 원본 로그를 평가하지 않으며 AWS를 호출하지 않습니다.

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

| 사례 | 기대 결과 |
| --- | --- |
| `allowed_vendor`, `denied_vendor` | 두 건에 모두 경로가 보고됐으며 실제 기록의 결과는 각각 성공과 거부입니다. |
| `accepted_exception`, `removed_after_use` | 아카이브는 검토 상태입니다. 현재 해결된 경로라도 이전의 성공 기록은 남습니다. |
| `scan_pending`, `wrong_region` | 결론 전에 분석 시각과 리전 범위를 확인합니다. |
| `no_matching_finding`, `findings_error` | 검색 범위에서의 부재와 분석 오류를 구분합니다. 관련 없는 요청은 일치 근거에서 제외합니다. |

사례마다 결과가 한 줄씩 나옵니다. 파일을 열지 못하면 내려받은 폴더에서 실행하거나 CSV 경로를 넘깁니다. CSV 사본에서 `removed_after_use`의 기대 요청 결과를 `recorded-success`에서 `no-matching-record`로 바꾸고 실행하면 불일치와 종료 코드 1이 나와야 합니다. 가상 자료 재생은 실행했고 AWS 분석과 로그 동작은 문서로 확인했습니다.

## 5. 확인 문제와 완료 기준

1. **외부 파인딩으로 파일 다운로드를 확인할 수 있나요?** 파인딩으로 정책 경로를 찾고, 실제 활동은 요청·전송 기록을 대조해 판단합니다.
2. **아카이브 예외가 만료됐습니다. 무엇을 먼저 확인하나요?** 소유자, 문서화된 예외와 실제 권한 경로를 확인합니다. 정책과 파인딩은 각각의 절차로 처리합니다.
3. **정책을 바꾸고 1분 뒤에도 결과가 보이지 않습니다. 조사를 닫아도 될까요?** 분석기의 범위, 시각, 오류, 예상 갱신 시간을 확인합니다. API 요청 기록은 별도로 찾습니다.

분석기의 신뢰 경계를 설명하고, 파인딩의 주체·작업·조건을 읽고, 실제 사용이나 수집 공백을 뒷받침할 자료를 구분할 수 있다면 학습을 마쳤습니다.

## 공식 참고자료

검토일은 **2026-12-02**입니다. 검토 시점의 AWS 외부 접근 파인딩, AWS CLI v2의 읽기 전용 조회, S3 요청 기록을 다룹니다. 지원 기능과 리소스 범위는 변경될 수 있습니다.

- [AWS IAM · Access Analyzer findings](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-findings.html)
- [AWS IAM · How findings work](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-concepts.html)
- [AWS IAM · Regional analyzer setup](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-getting-started.html)
- [AWS CLI v2 · get-finding and output fields](https://docs.aws.amazon.com/cli/latest/reference/accessanalyzer/get-finding.html)
- [AWS IAM · Cross-account policy evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic-cross-account.html)
- [AWS CloudTrail · Logging data events](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html)
- [AWS S3 · CloudTrail events](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)

[이전 · AWS 역할과 CloudTrail]({{ '/ko/wiki/aws-iam-role-evidence/' | relative_url }}) · [다음 · S3 퍼블릭 액세스 제어]({{ '/ko/wiki/s3-block-public-access-evidence/' | relative_url }}) · [S3 객체 읽기 증거 비교]({{ '/ko/wiki/s3-object-read-evidence/' | relative_url }})
