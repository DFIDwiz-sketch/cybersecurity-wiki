---
title: "Splunk 데이터 모델 가속 · tstats에서 0건이 나오는 이유"
description: "원본 검색, 현재 데이터 모델, 가속 요약의 결과를 대조해 관측 공백과 실제 무활동을 구분합니다."
category: blue-team
tags: [Splunk, Data Model Acceleration, CIM, Blue Team, Detection Engineering, SIEM]
level: Intermediate
updated: "2026-12-02"
translation_url: /wiki/splunk-data-model-coverage/
---

예약 로그인 탐지가 0건을 반환했는데 같은 시간대의 원본 인덱스에서는 시험 로그인 한 건을 찾았습니다. 어떤 데이터를 조회했는지에 따라 이런 차이가 생길 수 있습니다. 같은 시간과 같은 이벤트 집합을 기준으로 검색 가능한 원본, 데이터 모델에 들어가는 이벤트, 실제로 조회되는 가속 요약을 차례로 확인하세요. 검색 화면이 낯설다면 [Splunk로 시작하는 로그 조사]({{ '/ko/wiki/splunk-basics/' | relative_url }})를 먼저 읽어 보세요.

## 1. 각 검색이 어떤 데이터를 볼 수 있나요?

**데이터 모델**은 이벤트를 고르는 조건과 검색에 사용할 필드를 데이터셋으로 정의합니다. **루트 데이터셋**은 `tstats FROM datamodel`에서 지정하는 최상위 데이터셋입니다. Splunk의 **CIM**(Common Information Model)은 서로 다른 출처의 로그를 공통 필드와 태그로 표현합니다. 인덱스에 있는 로그라도 모델 조건에 필요한 태그나 필드 매핑이 빠지면 데이터셋에 들어가지 않을 수 있습니다. **데이터 모델 가속**은 지원되는 검색이 더 빨리 집계할 수 있도록 TSIDX라는 별도 색인 구조에 요약을 만듭니다. 설정한 요약 기간은 목표 범위입니다. 실제로 어디까지 조회되는지는 요약 작업이 끝났는지, 과거 구간의 보존과 소급 요약은 어디까지 됐는지, 그 요약이 현재 모델 정의를 반영하는지에 따라 달라집니다.

| 검색 또는 조건 | 어떤 데이터를 보나요? | 0건을 어떻게 읽나요? |
|---|---|---|
| 원본 검색 | 승인된 인덱스에서 지정한 출처·필터·시간 조건에 맞는 레코드 | 해당 검색 결과에 일치 레코드가 없습니다. 원본 생성과 수집 범위는 별도로 확인합니다. |
| `tstats summariesonly=false` | 지정한 모델과 데이터셋의 결과. 지원되는 경우 현재 요약과 요약되지 않은 적격 데이터를 사용합니다. | 선택한 모델과 검색 조건에 일치하는 결과가 없습니다. 필터, 이벤트 매핑과 검색 완료 여부를 확인합니다. |
| `tstats summariesonly=true` | 모델 가속 요약에서 조회 가능한 결과 | 요약에서 일치 레코드를 반환하지 않았습니다. 이벤트가 없는 시간일 수도 있고, 요약이 없거나 일부만 만들어졌을 수도 있습니다. |
| 모델 조건을 변경한 뒤 | 이전 요약 디렉터리는 예전 정의로 만들어졌을 수 있습니다. | 비교할 때는 `allow_old_summaries=false`를 유지합니다. 이전 요약을 포함하면 두 정의의 결과가 섞일 수 있습니다. |

## 2. 한 구간에서 세 결과를 비교하세요

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/splunk-data-model-coverage-ko.svg' | relative_url }}" width="360" height="322" alt="고정된 시험 구간에서 원본 로그인 23건과 현재 모델 결과 23건이 보이지만 요약 전용 검색은 0건입니다. 세 검색이 같은 이벤트 집합을 대상으로 했는지 확인하고 요약 범위를 점검합니다.">
  <figcaption>한 시험 구간, 같은 이벤트 집합의 가상 수치입니다. 원본과 모델은 일치하고 가속 요약에 공백이 있습니다.</figcaption>
</figure>

가상 실습에서 09:10–09:15 UTC에 승인된 `auth_lab` 인덱스에 합성 로그인 기록 23건이 있으며, 모두 CIM Authentication 루트에 들어가도록 설계했습니다. 미요약 데이터도 조회하는 모델 검색에서 23건이 나왔지만 요약 전용 검색은 그 구간의 행을 반환하지 않았습니다. 세 작업은 모두 완료됐고 일부 결과만 나왔다는 경고도 없었습니다. 검색 범위를 맞췄다면 요약 공백과 일치하는 관측입니다. 가속 상태를 확인하고 요약이 준비된 뒤 같은 구간을 다시 조회하세요. 미요약 데이터도 조회한 결과가 0건이었다면 해당 이벤트가 모델에 들어갔는지부터 확인합니다.

CIM을 설치한 Splunk Enterprise 10.6에서 읽기 전용으로 비교하려면 승인된 시험 인덱스와 조회 권한이 있는 루트 데이터셋을 사용하세요. 세 검색에 동일한 절대 시간 범위와 표시 시간대를 적용하고 이미 끝난 5분 구간을 고릅니다. 가상 `lab:auth` 소스에는 해당 구간에 모델 조건을 충족할 것으로 기대하는 이벤트만 있어야 합니다. 실제 시험 인덱스와 소스 유형에 맞게 검색식을 수정하세요. 원본 검색은 CIM 태그와 독립적으로 기대 집합을 셉니다.

```spl
index=auth_lab sourcetype=lab:auth
| bin _time span=5m
| stats count AS raw_count BY _time
```

```spl
| tstats summariesonly=false allow_old_summaries=false count AS model_count
  FROM datamodel=Authentication.Authentication
  WHERE index=auth_lab BY _time span=5m
```

두 번째 검색에서 `summariesonly=true`와 `summary_count`를 지정해 한 번 더 실행합니다. 같은 인덱스에 다른 인증 소스가 있다면 세 검색의 이벤트 범위를 먼저 맞추세요. 시간 구간에 행이 없을 때는 정상 완료 후 결과가 없는 경우와 작업이 미완료되거나 오류가 난 경우를 구분하세요. 대시보드에서 빈칸을 모두 0으로 채우면 이 차이가 가려질 수 있습니다.

## 3. 빠진 단계를 찾아 대응하세요

1. **비교 조건을 증명합니다.** 원본 이벤트 ID 또는 승인된 시험 표식, 원래 이벤트 시각과 시간대, 인덱스와 소스 유형, 색인 시각을 보존하세요. 검색 시작·종료 시각, 모델과 루트 이름, 모델 조건, 앱과 역할, 검색식과 작업 결과도 기록합니다. 예상한 검색 피어가 모두 응답했는지 확인하세요. 색인이나 요약이 실행 중이라 집합이 바뀌었다면 수집이 안정된 구간에서 다시 비교합니다. 최근 몇 분만 다르면 가속에 원인을 돌리기 전에 [이벤트 시각과 색인 시각]({{ '/ko/wiki/incident-timeline-evidence/' | relative_url }})을 보세요.
2. **원본과 모델이 다르면 모델 포함 조건을 확인합니다.** 인덱스 범위, 루트·하위 데이터셋 조건, CIM 태그, 필드 추출·별칭, 앱의 공유 설정과 검색 역할을 확인하세요. 알려진 표식을 원본에서 찾아 기대한 값과 실제 값을 대조합니다. 필드가 비어 있는 이벤트에 추가 필터나 그룹 조건을 적용해도 건수가 바뀔 수 있습니다. 미요약 데이터를 포함해도 모델 조건을 만족하지 않는 이벤트는 모델 검색에 들어오지 않습니다.
3. **현재 모델과 요약이 다르면 요약 쪽을 확인합니다.** 요약 기간과 과거 구간을 채우는 백필 범위에 해당 시간이 들어가는지 보세요. 모델 담당자와 가속 상태, 재생성 이력과 검색 오류를 확인합니다. 최근 구간은 요약 지연을, 모델 변경 직후라면 현재 정의의 요약이 실제로 조회 가능해진 시점을 확인하세요. 고정된 구간을 다시 실행해 결과가 수렴하는지 기록합니다. 요약 공백 하나로 입력이 중단됐거나 수집이 방해받았다고 단정할 수 없습니다.
4. **탐지 영향 범위를 확인합니다.** 매핑 결함이 있으면 정상적으로 색인된 이벤트도 모델 기반 규칙에 빠질 수 있습니다. 중요한 탐지가 공백 동안 요약만 사용했다면 담당자와 시간 범위를 정해 미요약 데이터를 포함하거나 승인된 원본 인덱스에서 재검토하세요. 구간이 겹쳐 같은 경보를 재처리할 때는 안정적인 이벤트 식별자를 대조합니다. 운영 기본값을 바꾸기 전에 시험 환경에서 검증하세요. 검색 범위를 넓히면 비용이 늘 수 있습니다. 비인가 변경이 의심되면 감사 기록과 승인된 변경 이력을 대조한 뒤 대응합니다. [탐지 규칙 검증 입문]({{ '/ko/wiki/detection-validation/' | relative_url }})

## 4. 오프라인 실습 · 가상 결과 여덟 세트

Python 3 사용이 승인된 환경에서 <a href="{{ '/assets/labs/splunk-data-model-coverage/coverage-counts.csv' | relative_url }}" download>coverage-counts.csv</a>를 받으세요. 각 행은 안정된 구간 하나의 가상 건수입니다. 각 사례의 완료된 검색들은 모두 같은 집합을 대상으로 했다고 가정합니다. 빈칸은 값을 모른다는 뜻이고, 0은 정상 완료 후 일치 결과가 없다는 뜻입니다. 실습은 다음에 살펴볼 증거를 표시하는 도구이며 실제 Splunk 검색 엔진은 실행하지 않습니다.

코드를 CSV 옆에 `review_coverage.py`로 저장한 뒤 `python3 review_coverage.py coverage-counts.csv`를 실행하세요.

```python
import csv
import sys


def compare(row):
    fields = ("raw_count", "model_count", "summary_count")
    if any(row[field] == "" for field in fields):
        return "incomplete-search-evidence"
    raw, model, summary = (int(row[field]) for field in fields)
    if min(raw, model, summary) < 0:
        raise ValueError("counts must be nonnegative")
    if summary > model or model > raw:
        return "recheck-comparison"
    if raw == 0:
        return "no-matches-in-scope"
    if model < raw and summary < model:
        return "check-model-and-summary"
    if model < raw:
        return "check-model-scope"
    if summary < model:
        return "check-summary-coverage"
    return "counts-agree"


with open(sys.argv[1], newline="", encoding="utf-8") as file:
    results = [(row["case"], compare(row)) for row in csv.DictReader(file)]
for case, result in results:
    print(case, result)
```

| 사례 | 기대 라벨 | 다음 확인 지점 |
|---|---|---|
| covered | `counts-agree` | 판단이 특정 이벤트에 달려 있다면 표식도 대조합니다. 서로 다른 이벤트가 섞여도 합계는 같을 수 있습니다. |
| summary-gap, partial-summary | `check-summary-coverage` | 해당 시간에 현재 정의의 요약을 조회할 수 있는지 확인합니다. |
| mapping-gap | `check-model-scope` | 이벤트 태그와 모델 조건을 확인합니다. |
| both-gaps | `check-model-and-summary` | 같은 집합을 기준으로 모델과 요약 양쪽의 누락을 확인합니다. |
| empty | `no-matches-in-scope` | 완료된 세 검색에 일치 결과가 없습니다. 원래 활동이 예상됐다면 소스를 별도로 확인합니다. |
| unverified | `incomplete-search-evidence` | 완료되지 않은 작업부터 확인한 뒤 판단합니다. |
| scope-mismatch | `recheck-comparison` | 시각, 역할, 검색 조건과 각 작업이 조회한 시점을 다시 맞춥니다. |

empty와 unverified가 같은 라벨로 나오면 빈 필드를 언제 숫자로 변환했는지 보세요. 대조군을 만들려면 CSV 복사본의 첫 원본 건수를 `-1`로 바꿉니다. 스크립트는 라벨을 출력하기 전에 0이 아닌 상태로 종료해야 합니다. 공개 CSV 8행과 잘못된 건수 대조군은 Python에서 실행 검증했습니다. SPL과 제품 동작은 공식 문서로 검토했습니다.

## 5. 확인 문제와 완료 기준

1. **요약 전용 검색은 비었지만 미요약 데이터까지 조회하니 표식이 보입니다. 로그 전송이 멈췄나요?** 해당 표식은 모델에서 조회됐습니다. 요약 범위와 작업 상태부터 확인하세요. 다른 기록의 수집 여부는 입력과 원본에서 확인합니다.
2. **원본에는 17건, 두 모델 검색에는 0건입니다. 요약 기간을 넓히면 될까요?** 먼저 세 검색의 범위가 같은지와 모델 포함 조건을 확인하세요. 요약 범위를 넓혀도 모델에 들어오지 않는 이벤트가 포함되지는 않습니다.
3. **세 결과의 건수가 같습니다. 특정 로그인 실패가 들어 있다고 볼 수 있나요?** 각각의 관련 결과에서 같은 이벤트 식별자나 시험 표식을 찾으세요. 건수만 같으면 같은 이벤트라는 근거는 부족합니다.

여덟 사례의 라벨과 잘못된 건수 오류를 재현하세요. 요약 공백, 모델 포함 문제, 검색 미완료를 구분하려면 각각 어떤 자료가 추가로 필요한지 설명할 수 있으면 완료입니다.

## 공식 참고자료

2026년 12월 2일 검토했습니다. SPL 예시는 아래 Splunk Enterprise 10.6 문서를 기준으로 작성했습니다. 실제 설치된 CIM 릴리스와 배포에서 지원 기능과 필드 매핑을 확인하세요.

- Splunk Enterprise 10.6의 명령 구문과 요약 옵션, 2026년 9월 문서. [tstats 검색 레퍼런스](https://help.splunk.com/en/splunk-enterprise/spl-search-reference/10.6/search-commands/tstats)
- Splunk Enterprise 10.6과 Cloud의 요약·백필 범위, 앱 문맥과 요약 전용 검색, 2026년 9월 문서. [Enterprise 데이터 모델 가속](https://help.splunk.com/en/splunk-enterprise/manage-knowledge-objects/knowledge-management-manual/10.6/use-data-summaries-to-accelerate-searches/accelerate-data-models), [Cloud 데이터 모델 가속](https://help.splunk.com/en/splunk-cloud-platform/manage-knowledge-objects/knowledge-management-manual/10.6/use-data-summaries-to-accelerate-searches/accelerate-data-models)
- Enterprise Security 8.4의 Authentication 모델 검색 예시와 필드, 2026년 2월 문서. [Splunk AI Toolkit 문제 해결](https://help.splunk.com/en/splunk-enterprise-security-8/administer/8.4/splunk-ai-toolkit/splunk-ai-toolkit-troubleshooting-in-splunk-enterprise-security)
