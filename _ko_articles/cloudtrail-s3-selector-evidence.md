---
title: "CloudTrail S3 데이터 이벤트 선택기 · 객체 읽기 로그 누락 조사"
description: "S3 읽기 요청이 트레일의 수집 범위에 포함됐는지 확인하고, 수집 설정과 전달·검색에서 생긴 공백을 구분합니다."
category: cloud
tags: [AWS, Amazon S3, CloudTrail, Cloud Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-04"
translation_url: /wiki/cloudtrail-s3-selector-evidence/
---

**학습 목표.** Amazon S3 객체 읽기 기록이 보이지 않을 때 어디를 검색해야 하는지 설명합니다. 사고 시점의 수집 범위를 재구성하고 설정, 전달, 검색 중 어느 단계에서 공백이 생겼는지 확인할 증거를 찾습니다. 기록을 확보한 뒤에는 [S3 객체 읽기와 전송 바이트 조사]({{ '/ko/wiki/s3-object-read-evidence/' | relative_url }})로 이어집니다.

## 1. 지금 어느 기록을 조회하고 있나요?

**관리 이벤트**는 버킷 정책 변경과 같이 클라우드 구성이나 관리에 관한 작업을 기록합니다. **데이터 이벤트**는 지원되는 S3 `GetObject`처럼 리소스의 데이터에 대해 수행한 작업을 기록합니다. **트레일**은 선택한 CloudTrail 기록을 정해진 목적지로 보내는 수집 설정입니다. **이벤트 선택기**는 그 트레일의 수집 대상이 무엇인지 정하는 규칙입니다.

| 조회 위치 | 찾을 수 있는 기록 | 결과가 비었을 때 확인할 범위 |
| --- | --- | --- |
| CloudTrail 이벤트 기록(Event history) | 해당 계정과 리전의 최근 90일 관리 이벤트 | 데이터 이벤트, 다른 계정·리전의 기록과 그보다 오래된 활동 |
| 트레일이 전달하는 S3 로그 목적지 | 로깅 중인 트레일에서 선택 후 전달·보관된 이벤트 파일 | 선택기 불일치, 로깅 중단, 전달 오류, 보관 파일 누락 |
| CloudTrail Lake 또는 후속 SIEM | 해당 저장소가 수집·가져오기·보존한 기록 | 수집 또는 적재 공백, 필드·시각 불일치, 조회 범위 부족 |

이벤트 기록과 트레일·이벤트 데이터 저장소의 설정은 독립적입니다. 최근 관리 이벤트를 조회하는 `LookupEvents` API에서는 S3 데이터 이벤트를 가져올 수 없습니다. 트레일과 이벤트 데이터 저장소는 기본 설정으로 데이터 이벤트를 수집하지 않습니다. 이 장은 범용 S3 버킷을 수집하는 트레일을 기준으로 설명합니다. 다른 리소스 유형은 해당 제품 문서를 확인하세요.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/cloudtrail-s3-selector-evidence-ko.svg' | relative_url }}" alt="지원되는 이벤트가 트레일의 수집 조건과 일치하면 로그 전달 단계로 넘어갑니다. 분석가는 원본 전달과 적재, 검색을 확인합니다.">
  <figcaption>각 단계를 따로 확인하세요. 선택기 일치는 설정상 수집 범위를 보여 주고, 전달된 원본은 실제 수집을 뒷받침합니다.</figcaption>
</figure>

## 2. 승인된 읽기 한 건 따라가기

응용 프로그램이 가상 버킷 `example-audit-lab`에서 `reports/weekly.csv`를 읽는다고 가정합시다. 프로그램은 요청 시각, 객체 키와 요청 ID를 기록합니다. 보안팀은 당시 로깅 중이었고 해당 계정과 리전을 대상으로 하는 트레일의 목적지에서 S3 데이터 이벤트를 찾습니다.

트레일에는 **고급 이벤트 선택기**가 두 개 있습니다. 첫째는 관리 이벤트를 수집합니다. 둘째는 보고서 읽기를 수집합니다. 아래 표는 두 번째 선택기의 조건입니다. **ARN(Amazon Resource Name)**은 AWS가 리소스를 식별하는 이름입니다. S3 객체 ARN에는 버킷 이름과 키가 들어갑니다. `reports` 뒤의 슬래시까지 접두사로 쓰면 `reports-old/`처럼 앞부분이 비슷한 이름은 일치하지 않습니다.

| 필드 | 연산자와 값 | 쓰임 |
| --- | --- | --- |
| `eventCategory` | Equals `Data` | 데이터 이벤트 범주 선택 |
| `resources.type` | Equals `AWS::S3::Object` | 범용 S3 객체 리소스 유형 선택 |
| `eventName` | Equals `GetObject` | 지정한 API 작업 포함 |
| `readOnly` | Equals `true` | 읽기 작업 포함. API 설정에서는 문자열 `"true"` 사용 |
| `resources.ARN` | StartsWith `arn:aws:s3:::example-audit-lab/reports/` | 대상 버킷과 객체 키 접두사로 제한 |

이런 포함 조건을 쓰는 선택기에서는 한 선택기 안의 조건을 모두 충족해야 합니다. 트레일에 선택기가 여럿이면 그중 하나와 일치해도 설정상 수집 대상입니다. 관리 이벤트는 표의 두 번째 선택기에는 맞지 않아도 첫 번째 선택기를 통과할 수 있습니다. `StartsWith`는 문자열의 앞부분을 비교합니다. `*`는 와일드카드로 해석되지 않습니다. 트레일은 기본 선택기와 고급 선택기 중 한 방식만 사용합니다. 승인된 방식 전환에서도 이전 설정이 대체되므로 필요한 관리 이벤트와 다른 데이터 수집 범위를 함께 확인하세요.

데이터 이벤트를 확보하면 `eventTime`, `awsRegion`, `recipientAccountId`, `eventID`, `requestID`, `userIdentity`, 리소스 식별자와 기록된 `errorCode`를 보존합니다. 응용 프로그램 기록과 대조할 때는 확보한 식별자와 시각, 리소스를 함께 확인하세요. 선택기 일치는 수집 범위에 관한 근거입니다. 요청 성공 여부나 데이터 반환 여부는 이벤트 결과와 다른 기록으로 확인합니다.

## 3. 블루팀 수집·탐지·대응

1. **계정, 리전과 시각 범위를 정합니다.** 확인된 경우 요청자, 버킷 소유자, 객체 키, UTC 시간대와 요청 ID를 기록합니다. 조사에 맞는 리전과 계정의 증거를 조회합니다. 계정 간 요청은 각 설정이 일치할 때 요청자와 리소스 소유자 양쪽에 기록될 수 있습니다. 한쪽 기록으로 다른 쪽의 전체 상황을 설명할 수는 없습니다.
2. **사고 시점 구성을 재구성합니다.** 보관된 스냅샷, 감사 이벤트와 승인된 변경 내역에서 트레일 범위, 선택기와 로깅 상태를 확인합니다. 현재 설정은 현재 시점의 관측입니다. 리소스 유형, ARN 접두사와 이벤트 이름을 비교하고 다른 선택기나 트레일이 해당 범위를 수집했는지도 확인합니다.
3. **원본이 전달됐는지 확인합니다.** 대상 S3 목적지, 계정 및 리전별 경로, 전달 시각과 보존 범위를 확인하세요. CloudTrail 파일명의 시각은 전달 시각이고 JSON 내부의 `eventTime`은 활동 시각을 찾는 데 쓰입니다. 설정상 일치한 기록이 실제로 도착했는지 별도로 확인합니다. 파일을 찾은 뒤에는 [CloudTrail 로그 무결성 조사]({{ '/ko/wiki/cloudtrail-log-integrity/' | relative_url }})를 참고하세요.
4. **SIEM과 원본을 대조합니다.** 같은 경로에서 수집한 인접 이벤트의 원본과 적재 시각, 이벤트 시각 매핑, 파서 필드를 비교합니다. 이벤트 식별자가 있다면 그 값으로 검색합니다. 원본에는 있고 SIEM에는 없으면 전달, 파싱, 인덱싱과 보존을 확인합니다.
5. **확인된 수집 범위 변경에 대응합니다.** `PutEventSelectors`, `UpdateTrail`, `StopLogging` 같은 변경 이벤트의 수행 주체와 대상, 시간대를 승인 내역과 대조합니다. 승인된 설정 기준을 보관하고 수집 범위 이탈, 로깅 중단과 전달 오류를 별도의 관리 이벤트 감시 경로에서 탐지합니다. 비용이나 수집 목적 때문에 범위를 바꾸기도 하고, 승인되지 않은 변경으로 공백이 생길 수도 있습니다. 사고 절차에 따라 복구하기 전에 영향 시간대, 남아 있는 변경 기록과 설정 근거를 보존하세요.

**제품 변경 시점.** 검토일 기준 AWS는 이미 S3 데이터 이벤트를 수집하는 트레일에 S3 수명 주기 및 S3 인증 실패 이벤트 두 유형을 2026년 12월 21일부터 전달할 예정이라고 안내합니다. 검토 시점에는 적용 전입니다. 아래 `GetObject` 실습은 별도의 기존 이벤트를 사용합니다. 실제 사건 날짜에는 공급자 문서에서 적용 범위와 비용을 다시 확인하세요. [AWS 데이터 이벤트 안내](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html)

### 승인된 계정에서 현재 설정을 읽기 전용으로 확인하기

AWS CLI v2와 트레일에 대한 `cloudtrail:GetEventSelectors`, `cloudtrail:GetTrailStatus` 권한이 있는 승인된 신원이 필요합니다. 예시 ARN은 실제 트레일 ARN으로 바꾸고 선택기 조회에 트레일 홈 리전을 사용하세요. 로깅 상태 응답은 리전별입니다. 필요한 경우 같은 ARN으로 영향을 받은 리전도 따로 조회하고 응답과 리전을 함께 기록합니다.

```bash
trail='arn:aws:cloudtrail:us-east-2:123456789012:trail/ExampleAuditTrail'
aws cloudtrail get-event-selectors --trail-name "$trail" --region us-east-2
aws cloudtrail get-trail-status --name "$trail" --region us-east-2
```

첫 응답에서 `EventSelectors` 또는 `AdvancedEventSelectors`를 확인합니다. 두 번째 응답에서는 `IsLogging`, 시각과 반환된 `LatestDeliveryError`를 확인합니다. 각 시각을 조사 시간대와 비교하세요. 현재 명령 성공과 정상 상태로 과거의 수집 연속성까지 확인할 수는 없습니다. 권한·ARN·리전 오류가 있으면 승인된 프로필, 전체 ARN과 리전을 확인한 뒤 결과를 해석하세요.

## 4. 오프라인 실습 · 가상 사례 여덟 건

본인이 관리하는 디렉터리에 <a download href="{{ '/assets/labs/cloudtrail-s3-selector-evidence/selector-cases.json' | relative_url }}">selector-cases.json</a>과 <a download href="{{ '/assets/labs/cloudtrail-s3-selector-evidence/review-selectors.py' | relative_url }}">review-selectors.py</a>를 저장합니다. JSON은 가상 선택기와 이벤트 발췌본으로 구성됩니다. 사례당 관련 리소스 유형과 ARN 하나씩을 한 행에 정리했습니다. Python 3 스크립트는 자격 증명과 네트워크를 사용하지 않습니다.

```bash
python3 review-selectors.py
```

| 사례 | 기대 출력 | 이유 |
| --- | --- | --- |
| `read-in-scope` | `in-scope` | 읽기 선택기의 모든 조건과 일치 |
| `reported-denial` | `in-scope` | 가상 발췌본의 필드는 조건에 일치함. 실제 거부가 기록되는지는 서비스와 요청 문맥에 따름 |
| `same-bucket-other-prefix` | `outside-scope` | 키 접두사가 다름 |
| `similar-prefix` | `outside-scope` | `reports-old/`는 `reports` 뒤에서 달라짐 |
| `write-in-prefix` | `outside-scope` | API 이름과 읽기 플래그가 다름 |
| `management-event` | `in-scope` | 별도의 관리 이벤트 선택기와 일치 |
| `missing-arn` | `insufficient-fields` | 발췌본에 ARN이 없어 접두사 일치 여부를 판단할 수 없음 |
| `other-bucket` | `outside-scope` | ARN의 버킷 이름이 다름 |

JSON 사본에서 선택기가 검사하는 접두사 끝의 슬래시를 빼고 다시 실행합니다. `similar-prefix`가 `in-scope`로 바뀌어야 합니다. 슬래시를 복원하면 첫 결과로 돌아옵니다. 파일을 열 수 없다면 두 파일의 이름과 위치를 확인하세요. 결과가 다르면 ARN, 작업과 이벤트 범주를 배포된 예제와 대조합니다.

**검증 범위.** Python 3.12에서 가상 사례의 기본 결과와 접두사 경계 변경을 실행했습니다. 이 스크립트는 정리된 데이터에서 포함 조건 Equals와 StartsWith만 확인합니다. 필드 부족 표시에는 불완전한 입력을 해석하는 실습 기준을 적용하며 AWS API 응답과는 별개입니다. AWS 동작과 CLI 예시는 문서에서 확인했습니다. AWS 계정이나 실제 전달 파이프라인은 실행 검증 범위에 포함되지 않았습니다.

## 5. 확인 문제와 완료 기준

1. **이벤트 기록에서 GetObject를 찾지 못했습니다. 어디를 봐야 하나요?** 당시 데이터 이벤트 선택기와 트레일 전달 목적지 또는 해당 이벤트를 수집한 데이터 저장소를 조회합니다.
2. **현재 선택기가 일치하면 지난주 요청도 기록됐다고 할 수 있나요?** 당시 선택기와 로깅 상태를 확인하고 원본 전달·보존 증거를 찾아야 합니다.
3. **일치한 기록에 AccessDenied가 표시됩니다. 객체가 전송됐나요?** 해당 요청에서 거부가 기록됐습니다. 전송 전체를 판단하려면 다른 요청 ID와 별도의 응답·전송 증거를 조사합니다.

**완료 기준.** 여덟 결과와 슬래시 경계에 따른 결과 변화를 재현합니다. 어디를 조회했는지, 당시 수집 대상이었는지, 전달 증거가 있는지, 어떤 정보가 아직 불명확한지를 조사 메모에 각각 적습니다.

## 공식 참고자료

2026-12-04에 제공된 AWS CloudTrail 제품 문서를 검토했습니다.

- 리전, 이벤트 범주 및 보존 기간. [이벤트 기록](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html)
- 지원하는 S3 데이터 이벤트와 2026년 12월 예정 변경. [데이터 이벤트 로깅](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html)
- 선택기 필드·연산자와 트레일 설정 대체 동작. [AdvancedFieldSelector](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_AdvancedFieldSelector.html) · [PutEventSelectors](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_PutEventSelectors.html)
- 읽기 전용 설정 조회와 로그 전달 확인. [AWS CLI로 트레일 관리](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-additional-cli-commands.html) · [GetTrailStatus](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_GetTrailStatus.html) · [로그 파일 예시](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-examples.html)

[S3 조건부 쓰기에서 어느 갱신이 반영됐는지 확인하기]({{ '/ko/wiki/s3-conditional-write-evidence/' | relative_url }})

[늦게 도착한 CloudTrail 이벤트와 정정된 필드 대조]({{ '/ko/wiki/cloudtrail-addendum-evidence/' | relative_url }})에서 원시 기록과 전달 시각으로 조사 타임라인을 갱신하는 방법을 확인하세요.
