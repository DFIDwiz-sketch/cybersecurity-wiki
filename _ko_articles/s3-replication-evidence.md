---
title: "Amazon S3 복제 · 복구할 객체 버전 확인하기"
description: "S3 복제 상태를 규칙별 실패 기록과 대상 버킷의 메타데이터에 대조해 복구 후보를 확인합니다."
category: cloud
tags: [AWS, Amazon S3, Cloud Security, DFIR, Blue Team, Backups]
level: Intermediate
updated: "2026-12-16"
translation_url: /wiki/s3-replication-evidence/
---

원본 객체에 `COMPLETED`가 표시되는데 복구 담당자가 대상 버킷을 열어 보니 다른 버전이 보입니다. 어느 쪽을 근거로 판단해야 할까요? **정확한 버전 하나**를 잡고 규칙 적용 여부, 복제 상태, 대상의 관측 결과, 복구 검증을 차례로 확인합니다. 삭제 마커와 버전의 관계는 [S3 객체 삭제와 복구 증거]({{ '/ko/wiki/s3-version-recovery-evidence/' | relative_url }})에 나옵니다.

## 1. 복구할 객체 버전을 정확히 식별합니다

**버킷**은 객체를 담고 **키**는 객체의 이름입니다. S3 버전 관리를 사용하면 같은 키에 여러 버전이 생길 수 있습니다. 버킷 소유자, 버킷, 키와 버전 ID를 함께 기록하세요. S3 복제는 버전 관리가 활성화된 범용 버킷 사이에서 조건에 맞는 버전을 비동기로 복제합니다. 규칙은 키 접두사나 태그로 대상을 고르고 복제할 버킷을 지정할 수 있습니다. 복제 역할에는 원본·대상 접근 권한이 필요하며 암호화 방식에 따라 KMS 권한도 필요합니다. AWS 문서에 따르면 S3 복제는 버전 ID를 유지합니다. 별도의 `CopyObject`로 버전 관리 버킷에 복사하면 새 대상 버전이 생성됩니다.

**라이브 복제**는 조건에 맞는 새 쓰기를 처리합니다. **배치 복제**는 적용 가능한 기존 버전이나 실패 버전을 요청에 따라 처리하며 자체 완료 보고서가 있습니다. 오늘 추가한 대상에 어제의 버전이 있다는 근거는 별도로 확인해야 합니다. 쓰기 이후 규칙이 바뀌었을 수 있으므로 당시 적용 범위를 남깁니다.

<figure>
  <img src="{{ '/assets/diagrams/s3-replication-evidence-ko.svg' | relative_url }}" alt="원본 객체 버전 하나를 식별하고 복제 규칙과 상태를 확인합니다. 예상한 각 대상에서 같은 버전을 관측한 뒤 승인된 접근으로 복구 가능성을 별도 검증합니다.">
  <figcaption>복제 상태, 대상의 버전 존재, 복구 가능 여부는 각각 확인합니다.</figcaption>
</figure>

| 관측 | 확인할 수 있는 사실 | 이어서 확인할 점 |
| --- | --- | --- |
| 원본 `PENDING` | 해당 버전의 복제가 아직 끝나지 않음 | 규칙의 대기량과 경과 시간. 일시 장애 때도 대기 상태가 이어질 수 있음 |
| 원본 `FAILED` | 적용되는 대상 중 하나 이상이 실패함 | 일치하는 실패 기록에서 규칙과 대상 확인. 다른 대상에는 복제본이 있을 수 있음 |
| 원본 `COMPLETED` | S3가 해당 버전의 적용 대상 전체에 대한 복제 성공을 보고함 | 당시 규칙에 포함된 대상이 맞는지, 그 버전이 지금도 있는지 확인 |
| 대상 `REPLICA` | 조회한 객체 버전이 복제본임 | 버전과 소유자를 대조하고 실제 복구는 별도로 검증 |
| 상태 필드 없음 또는 HEAD 거부 | 상태를 수집할 수 없거나 해당 버전이 복제 조건에 들지 않음 | 원본 응답, 필터, 버전과 수집 권한 확인 |

복제본 수정 내용 동기화가 켜져 있으면 메타데이터 복제 상태에 따라 대상에서 `REPLICA` 대신 `PENDING`이나 `FAILED`가 나올 수 있습니다. 조회한 버킷이 원본인지 대상인지 구분해 해석하세요.

## 2. 같은 버전이 두 대상에 도착하는 과정

가상 사례에서 UTC 10:00에 업로드한 `report.bin`의 V2가 동쪽과 서쪽 버킷으로 가는 규칙에 해당합니다. 10:01에 원본 HEAD는 `PENDING`을 반환합니다. 동쪽에는 이미 V2가 있지만 서쪽에서 버전을 생략해 조회하면 아직 V1이 나옵니다. 10:04에 원본이 `COMPLETED`를 보고합니다. 예상한 두 소유자의 버킷에서 **V2를 지정한 HEAD**가 모두 성공하고 `REPLICA`를 반환합니다. 이제 담당자는 그 버전을 복구 후보로 선택할 수 있습니다. 복구를 승인받았다면 접근 권한을 확인하고 통제된 위치에서 신뢰할 수 있는 체크섬이나 애플리케이션 체크포인트와 대조합니다.

다음 날 HEAD에서 403이 나오면 그 결과도 보존하세요. 요청 권한, 예상 소유자 불일치, 없는 버전에 대한 응답을 볼 수 있는 권한 등이 결과에 영향을 줍니다. HEAD와 GET의 차이는 [S3 객체 읽기 조사]({{ '/ko/wiki/s3-object-read-evidence/' | relative_url }})에서 확인할 수 있습니다. 이전의 완료 기록만으로 현재 읽기 권한, 보존 상태, 애플리케이션 일관성을 확인할 수는 없습니다.

## 3. 실패 원인을 좁히고 복구 증거를 보존합니다

- **설정과 관측 범위를 먼저 맞춥니다.** 원본·대상 소유자, 리전, 정확한 버전과 UTC 시각을 기록하세요. 규칙 ID, 필터, 우선순위, 대상, 역할 ARN, 암호화 설정을 변경 감사 및 승인 내역과 대조합니다. 접두사·태그 변경, 역할 신뢰 정책, KMS 키 상태 때문에 복구 범위가 끊길 수 있습니다. 상태값만으로 변경 의도를 추정하지 않습니다. 규칙 변경의 AWS CloudTrail 관리 이벤트를 보존하고, 객체 이벤트가 없다는 점을 해석하기 전에 [S3 데이터 이벤트 선택기 범위]({{ '/ko/wiki/cloudtrail-s3-selector-evidence/' | relative_url }})를 확인하세요.
- **규칙별 관측으로 실패 위치를 찾습니다.** AWS는 복제 대기 바이트와 작업 수, 실패 작업 수, 지연의 규칙별 CloudWatch 지표를 제공합니다. 이 값은 집계입니다. 복제 지표와 해당 S3 이벤트 알림이 설정돼 있고 알림을 수신했다면 `s3:Replication:OperationFailedReplication`으로 실패 객체를 찾을 수 있습니다. 실제 이벤트의 `eventName`에는 `s3:` 접두사가 없습니다. 원본 버킷, 디코딩한 객체 키와 버전을 `replicationEventData.replicationRuleId`, 대상 버킷, `failureReason`과 대조하세요. `DstKmsKeyInvalidState`라면 대상 KMS 키 상태가 조사 지점입니다. 15분 기준의 알림에는 S3 Replication Time Control(RTC)이 필요합니다. 알림이 없으면 수집 공백도 고려합니다.
- **삭제와 수명 주기 동작을 따로 조사합니다.** 필터가 있는 최신 규칙에서는 사용자가 만든 삭제 마커가 기본적으로 복제되지 않으며, 조건을 충족하는 비태그 규칙에서 이를 켤 수 있습니다. 수명 주기 정책이 만든 삭제 마커는 복제되지 않습니다. 원본의 특정 버전 삭제도 대상에 그대로 전파되지 않습니다. 다만 대상 자체의 수명 주기나 작업으로 복제본이 사라질 수 있습니다. 복구 계정에서 보존 정책, Object Lock, 읽기 권한을 확인합니다.
- **증거를 보존한 뒤 대응합니다.** 규칙 스냅샷과 객체 버전 기록을 남깁니다. 승인되지 않은 변경은 조직의 사고 절차에 따라 조사하고 되돌립니다. 권한과 KMS 변경은 담당자와 확인하세요. 문제를 해결한 뒤, AWS 문서가 설명하는 배치 복제를 적용할 수 있는 실패 버전인지 확인합니다. 완료 결과와 대상의 정확한 버전을 다시 확인하고, 복구 후보를 보호해 승인된 절차로 복원합니다.

### 승인된 AWS 계정에서 읽기 전용 확인하기

승인된 자격 증명과 AWS CLI v2를 사용합니다. 아래 변수에는 승인된 버킷 이름, 소유자 계정 ID, 정확한 객체 키와 버전 ID를 지정하세요. 각 버킷의 리전에서 조회하세요. 첫 명령에는 `s3:GetReplicationConfiguration` 권한이 필요합니다. 버전을 지정한 메타데이터 조회에는 양쪽 버킷의 해당 버전 읽기 권한이 필요합니다. 시각과 호출자 문맥을 출력·오류와 함께 보존하고, 요청 정보가 들어갈 수 있는 디버그 로그는 피합니다.

```sh
aws s3api get-bucket-replication --bucket "$SOURCE_BUCKET" \
  --expected-bucket-owner "$SOURCE_OWNER"
aws s3api head-object --bucket "$SOURCE_BUCKET" --key "$OBJECT_KEY" \
  --version-id "$VERSION_ID" --expected-bucket-owner "$SOURCE_OWNER"
aws s3api head-object --bucket "$DEST_BUCKET" --key "$OBJECT_KEY" \
  --version-id "$VERSION_ID" --expected-bucket-owner "$DEST_OWNER"
```

예상하는 모든 대상에서 마지막 명령을 반복합니다. HEAD가 성공하면 메타데이터를 얻습니다. 거부나 누락은 관측한 그대로 기록하고 권한과 버전 이력을 따로 확인하세요. 이 장의 CLI와 제품 절차는 AWS 문서로 검토했습니다.

## 4. 오프라인 방어 검증 실습

[Python 실습 파일 다운로드]({{ '/assets/labs/s3-replication-review.py' | relative_url }}). 승인된 시험 환경에서 Python 3로 실행하세요. 예상 대상 두 곳의 가상 관측을 살펴보며 소유자·버킷·키·버전이 모두 일치하는지 확인합니다. AWS 호출, 실제 로그, 객체 바이트, 자격 증명은 사용하지 않습니다.

```sh
python3 s3-replication-review.py
```

| 사례 | 가상 관측 | 기대 결론 |
| --- | --- | --- |
| R01 | 원본 `COMPLETED`, 양쪽 대상의 정확한 버전이 `REPLICA` | 두 대상의 복제본 메타데이터 확인 |
| R02 | 원본 `PENDING`, 대상 한 곳에서 복제본 관측 | 복제 진행 중 |
| R03 | 원본 `FAILED`, 대상 한 곳에서 복제본 관측 | 실패 규칙 또는 대상 조사 |
| R04 | 동쪽 버킷 기록은 V1 | 요청한 V2는 그곳에서 관측되지 않음 |
| R05 | 동쪽 V2 HEAD 거부 | 복제본 미확인 |
| R06 | 원본 상태 필드 없음 | 원본 상태 미확인 |
| R07 | 동쪽 기록의 소유자가 다름 | 요청 범위에서 관측되지 않음 |
| R08 | 대상 V2 메타데이터가 `PENDING` | 이 점검에서 복제본 확인 미완료 |

사례 8건 뒤에 `Passed 8 fictional observations.`가 출력돼야 합니다. R04나 R07이 확인으로 나오면 버전·소유자 비교를 살펴보세요. R08은 실습에서 확인 조건을 좁게 정의한 예입니다. 객체 바이트에 대해 결론 내리기 전에 복제본 수정 내용 동기화를 확인합니다. CPython 3.12.16에서 실습을 실행했고, 시험용 사본에서 버전 또는 소유자 비교를 빼자 각각 예상한 사례가 실패했습니다. 게시 과정에서 실제 버킷 작업은 수행하지 않았습니다.

## 5. 확인 문제와 완료 기준

1. **복제본 하나가 있는데 원본이 `FAILED`일 수 있나요?** 다른 대상에서 실패했을 수 있습니다. 정확한 버전과 실패한 규칙을 대조합니다.
2. **대상의 최신 버전 조회가 성공했습니다. V2를 복구할 수 있나요?** 예상 소유자의 버킷에서 V2를 지정해 확인하고 읽기 권한과 무결성을 검증한 뒤 판단하세요.
3. **원본 삭제 마커는 언제나 대상에도 생기나요?** 규칙 형식, 설정, 마커가 생성된 경로를 확인합니다. 대상 버전의 존재는 따로 확인하세요.
4. **CloudTrail에 객체 이벤트가 없으면 작업이 없었던 건가요?** 선택기 범위, 로그 전달과 해당 시간대의 수집 여부를 먼저 확인합니다.

R03·R05·R07 각각에 대해 가진 증거, 확인한 사실, 추가로 수집할 증거를 한 문장씩 적으면 완료입니다.

[이전 · S3 버전 복구]({{ '/ko/wiki/s3-version-recovery-evidence/' | relative_url }}) · [다음 · S3 객체 체크섬]({{ '/ko/wiki/s3-object-checksum-evidence/' | relative_url }}) · [관련 · CloudTrail S3 선택기]({{ '/ko/wiki/cloudtrail-s3-selector-evidence/' | relative_url }})

## 공식 참고자료

2026년 12월 16일 검토했습니다. AWS 서비스 문서는 온라인에서 갱신되며 검토 당시 CLI 참고 문서에는 2.44.0이 표시됐습니다.

- AWS S3 사용자 가이드. 라이브·배치 복제의 차이, 버전, 설정 요건과 삭제 영향. [복제 개요](https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication.html) · [요건](https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-requirements.html) · [복제 범위](https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-what-is-isnot-replicated.html) · [배치 복제](https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-batch-replication-batch.html)
- AWS S3 사용자 가이드와 알림 예시. 객체 복제 상태, 규칙별 지표, 알림 수집 조건. [복제 상태](https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-status.html) · [복제 지표](https://docs.aws.amazon.com/AmazonS3/latest/userguide/repl-metrics.html) · [복제 실패 알림](https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-metrics-events.html)
- AWS CLI v2 설명서. 읽기 전용 조회와 예상 버킷 소유자 옵션. [head-object](https://docs.aws.amazon.com/cli/latest/reference/s3api/head-object.html) · [get-bucket-replication](https://docs.aws.amazon.com/cli/latest/reference/s3api/get-bucket-replication.html)
