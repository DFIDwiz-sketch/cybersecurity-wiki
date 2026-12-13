---
title: "S3 조건부 쓰기 · 어느 갱신이 반영됐는지 확인하기"
description: "접근 권한, 쓰기 선행 조건, 객체 상태를 구분하고 ETag·요청 ID·버전 이력으로 경합한 갱신을 추적합니다."
category: cloud
tags: [AWS, Amazon S3, CloudTrail, HTTP, Blue Team, DFIR]
level: Beginner
updated: "2026-12-05"
translation_url: /wiki/s3-conditional-write-evidence/
---

두 배포 작업이 같은 객체를 갱신하는 중에 한쪽에서 선행 조건 오류가 발생했습니다. 어느 매니페스트가 현재 버전이 됐는지 알아보려면 각 작업이 보낸 헤더, 받은 최종 결과, S3에 기록된 버전을 시간순으로 대조하세요.

[이전 글 · S3 객체 버전 이력]({{ '/ko/wiki/s3-version-recovery-evidence/' | relative_url }}) · [다음 글 · CloudTrail S3 데이터 이벤트 수집 범위]({{ '/ko/wiki/cloudtrail-s3-selector-evidence/' | relative_url }})

## 1. 쓰기 선행 조건은 무엇을 보호하나요?

S3의 **키**는 버킷 안에서 객체를 가리키는 이름입니다. 버전 관리가 활성화된 버킷에서는 같은 키에 이전 버전이 남을 수 있습니다. **삭제 마커**가 현재 버전이면 일반 조회에서는 객체가 없는 것처럼 보입니다. **버전 ID**는 기록된 버전을 식별합니다. **ETag**는 콘텐츠 비교에 쓰이는 S3의 응답 값입니다. 메타데이터만 바뀌면 ETag가 그대로일 수 있습니다. 요청에 다시 사용할 때는 클라이언트와 API가 요구하는 형식에 맞춰 서버에서 받은 값을 보존하세요. 멀티파트 업로드나 일부 암호화 방식에서는 ETag를 객체 전체의 MD5로 해석할 수 없습니다. 무결성이나 출처가 조사 대상이라면 별도로 기록한 체크섬이나 서명을 확인하세요.

**쓰기 선행 조건**은 현재 키 상태가 특정 조건을 만족할 때만 쓰기를 반영해 달라는 요청입니다. `HeadObject`로 상태를 읽고 조건 없이 `PutObject`를 하면 두 호출 사이에 다른 작업이 갱신할 수 있습니다. 쓰기 요청에 조건을 넣으면 S3가 반영 시점에 현재 상태를 확인합니다. 이 장의 범위는 **범용 버킷**에서의 `PutObject`와 `CompleteMultipartUpload`입니다. 복사, 디렉터리 버킷, 조건부 삭제에는 각 작업에 맞는 별도 규칙이 있습니다.

| 헤더 | 쓰기를 반영할 때 확인하는 질문 | 정상 성공·실패 |
| --- | --- | --- |
| `If-None-Match: *` | 이 키에 삭제 마커가 아닌 현재 객체가 없는가? | 키가 없거나 현재 버전이 삭제 마커라면 권한이 있는 생성 요청이 성공할 수 있습니다. 현재 객체가 있으면 `412 Precondition Failed`가 반환됩니다. 이전 버전은 남아 있을 수 있습니다. |
| `If-Match: "<ETag>"` | 현재 객체의 ETag가 요청에서 보낸 값과 같은가? | ETag가 같으면 쓰기가 성공할 수 있고, 다르면 `412`입니다. 현재 객체가 없거나 현재 버전이 삭제 마커인 경우 AWS 문서에 따르면 `404`입니다. |
| 조건 없음 | 적용되는 접근 제어가 이 작업을 허용하는가? | 허용되면 현재 객체를 덮어쓰거나 새 현재 버전을 만들 수 있습니다. 버킷 정책이 헤더를 요구하면 해당 요청이 거부될 수 있습니다. |

AWS는 2024년 8월 조건부 생성을 발표했고, 같은 해 11월에 ETag를 비교하는 갱신과 범용 버킷 정책을 통한 조건 강제 기능을 추가했습니다. 현재 AWS 가이드에 따르면 조건부 쓰기에는 HTTPS 또는 Signature Version 4가 필요합니다. 조건부 생성에는 `s3:PutObject` 권한이 필요하고, ETag를 비교하는 쓰기에는 `s3:PutObject`와 `s3:GetObject` 권한이 모두 필요합니다. 버킷·자격 증명 정책과 암호화 정책 등 다른 제어도 결과에 영향을 줄 수 있습니다. 조건이 맞아도 권한이 부족하면 거부될 수 있고, 쓰기 권한이 있어도 객체 상태가 조건과 다르면 실패합니다.

## 2. 정상 갱신과 오래된 값으로 보낸 갱신 따라가기

**가상 예시.** 배포 작업자 둘이 `release/manifest.json`의 ETag A를 읽었습니다. A, C, D는 학습용 ETag 표기입니다. 10:01:02 UTC에 작업자 A가 ETag A를 조건으로 넣은 `PutObject` 요청을 보냅니다. S3는 쓰기를 반영해 ETag C를 반환하며, 버전 관리가 활성화된 경우 새 버전을 기록합니다. 10:01:03 UTC에 작업자 B가 같은 조건으로 다른 내용(실습에서 D로 표기)을 보내지만 S3는 `412`로 거부합니다. 이후 독자가 읽은 버전을 특정하려면 두 요청 ID, 첫 번째 쓰기 응답의 버전 ID가 있다면 그 값, 이어진 쓰기 내역을 보존하세요.

<figure>
  <img src="{{ '/assets/diagrams/s3-conditional-write-evidence-ko.svg' | relative_url }}" width="350" height="278" alt="두 작업자가 ETag A를 읽습니다. 작업자 A의 쓰기가 적용되어 ETag C가 되고, 이전 A로 갱신을 시도한 작업자 B는 412를 받아 C가 유지됩니다.">
  <figcaption>S3는 각 쓰기를 반영할 때 당시의 현재 객체를 기준으로 조건을 판정합니다.</figcaption>
</figure>

아직 끝나지 않은 멀티파트 업로드의 파트는 현재 객체가 아닙니다. 조건은 `CompleteMultipartUpload`에 지정합니다. 그 전에 다른 작업이 먼저 완료될 수 있습니다. 완료 요청에서 HTTP `200` 응답 헤더가 먼저 전송된 뒤 응답 본문에 오류가 담길 수 있으므로, SDK의 **최종 결과**나 REST 응답 본문 전체를 확인하세요.

## 3. 실패를 해석하고 재시도 결정하기

| 관측 결과 | 가능한 해석 | 다음 조사 또는 복구 작업 |
| --- | --- | --- |
| `412 Precondition Failed` | 생성 전용 요청의 키에 객체가 있거나 갱신 요청의 ETag가 다릅니다. 중복 처리나 정상 작업 간 경합에서도 발생합니다. | 현재 상태를 다시 읽습니다. 내용을 합쳐야 한다면 새 상태를 기준으로 합친 뒤 새 조건을 명시해 요청합니다. |
| `409 ConditionalRequestConflict` | 쓰기 도중 다른 작업과 충돌했습니다. 동시 삭제는 AWS 문서에 나오는 예입니다. | 앞뒤 작업과 최신 상태를 확인합니다. AWS 절차는 `PutObject` 재시도와 멀티파트 완료 실패 후 업로드를 처음부터 다시 시작하고 파트를 새로 보내는 경우를 구분합니다. |
| `If-Match` 요청의 `404 Not Found` | 현재 객체가 없습니다. 현재 삭제 마커나 동시 삭제가 원인일 수 있습니다. | 키가 한 글자까지 일치하는지, 버전 이력과 승인된 삭제 기록이 있는지 확인하고 복원 또는 생성을 판단합니다. |
| `403 AccessDenied` | 적용되는 접근 제어에서 요청을 거부했습니다. 정책이 요구하는 헤더 누락도 가능한 원인입니다. | 당시 호출 주체와 정책을 대조하고, 승인된 클라이언트 로그에서 헤더를 확인합니다. `403`만으로 누락을 확정할 수 없습니다. |
| 시간 초과 또는 멀티파트의 초기 `200` | 지금 확보한 기록만으로 최종 결과를 알기 어려울 수 있습니다. | SDK의 최종 결과를 찾고 요청 ID와 객체 버전을 대조한 뒤 재시도 여부를 결정합니다. |

조건부 쓰기는 객체 상태가 바뀌는 시점을 보호합니다. 침해된 작업 주체에 쓰기 권한이 있으면 유효한 조건을 붙여 변경할 수 있습니다. 버킷 정책이 허용한다면 조건 없는 갱신도 가능합니다. 중요 프리픽스에서는 쓰기 가능한 주체와 적용할 선행 조건을 함께 검토하세요. AWS는 정책 조건 키로 `s3:if-match`와 `s3:if-none-match`를 제공합니다. 멀티파트 시작과 파트 업로드 API는 이 헤더를 받지 않으므로 AWS 가이드는 `s3:ObjectCreationOperation`으로 객체를 생성하는 작업을 구분합니다. 실제 정책을 배포하기 전에 승인된 쓰기 경로에서 멀티파트와 목적지 복사 호환성을 확인하세요. 복구 또는 보존 버전 보호가 목적이라면 버전 관리나 Object Lock을 검토합니다.

## 4. 수집할 로그와 대조 순서

1. **쓰기를 요청한 시스템.** UTC 시각, 작업자나 작업 ID, 지정한 조건, HTTP 상태와 SDK·서비스의 최종 오류, S3 요청 ID(`x-amz-request-id`), 반환된 ETag·버전 ID를 남깁니다. 정책으로 승인된 구조화 로깅을 통해 선행 조건 필드만 기록하세요. 자격 증명, 인증 헤더, 서명된 URL, 요청 본문은 기록하지 않습니다.
2. **AWS 감사 기록.** 해당 버킷과 프리픽스에서 지원되는 S3 객체 **쓰기 데이터 이벤트**를 수집하도록 설정된 CloudTrail 추적 또는 이벤트 데이터 저장소를 조회합니다. 예로 `PutObject`, `CompleteMultipartUpload`, `DeleteObject`가 있습니다. `eventTime`, `userIdentity`, `requestID`, `eventName`, 사용 가능한 버킷·키, 서비스 오류 필드를 대조합니다. 사고 당시의 선택기 범위를 먼저 확인하세요. 기본 Event history에는 객체 데이터 이벤트가 없습니다. CloudTrail에 원본 조건 헤더가 있다고 가정하지 마세요. S3 서버 액세스 로깅을 켜 두었다면 요청 ID, 작업, HTTP 상태, 오류 코드를 별도 근거로 사용할 수 있습니다. 서버 액세스 로그는 모든 요청의 전달을 보장하지 않습니다.
3. **객체 상태.** 계정, 버킷, 정확한 키, UTC 기준 이력을 맞춥니다. 버전 버킷에서는 응답에 담긴 버전 ID를 버전 이력과 대조하고 사이에 생긴 삭제 마커가 있는지 확인하세요. 오늘 읽은 ETag나 버전 ID를 당시 요청과 연결할 근거가 없다면 수집 시점의 상태까지만 설명할 수 있습니다. 관련 정책과 승인된 배포 변경 기록도 함께 확인하세요.

아래 명령은 상태를 읽기만 합니다. 조사 권한을 가진 범용 버킷에서 승인된 AWS CLI 프로필로 실행하고 예시 값을 바꾸세요. 현재 객체의 `HeadObject`에는 적절한 `s3:GetObject` 권한, `ListObjectVersions`에는 버킷의 `s3:ListBucketVersions` 권한이 필요합니다. 프리픽스 조회는 다른 키도 반환할 수 있으므로 정확한 키를 비교하세요. 키가 없을 때 HEAD 응답은 호출자의 `s3:ListBucket` 권한에 따라 달라질 수 있습니다.

```bash
aws s3api head-object --bucket YOUR-APPROVED-BUCKET --key release/manifest.json
aws s3api list-object-versions --bucket YOUR-APPROVED-BUCKET --prefix release/manifest.json
```

탐지에서는 작업 주체와 키별로 선행 조건 실패가 지속되는지, 승인된 배포 주체 목록에 없는 호출자가 실제로 변경했는지 확인합니다. 배포 이력, 정책 변경, 객체 버전, 삭제 기록을 대조하세요. 재시도 정책을 바꾼 직후 오류가 늘었다면 운영상 경합을 먼저 조사할 수 있습니다. 보호 프리픽스에서 예상 밖 변경이 성공했으면 로그와 영향받은 버전을 신속히 보존하고, 필요할 때 해당 작업 주체를 격리합니다. 서비스 담당자와 승인된 복원 후보를 확인하세요. 상태 코드만으로 고의성까지 판단할 수 없습니다.

## 5. 오프라인 실습 · 두 작업자의 갱신 비교

<a href="{{ '/assets/labs/s3-conditional-write-evidence/compare-conditional-writes.py' | relative_url }}" download>compare-conditional-writes.py</a>를 자신이 관리하는 디렉터리에 저장하세요. Python 3.9 이상과 Python에 연결된 SQLite 3.24 이상이 필요합니다. 임시 데이터베이스에 연결 두 개를 열고 정해진 순서로 작업을 실행합니다. 각 조건은 SQL 문 한 개에서 적용됩니다. AWS 호출, IAM 검사, 네트워크 재시도, 멀티파트, 객체 버전 저장은 재현 범위 밖입니다. 미리 넣은 행의 null ETag는 이 실습에서만 쓰는 삭제 마커 표현입니다.

```bash
python3 compare-conditional-writes.py
```

| 확인 항목 | 기대 결과 |
| --- | --- |
| 첫 생성 후 같은 키에 다시 생성 | `200`으로 A가 생성되고, `412`가 발생해도 A가 유지됩니다. |
| 경쟁하는 두 갱신보다 앞서 두 번 조회 | 두 작업자가 모두 A를 읽습니다. |
| 먼저 도착한 갱신과 오래된 ETag로 보낸 갱신 | `200`으로 A가 C로 바뀝니다. 두 번째 요청은 `412`로 실패하고 C가 유지됩니다. |
| 현재 삭제 마커에 대해 갱신한 뒤 생성 | `404` 후에도 객체는 없는 상태이며, `200`을 받은 생성으로 F가 생깁니다. |
| 한 번도 생성되지 않은 키에 대해 ETag 비교 | `404`가 반환되고 현재 값은 없습니다. |

마지막 줄에 `8 checks passed`가 표시됩니다. 모듈이나 SQL 구문 오류는 `python3 -c "import sqlite3; print(sqlite3.sqlite_version)"`로 확인하세요. 결과가 다르면 요청 조건에 사용한 과거 값과 실행 시점의 현재 값을 먼저 비교하고, 실패한 쓰기가 현재 상태를 보존했는지 확인합니다. Python 3.12.16과 SQLite 3.53.1에서 여덟 검사를 실행했습니다. AWS API·로깅·정책 동작은 공개 문서로 검토했습니다. AWS CLI 명령과 실제 S3 버킷은 실행 검증 범위에 포함되지 않았습니다.

## 6. 확인 문제와 완료 기준

1. **두 작업자 모두 쓰기 권한이 있는데 왜 한쪽은 `412`인가요?** 권한이 있어도 객체 상태 조건을 충족해야 합니다. 두 번째 요청 전에 현재 ETag가 달라졌습니다.
2. **`If-None-Match: *`로 생성에 성공했습니다. 처음 쓰는 키인가요?** 현재 버전이 삭제 마커라면 이전 버전이 남아 있어도 생성에 성공할 수 있습니다. 정확한 키의 버전 이력을 확인하세요.
3. **멀티파트의 HTTP 응답 헤더가 `200`입니다. 새 버전이 현재 상태가 됐나요?** SDK 최종 결과 또는 응답 본문 전체를 확인하고 반환된 메타데이터와 실제 버전 이력을 연결하세요.
4. **CloudTrail에 일치하는 쓰기가 없습니다. 조사를 종료해도 되나요?** 데이터 이벤트 수집 범위와 시간, 전달 상태, AWS의 계정·버킷·키 범위, 요청 ID, 생산자나 서버의 독립 기록을 먼저 확인합니다.

**완료 기준.** 여덟 검사 결과를 재현하고 오래된 ETag를 보낸 쓰기가 실패한 뒤 남은 값을 설명하세요. 기대한 요청 헤더, 최종 결과, 객체 상태 증거를 짧은 조사 기록에 각각 남기고, 확보한 증거로 해결할 수 없는 질문 하나를 적으세요.

## 공식 참고자료

검토일 2026-12-05. AWS 제품·CLI 링크는 검토일 공개 문서를 기준으로 합니다.

- 2024년 8월 조건부 생성과 11월 ETag 갱신 발표. [조건부 생성](https://aws.amazon.com/about-aws/whats-new/2024/08/amazon-s3-conditional-writes/) · [ETag 갱신 발표](https://aws.amazon.com/about-aws/whats-new/2024/11/amazon-s3-functionality-conditional-writes/)
- 작업별 동작, 정책 조건, 멀티파트 최종 응답, ETag와 체크섬. [조건부 쓰기](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html) · [버킷 정책의 조건 강제](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes-enforce.html) · [멀티파트 완료](https://docs.aws.amazon.com/AmazonS3/latest/API/API_CompleteMultipartUpload.html) · [ETag와 체크섬](https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html)
- 수집 조건과 로그 필드. [CloudTrail S3 이벤트](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html) · [CloudTrail 이벤트 형식](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html) · [S3 액세스 로그 형식](https://docs.aws.amazon.com/AmazonS3/latest/userguide/LogFormat.html) · [액세스 로그 전달](https://docs.aws.amazon.com/AmazonS3/latest/userguide/ServerLogs.html)
- 메타데이터·버전 이력을 읽는 CLI 명령. [head-object](https://docs.aws.amazon.com/cli/latest/reference/s3api/head-object.html) · [list-object-versions](https://docs.aws.amazon.com/cli/latest/reference/s3api/list-object-versions.html)

## 특정 객체 버전의 바이트 검증하기

[Amazon S3 객체 체크섬 조사]({{ '/ko/wiki/s3-object-checksum-evidence/' | relative_url }})에서 ETag와 전체·복합 체크섬을 구분하고 다운로드 바이트를 확인하는 방법을 다룹니다.
