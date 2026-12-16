---
title: "Amazon S3 객체 소유권 · 교차 계정 업로드와 ACL 변경 조사"
description: "업로드된 객체의 소유자를 판별하고 ACL 오류와 CloudTrail 증거를 해석합니다. 가상 사례 13건으로 연습합니다."
category: cloud
tags: [AWS, Amazon S3, Object Ownership, CloudTrail, Cloud Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-17"
translation_url: /wiki/s3-object-ownership-evidence/
---

협력사가 우리 Amazon S3 버킷에 보고서를 올릴 수 있는데, 우리 팀이 예전 보고서를 읽지 못합니다. 소유권 설정을 바꾼 뒤에는 다른 업로더가 HTTP 400을 받습니다. 버킷을 소유한 계정, 업로드한 계정, 객체를 소유한 계정을 먼저 구분하고 문제의 요청에 적용된 접근 조건을 확인하세요. 이 장은 **S3 범용 버킷**을 다룹니다.

## 1. 계정과 설정을 구분하기

**버킷 소유자**는 저장 공간을 소유한 AWS 계정입니다. **업로더**는 쓰기 주체가 속한 계정입니다. **객체 소유자**는 소유권 모드와 쓰기 요청의 조건에 따라 달라집니다. 역할은 계정을 대신해서 요청을 보내고, 객체는 계정이 소유합니다. **ACL**은 버킷이나 객체에 설정한 접근 권한 목록입니다. **정형 ACL(canned ACL)**은 AWS가 미리 정의한 권한 구성입니다. S3 Object Ownership은 소유권과 ACL 적용 방식을 정하는 버킷 단위 설정입니다.

| 콘솔 모드 / API 값 | 다른 계정이 새로 올린 객체의 소유자 | ACL 동작 |
| --- | --- | --- |
| Bucket owner enforced / `BucketOwnerEnforced` | 버킷 계정입니다. 이 모드가 적용되는 동안 기존 객체와 기존 버전도 버킷 계정이 소유합니다. | 인가 판단에서 ACL을 제외합니다. ACL을 생략하거나 `bucket-owner-full-control`로 지정한 업로드는 요청 형식 조건을 충족합니다. |
| Bucket owner preferred / `BucketOwnerPreferred` | 업로더가 `bucket-owner-full-control`을 지정하면 버킷 계정입니다. 그 외에는 업로더 계정입니다. | ACL이 계속 적용됩니다. 요청과 정책에서 특정 정형 ACL을 요구하는지 확인합니다. |
| Object writer / `ObjectWriter` | 업로더 계정입니다. 정형 ACL로 버킷 계정에 권한을 부여해도 객체 소유자는 그대로입니다. | ACL이 계속 적용됩니다. 권한 부여와 소유권을 구분합니다. |

AWS는 2023년 4월부터 새 범용 버킷에 Bucket owner enforced와 퍼블릭 액세스 차단을 기본 적용했습니다. 당시 기존 버킷에는 이 기본값 변경이 소급 적용되지 않았으며 설정을 따로 바꿀 수 있습니다. 사건 당시 실제 설정을 확인하세요. [S3 퍼블릭 액세스 차단]({{ '/ko/wiki/s3-block-public-access-evidence/' | relative_url }})은 공개 권한 부여를 통제하는 별도의 기능입니다. 소유권 설정만 보고 외부 계정이나 특정 역할, 일반 대중에게 읽기 권한이 생겼다고 판단할 수 없습니다.

<figure>
  <img src="{{ '/assets/diagrams/s3-object-ownership-evidence-ko.svg' | relative_url }}" alt="Bucket owner enforced 모드에서 교차 계정 업로드가 ACL을 생략하거나 bucket-owner-full-control을 사용하면 형식 조건을 충족합니다. 정책 등 별도의 인가 판단을 거쳐 쓰기가 성공하면 버킷 계정이 객체를 소유합니다." width="360" height="330">
  <figcaption>ACL 형식, 접근 허용, 쓰기 결과의 소유자는 각각 다른 질문에 답합니다.</figcaption>
</figure>

## 2. 정상적인 교차 계정 쓰기와 읽기 따라가기

가상 사례에서 계정 B의 협력사 역할이 계정 A의 버킷에 `incoming/summary.csv`를 올리려고 `PutObject`를 보냅니다.

1. 계정 A는 Bucket owner enforced를 사용합니다. 계정 B의 클라이언트는 ACL 헤더를 보내지 않습니다. 형식 조건을 통과하더라도 승인된 경로에서 해당 주체와 키에 `s3:PutObject`가 허용돼야 합니다.
2. S3는 인가와 다른 필수 조건을 통과한 뒤 성공한 쓰기를 기록합니다. 새 객체는 계정 A가 소유합니다. 버전 관리로 버전 ID가 나오면 함께 기록합니다. 기존 버킷에 Bucket owner enforced를 적용해도 그 설정 변경 자체로는 새 객체 버전이 생기지 않습니다.
3. 계정 B의 이후 `GetObject`는 별도 요청입니다. 쓰기 전용 권한으로 읽을 수는 없습니다. 자격 증명과 리소스 정책, 적용되는 권한 경계와 명시적 거부, 엔드포인트 또는 조직 정책을 확인합니다. SSE-KMS를 쓴다면 KMS 권한도 확인하세요. 전송 증거는 [S3 객체 읽기 조사]({{ '/ko/wiki/s3-object-read-evidence/' | relative_url }})에서 이어서 볼 수 있습니다.
4. Bucket owner enforced에서 허용된 `GetObjectAcl` 응답은 버킷 소유자의 전체 제어를 보여 줍니다. 이는 현재 모드의 ACL 조회 결과입니다. 특정 역할이 본문을 읽을 수 있는지와 누가 업로드했는지는 다른 증거로 확인해야 합니다.

## 3. 설정 전환 오류와 위험한 변경 구별하기

| 증거 | 초기 해석 | 확인할 근거 |
| --- | --- | --- |
| `PutObject` 또는 `PutObjectAcl`의 HTTP 400 `AccessControlListNotSupported` | Bucket owner enforced의 업로드에 지원되지 않는 ACL을 넣거나 ACL 변경을 요청했습니다. 구형 클라이언트가 `private` ACL을 습관적으로 보내도 실패할 수 있습니다. | 작업 이름, 당시 모드, 실제 헤더 또는 변경 요청을 확인합니다. SDK 설정과 ACL 헤더를 요구하는 버킷 정책 조건도 점검합니다. |
| `PutBucketOwnershipControls`의 HTTP 400 `InvalidBucketAclWithObjectOwnership` | 기존 버킷 ACL이 다른 계정이나 그룹에 권한을 주고 있어 Bucket owner enforced를 적용할 수 없습니다. | 기존 권한의 업무 의존성을 확인합니다. 승인된 마이그레이션에서 필요한 권한을 정책으로 옮기고 버킷 ACL을 소유자 전용으로 정리합니다. |
| `GetObject`의 HTTP 403 `AccessDenied` | 읽기 거부의 원인은 여러 가지입니다. | 주체·작업·리소스·버전을 맞춰 보고, 정책과 KMS, 실제 요청 경로를 점검합니다. |
| ACL을 다시 활성화한 뒤 읽기가 성공 | 기존 객체의 예전 권한이 다시 적용됐을 수 있습니다. | 변경 타임라인과 객체별 소유자·ACL, 요청 증거를 기준선과 대조합니다. Bucket owner enforced 동안 쓴 객체는 ACL을 다시 활성화한 후에도 버킷 계정이 소유합니다. |

소유권 설정을 변경할 수 있는 주체는 어떤 권한을 평가할지 바꿀 수 있습니다. 그 결과 수집 작업이 중단되거나, 예전에 저장된 느슨한 ACL이 다시 영향을 줄 수 있습니다. 설정 변경이 성공했다는 기록을 확보한 뒤, 실제로 적용된 상태와 이후 요청에서 영향을 확인하세요. 구형 클라이언트, 계획된 전환, 승인되지 않은 변경은 비슷한 오류를 남길 수 있습니다. 배포 이력과 호출 주체로 구별하고, 롤백을 검토할 때도 예전 ACL의 영향을 판단합니다.

## 4. 세 층위에서 증거 수집하기

| 수집 층위 | 확보할 항목 | 해석 한계 |
| --- | --- | --- |
| 현재 설정 | OwnershipControls, 버킷 소유자, 리전, 버전 관리, 관련 정책과 퍼블릭 액세스 차단 설정 | 사건 당시 상태를 알려면 별도의 변경 이력이 필요합니다. |
| 설정 변경 이력 | `PutBucketOwnershipControls` 같은 S3 CloudTrail 관리 쓰기 이벤트. UTC 시각, 요청 ID, 호출 주체, 있는 경우 요청 매개변수, 처리 결과를 확인합니다. 수집 스키마에서 설정 삭제와 ACL·정책 변경도 확인합니다. | 실패한 변경 시도와 적용된 변경을 구분합니다. |
| 객체 작업 | 해당 버킷·접두사·작업의 S3 데이터 이벤트, 클라이언트 응답, 수집한 경우 서버 액세스 로그. 요청 ID, API, 주체와 계정, 버킷, 객체 키나 버전, 오류, 관측 가능한 `aclRequired`를 확보합니다. | CloudTrail Event history에는 S3 데이터 이벤트가 없습니다. 별도 선택기와 보존 범위가 작업과 시점을 포함해야 합니다. |

승인된 범용 버킷에서 AWS CLI v2로 다음 읽기 명령을 사용하려면 `s3:GetBucketOwnershipControls` 권한이 필요합니다. 셸 변수는 승인된 값으로 바꾸고 UTC 시각, 호출 주체, 리전과 결과를 기록하세요. 예상 소유자 ID가 틀려도 403이 나올 수 있습니다. 오래된 버킷이거나 설정을 삭제했다면 값이 없을 수 있으므로, 설정 없음과 조회 거부·실패를 나눠 기록합니다. 이 명령은 조회 시점에 설정된 값을 보여 줍니다.

~~~sh
aws s3api get-bucket-ownership-controls \
  --bucket "$BUCKET" --expected-bucket-owner "$OWNER_ACCOUNT" \
  --region "$REGION" --profile "$PROFILE" \
  --query 'OwnershipControls.Rules[].ObjectOwnership' --output json
~~~

요청을 수집한 경우 `aclRequired=Yes`의 의미는 작업별로 해석합니다. 실제 기록에서 성공한 구형 교차 계정 `GetObject`라면 ACL 의존을 보여 줄 수 있습니다. 예외에 해당하지 않는 ACL을 설정한 `PutObject`에도 권한을 부여하는 요청이라는 이유로 `Yes`가 나올 수 있습니다. AWS가 설명하는 일반 사례에서 신호가 없으면 CloudTrail 필드가 생략되거나 S3 서버 액세스 로그에서 대시로 표시됩니다. 한 건의 빈 필드만으로 버킷 전체에 ACL 의존이 없다고 할 수 없습니다. 이벤트 자체가 없다면 [CloudTrail 데이터 이벤트 수집 범위]({{ '/ko/wiki/cloudtrail-s3-selector-evidence/' | relative_url }})부터 확인합니다.

**가상 타임라인**에서 `02:10Z`에 승인된 소유권 변경이 성공했습니다. `02:13Z`에 구형 업로더가 `AccessControlListNotSupported`를 받았고, 조사에서 불필요한 ACL 헤더를 확인했습니다. `02:15Z`에는 다른 클라이언트가 ACL 없이 업로드해 성공했습니다. 이 기록은 구형 클라이언트의 형식 불일치를 뒷받침합니다. 실패 요청과 재시도 기록을 보존하고, 해당 설정을 수정해 승인된 흐름을 다시 검증합니다. 변경 승인이 확인되지 않으면 영향을 받은 버킷과 권한, 당시 ACL, 실제 읽기 기록을 모아 대응과 롤백을 판단하세요.

## 5. 오프라인에서 가상 사례 13건 풀기

[Python 실습 파일 다운로드]({{ '/assets/labs/s3-object-ownership-evidence.py' | relative_url }}). 승인된 환경에서 Python 3.8 이상으로 실행합니다. 표준 라이브러리와 파일에 포함된 가상 자료만 사용합니다. 요청 성공 여부와 수집 범위는 각 문제에 주어진 관측값입니다. AWS에 접속하거나 자격 증명을 사용하지 않습니다.

~~~sh
python3 s3-object-ownership-evidence.py
~~~

실행하기 전에 3번, 7번, 11번, 12번 결과를 예상해 보세요. 3번은 enforced에서 허용하지 않는 ACL 형식, 7번은 버킷 소유자에게 전체 제어를 부여해도 업로더가 소유하는 경우입니다. 11번은 ACL을 부여하는 쓰기와 ACL에 의존한 읽기를 구분합니다. 12번은 수집 범위가 없어 증거가 부족하고, 13번은 기록은 있지만 ACL을 보여 주는 신호가 없습니다. 결과가 다르면 당시 모드, 작업, 헤더, 관측 결과와 수집 범위를 비교하세요.

13건은 Python 3.12.16에서 실행했습니다. 이 실습은 조사 판단을 확인하는 문제이며, AWS 정책 평가, SDK 오류 순서, 로그 전달, KMS를 재현하지 않습니다. AWS CLI 예시와 서비스 동작은 공식 문서에서 확인했습니다.

## 6. 확인 문제와 완료 기준

1. **업로드에 성공하면 협력사가 소유하나요?** Enforced에서는 버킷 계정입니다. ACL이 활성화된 모드라면 표와 실제 업로드 조건을 대조합니다.
2. **업로더가 올린 객체를 바로 읽을 수 있나요?** 읽기는 별도의 인가 요청입니다. 주체, 정확한 객체, 권한 경로를 확인합니다.
3. **구형 클라이언트 때문에 설정을 바로 되돌려도 되나요?** 예전 ACL이 다시 적용될 범위와 이전 소유권으로 돌아갈 객체를 먼저 확인합니다. 형식 불일치를 파악하고 정책이나 클라이언트 수정안을 시험하세요.
4. **객체 데이터 이벤트가 없으니 협력사 측에서 아무 작업도 하지 않았나요?** 선택기, 계정, 리전, 작업 범위, 전달 상태와 보존 기간부터 확인합니다. 가능하다면 클라이언트와 서버 기록을 대조합니다.

13건을 분류하고, 사건 당시 소유권 모드, 객체 요청 결과, 수집 공백을 각각 기록한 짧은 조사 메모를 작성하면 이 장을 마칠 수 있습니다.

## 공식 참고자료

검토일 2026-12-17.

- [S3 Object Ownership](https://docs.aws.amazon.com/AmazonS3/latest/userguide/about-object-ownership.html)과 [AWS 2023년 4월 기본값 변경](https://aws.amazon.com/blogs/aws/heads-up-amazon-s3-security-changes-are-coming-in-april-of-2023/) · 현재 모드 설명과 당시 변경 범위입니다.
- [Object Ownership 오류](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-ownership-error-responses.html)와 [ACL 비활성화 사전 요건](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-ownership-migrating-acls-prerequisites.html) · 현재 오류와 전환 절차를 확인할 수 있습니다.
- [S3 ACL 개요](https://docs.aws.amazon.com/AmazonS3/latest/userguide/acl-overview.html)와 [S3 CloudTrail 이벤트](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html) · ACL 신호와 관리·데이터 이벤트 수집 범위입니다.
- [GetBucketOwnershipControls API](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketOwnershipControls.html)와 [AWS CLI v2 명령 문서](https://docs.aws.amazon.com/cli/latest/reference/s3api/get-bucket-ownership-controls.html) · 조회 권한과 예상 소유자 확인 조건입니다.
