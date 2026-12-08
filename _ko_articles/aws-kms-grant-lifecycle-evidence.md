---
title: "AWS KMS grant 증거 · 권한 부여부터 키 사용과 제거까지"
description: "CloudTrail과 인벤토리로 KMS grant의 수명 주기를 추적하고, 가상 사례 10건에서 Decrypt 요청과 권한 범위를 대조합니다."
category: cloud
tags: [AWS, AWS KMS, CloudTrail, IAM, Blue Team, DFIR]
level: Intermediate
updated: "2026-12-09"
translation_url: /wiki/aws-kms-grant-lifecycle-evidence/
---

**학습 순서** · [AWS KMS 키 정책과 키 사용 증거]({{ '/ko/wiki/aws-kms-evidence/' | relative_url }}) → grant 수명 주기 → [CloudTrail 로그 무결성과 수집 범위]({{ '/ko/wiki/cloudtrail-log-integrity/' | relative_url }}).

KMS 경보에 grant 생성이 기록됐고, 이후 배치 역할이 `Decrypt`를 호출했습니다. 앞의 기록은 사용할 수 있는 권한이 바뀌었음을 보여 주고, 뒤의 기록은 API 요청이 있었음을 보여 줍니다. 두 기록을 연결하려면 어떤 키와 주체였는지, 허용된 동작과 요청 조건이 맞는지, 어느 일이 먼저였는지 확인해야 합니다.

## 1. 먼저 익힐 용어

**KMS grant**는 지정한 주체에게 KMS 키 하나에서 일부 동작을 허용하는 권한 부여 수단입니다. 서비스는 자원이나 작업이 유지되는 동안 범위가 제한된 접근 권한을 필요로 하는 경우가 많습니다. 키 정책과 적용되는 IAM 정책도 인가 판단에 관여합니다. Grant는 허용 경로를 추가하며 거부 규칙을 담지 않습니다. 워크로드가 멈춰도 종료 또는 취소되기 전까지 남을 수 있어 수명 주기를 확인해야 합니다.

| 용어 | 의미 | 확인할 증거 |
| --- | --- | --- |
| 발급 주체 | 생성을 요청한 주체 | `CreateGrant.userIdentity`와 세션 정보 |
| 수혜 주체(grantee) | 명시된 권한을 받는 주체 | 생성 요청과 인벤토리. 이후 실제 호출자와 대조 |
| Grant ID | 해당 grant를 관리할 때 쓰는 식별자 | 생성 이벤트의 `responseElements.grantId`. 키의 전체 ARN과 함께 사용 |
| Grant token | 생성 변경이 전파되기 전에도 바로 권한을 쓸 수 있도록 API가 돌려주는 참조 값 | AWS 문서에 따르면 생성 이벤트와 목록 응답에는 토큰이 없음. 감사 기록 대조에는 grant ID 사용 |
| 암호화 컨텍스트 | 대칭 KMS 연산에서 데이터와 용도를 연결할 수 있는 비밀이 아닌 문자열 쌍 | Grant 제약과 요청 컨텍스트를 비교. 민감한 값은 컨텍스트에 넣지 않음 |

`EncryptionContextEquals`는 지정된 쌍만 정확히 있어야 합니다. `EncryptionContextSubset`은 지정된 쌍을 모두 포함하면 다른 쌍을 허용합니다. 예를 들어 제약이 `Workload=training`이고 요청에 `Batch=12`도 있으면 Subset에는 부합합니다. Equals에는 지정된 한 쌍만 있어야 부합합니다. 이 비교는 grant의 권한 조건에 대한 것입니다. 컨텍스트에 묶인 암호문을 대칭 키로 복호화하려면 실제 요청의 컨텍스트도 암호화 때와 일치해야 합니다. 이 제약은 암호화 컨텍스트를 받는 동작에 적용됩니다. `GranteeServicePrincipal`로 생성하는 서비스 주체 grant에는 AWS가 `SourceArn` 제약과 종료 주체 또는 종료 서비스 주체를 요구합니다. 이 경우 어느 자원을 대신한 요청인지 따로 확인하세요. 실습은 대칭 키에서 IAM 역할에 부여한 경우만 다룹니다.

## 2. 정상 흐름을 따라가기

1. **생성.** 가상의 훈련 계정에서 승인된 배포 세션이 대칭 키 하나에 대한 grant를 배치 역할에 부여합니다. `Workload=training`으로 정확히 일치할 때 `Decrypt`를 허용합니다. 생성 응답으로 grant를 식별할 수 있습니다. 발급 주체와 배치 역할은 서로 다릅니다.
2. **사용.** 배치가 역할을 맡은 세션으로 실행되고, 암호화된 데이터 키를 복호화하기 위해 예상 컨텍스트로 KMS를 호출합니다. 맡은 역할과 실제 세션의 식별자를 둘 다 보존하세요. 키·역할·동작·시각·제약이 모두 맞으면 해당 grant를 권한 경로의 후보로 볼 수 있습니다. 성공한 호출에는 키 정책, 적용 가능한 IAM 정책이나 다른 grant를 통한 허용 경로도 있을 수 있습니다.
3. **제거.** 권한이 있는 워크플로가 정상 정리에 `RetireGrant`를 사용하거나, 권한이 있는 키 관리자가 `RevokeGrant`로 해당 grant를 취소합니다. 두 API 모두 그 grant의 허용 경로를 제거하지만 호출에 필요한 권한은 다릅니다. AWS는 생성·종료·취소가 전파되는 데 시간이 걸릴 수 있다고 명시합니다. 같은 키의 인벤토리와 대조 시험으로 남은 접근 경로를 확인하세요.

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/aws-kms-grant-lifecycle-ko.svg' | relative_url }}" width="344" height="320" alt="생성과 제거는 grant의 수명 주기입니다. Decrypt 요청과 결과는 별도로 기록되며, 요청의 범위와 시각을 grant 수명 주기와 대조합니다.">
  <figcaption>같은 키에서 남는 두 종류의 증거입니다. 키 사용 기록의 범위와 시각을 grant 수명 주기와 대조합니다.</figcaption>
</figure>

## 3. 기록을 연결하기 전에 각 필드 확인하기

| 기록 | 확인할 필드와 수집 조건 | 확인되는 사실 |
| --- | --- | --- |
| 성공한 `CreateGrant` | `eventSource=kms.amazonaws.com`, 호출 결과, `responseElements.grantId`, `requestParameters`의 수혜 주체·동작·제약 | 관측한 범위로 grant가 생성됨 |
| `Decrypt` | 읽기 관리 이벤트. `eventTime`, `eventID`, `requestID`, 호출자와 세션 발급 역할, 키, 컨텍스트, `errorCode`가 있으면 보존 | 키 사용 시도와 기록된 결과. AWS의 성공 예제에서도 `responseElements`는 `null` |
| `RevokeGrant` 또는 `RetireGrant` | 결과를 보존하고 식별 가능한 경우 grant와 키를 확인. 종료 API는 grant token으로 요청하는 경우도 있음 | 성공한 요청이 처리됐으며, 변경이 모든 곳에 전파되기까지 지연될 수 있음 |
| 승인된 `ListGrants` 인벤토리 | 해당 키에 `kms:ListGrants` 권한이 필요. 정확한 키의 모든 페이지와 수집 시각 보존 | 수집 시점에 보인 grant. 이전 이력은 CloudTrail에서 확인 |

될 수 있으면 키의 전체 ARN을 사용하세요. AWS 문서상 2022년 12월 이후 CreateGrant CloudTrail 이벤트의 `responseElements.keyId`에 키 ARN이 포함됩니다. 오래됐거나 불완전한 기록이라면 KMS 자원 ARN을 확인하거나 정확한 계정과 리전에서 키 ID를 확인합니다. 키가 모호한 상태에서는 두 기록이 같은 키에 해당한다고 단정하지 않습니다. IAM 역할에 부여한 경우 이후의 역할 세션 기록에 있는 `userIdentity.sessionContext.sessionIssuer.arn`으로 발급 역할을 식별할 수 있습니다. 실제 세션 구분을 위해 `userIdentity.arn`과 세션 세부 정보도 남기세요. 서비스 호출자나 특정 세션에 권한을 부여한 경우에는 신원 필드 구성이 달라질 수 있습니다.

CloudTrail 이벤트 기록은 리전별 최근 90일의 관리 이벤트를 제공합니다. 조직 트레일, 이벤트 데이터 스토어, 수집기는 수집 범위가 다를 수 있습니다. 필요한 경우 키 소유 계정과 호출자 계정을 모두 확인하고, 리전·읽기/쓰기 선택기·KMS 제외 설정·보존 기간·후속 수집을 확인하세요. 쓰기 전용 트레일에는 생성 기록이 보이면서 `Decrypt`는 빠질 수 있습니다. 교차 계정 조사에서 양쪽 기록을 수집할 수 있다면 AWS가 제공하는 `sharedEventID`로 같은 동작의 사본을 연결하세요. 건수는 논리적으로 한 건으로 세고 양쪽 기록은 교차 확인용으로 남깁니다.

## 4. 예상 밖의 grant를 조사하고 대응 결과 확인하기

- **승인된 배포 범위와 비교합니다.** 성공한 `CreateGrant`부터 확인합니다. 예정에 없던 발급 주체나 수혜 계정, 추가된 `Decrypt` 또는 `CreateGrant`, 승인된 변경보다 넓어졌거나 빠진 제약을 우선 검토하세요. 정상 서비스 배포에서도 grant가 많이 생길 수 있습니다. 예상 자원·역할·변경 티켓·서비스 동작과 비교하며, 기록의 빈 필드는 원문이나 인벤토리를 확인할 때까지 미확인으로 둡니다.
- **사용 기록을 별도로 찾습니다.** 같은 키, 실제 호출자, 동작, UTC 구간, 컨텍스트를 기준으로 읽기 이벤트를 검색합니다. 범위가 맞지 않는 경우도 비교 근거로 남기세요. 일치하는 호출이 성공했다면 작업 기록을 대조하고, 필요하면 객체 접근 로그로 확인합니다. KMS 성공은 해당 연산의 결과를 보여 줍니다. 객체가 내려받아졌는지와 전송량은 객체 계층의 증거가 필요합니다.
- **제거 후 남은 접근을 확인합니다.** 운영 권한 변경 전에 키와 서비스의 담당자와 협의하고 원본 이벤트, 인벤토리, 적용 정책을 보존합니다. 승인 범위에서 해당 grant를 제거하고 전파 상태를 확인하세요. 사용이 계속되면 겹치는 grant와 정책 경로를 검토합니다. 영향 범위의 승인된 일회용 대조군으로 접근 결과를 확인하고 정상 워크로드에 필요한 접근이 유지되는지도 따로 확인합니다. 제거 직후 성공에는 전파 지연, 타임스탬프 정밀도, 다른 허용 경로가 영향을 줄 수 있습니다. 일정 시간이 지났다는 사실만으로 접근 차단을 확정할 수 없습니다.

## 5. 오프라인 증거 실습

[Python 분석기]({{ '/assets/labs/aws-kms-grant-correlation.py' | relative_url }}){: download="aws-kms-grant-correlation.py" }와 [가상 JSON 자료]({{ '/assets/labs/aws-kms-grant-cases.json' | relative_url }}){: download="aws-kms-grant-cases.json" }를 같은 폴더에 저장하세요. 본인이 소유하거나 사용 승인을 받은 환경에서 Python 3.9 이상으로 실행합니다. 서로 독립적인 훈련 사례를 정규화했고 시각은 상대 초로 표현했습니다. 스크립트는 로컬 자료만 읽으며 AWS 호출이나 정책 평가를 수행하지 않습니다.

```bash
python3 aws-kms-grant-correlation.py aws-kms-grant-cases.json
```

| 사례 | 기대 결과 | 해석 |
| --- | --- | --- |
| `equals-match`, `equals-extra`, `subset-extra` | 부합 1건, 0건, 1건 | 추가 쌍이 있을 때 Equals와 Subset의 결과가 갈림 |
| `unknown-context`, `overlap` | 컨텍스트 미확인, 부합 2건 | 필드 누락과 권한 범위 중첩이 귀속 판단을 제한함 |
| `different-key`, `access-denied` | 부합 0건, 실패가 기록됨 | 역할이 같아도 키가 다를 수 있으며, 호출이 실패할 수 있음 |
| `after-revoke` | 제거 기록 뒤 성공 | 전파 지연과 다른 접근 경로 확인 |
| `creation-only`, `write-only-collection` | 사용 미관측, 읽기 수집 공백 | 수집 범위를 먼저 확인해야 기록 부재를 해석할 수 있음 |

분석기는 유효 구간과 범위를 비교합니다. ‘부합’은 자료가 실습의 조건에 들어맞았다는 뜻입니다. 후보가 하나여도 실제 인가 경로를 확정하지는 못합니다. `after-revoke`에서는 제거 기록 시각을 비교 기준으로 사용해 이후의 성공을 조사 대상으로 표시합니다. 전파 지연, 서비스 주체, 교차 계정 권한, 정책 시뮬레이션은 모델링하지 않습니다. 2026-12-09 Python 3.12.16에서 **10건 모두** 기대한 결과와 일치했습니다. AWS API 동작과 CloudTrail 형식은 공급자 문서로 확인했으며, 사례는 오프라인에서 생성했습니다.

파일을 읽지 못하면 두 파일의 이름, 실행 위치, 자료 형식을 확인하세요. 예상과 다른 결과라면 해당 사례의 키 ARN, 시각, 컨텍스트를 먼저 살펴보세요. 추가 음성 대조로 JSON을 복사해 `equals-match`의 사용 이벤트에 있는 키 ARN만 바꿔 보세요. 저장된 기대값을 그대로 두면 `no-compatible-grant`가 출력되고 종료 상태는 1이 됩니다.

## 6. 확인 문제와 완료 기준

1. **CreateGrant가 성공했습니다. 실제 키 사용은 무엇으로 확인하나요?** 별도 KMS 사용 이벤트의 결과·신원·범위를 확인합니다. 먼저 읽기 관리 이벤트 수집 여부를 확인하세요.
2. **성공한 Decrypt에 부합하는 grant가 하나입니다. 실제 인가 경로를 알 수 있나요?** 관측 필드가 부합한다는 뜻입니다. 경로를 판단하려면 겹치는 grant와 정책을 확인해야 합니다.
3. **목록에서 grant가 사라졌는데 이후 호출이 성공했습니다. 어디를 확인하나요?** 시각, 전파 여부, 정확한 키와 세션, 적용 가능한 다른 권한을 확인합니다. 범위를 제한한 승인된 대조 시험과도 비교합니다.
4. **컨텍스트에 쌍 하나가 추가되면 Equals와 Subset은 어떻게 달라지나요?** 지정된 쌍이 모두 일치하면 Subset은 추가 쌍을 허용합니다. Equals는 지정된 쌍만 허용합니다.

**완료 기준.** 열 가지 결과를 재현하고 grant ID를 수명 주기 연결에 쓰는 이유를 설명합니다. 사용 이벤트가 grant에 부합한다고 판단하는 조건 두 가지를 밝히고, 수집 공백과 수집 범위 내 미관측을 가르는 확인 방법 한 가지를 제시하세요.

## 공식 참고자료

2026-12-09 검토. 현재 AWS KMS·CloudTrail 문서를 기준으로 작성했습니다. AWS가 명시한 CreateGrant 키 ARN 필드 적용 시점은 2022년 12월입니다. 이전 예제는 기록 구조를 파악하는 데 활용하고 실제 조사에서는 수집한 원본과 스키마를 확인하세요.

- [AWS KMS grant와 전파 지연](https://docs.aws.amazon.com/kms/latest/developerguide/grants.html) · [Grant 권장 사항](https://docs.aws.amazon.com/kms/latest/developerguide/grant-best-practices.html)
- [CreateGrant API](https://docs.aws.amazon.com/kms/latest/APIReference/API_CreateGrant.html) · [ListGrants API](https://docs.aws.amazon.com/kms/latest/APIReference/API_ListGrants.html) · [RetireGrant API](https://docs.aws.amazon.com/kms/latest/APIReference/API_RetireGrant.html) · [RevokeGrant API](https://docs.aws.amazon.com/kms/latest/APIReference/API_RevokeGrant.html)
- [CreateGrant CloudTrail 필드](https://docs.aws.amazon.com/kms/latest/developerguide/ct-creategrant.html) · [Decrypt CloudTrail 예제](https://docs.aws.amazon.com/kms/latest/developerguide/ct-decrypt.html)
- [CloudTrail 관리 이벤트 선택](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-management-events-with-cloudtrail.html) · [리전별 이벤트 기록](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html) · [CloudTrail 이벤트 필드](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html)
