---
title: "AWS IAM Identity Center 조사 · 로그인부터 API 호출까지"
description: "인증, 포털 접근, 대상 계정의 API 호출을 CloudTrail에서 구분하고 오프라인 대조 시험 11건으로 확인합니다."
category: cloud
tags: [AWS, IAM Identity Center, CloudTrail, Identity, Blue Team, DFIR]
level: Beginner
updated: "2026-12-13"
translation_url: /wiki/aws-identity-center-session-evidence/
---

CloudTrail에 09:00 AWS IAM Identity Center 로그인 성공과 2분 뒤 S3 객체 읽기가 기록됐습니다. 두 기록에는 같은 디렉터리 사용자가 나옵니다. 그 읽기가 정확히 그 로그인에서 이어졌는지 판단하려면 각 기록이 무엇을 식별하는지, 서로 연결할 근거가 있는지 살펴야 합니다.

## 1. 지금 조사하는 단계는 어디인가요?

**IAM Identity Center**는 조직의 구성원이 AWS 계정과 애플리케이션에 접근할 수 있도록 합니다. **ID 소스**는 사용자와 그룹 정보를 제공합니다. 외부 **ID 공급자(IdP)**가 사용자를 인증한 뒤 IAM Identity Center로 SAML 어설션을 보낼 수 있습니다. **Identity Store**는 디렉터리의 식별자를 제공합니다. AWS 계정 **할당**은 사용자나 그룹과 대상 계정, **권한 세트(permission set)**를 연결합니다. 권한 세트는 대상 계정의 역할에 구성할 접근 권한을 정의합니다. **AWS STS**는 역할 세션의 임시 자격 증명을 발급합니다. 포털 세션과 IAM 역할 세션은 수명과 기록이 서로 다릅니다.

| 기록 또는 필드 | 확인할 수 있는 것 | 판단 범위 |
| --- | --- | --- |
| `signin.amazonaws.com`의 `CredentialChallenge`, `CredentialVerification`, `UserAuthentication` | 어떤 인증 요구가 있었는지, 개별 검사 결과와 로그인 완료 여부를 확인합니다. 관련 계정과 로그 범위에서 `additionalEventData.AuthWorkflowID`로 묶습니다. | 한 요소를 통과한 뒤 다른 요소에서 실패할 수 있습니다. 로그인 완료만으로 계정 역할을 사용했다고 판단할 수 없습니다. |
| `sso.amazonaws.com`의 `ListAccounts`, `GetRoleCredentials` 등 | AWS가 문서화한 포털 맥락에서 `userIdentity.credentialId`로 같은 포털 세션의 동작을 묶거나, OIDC 호출에 쓰인 액세스 토큰을 식별합니다. | 로그인 쪽 `credentialId`는 내부용이며 AWS는 포털 기록과 연결하는 데 사용하지 말라고 안내합니다. STS 액세스 키 ID는 별도 값입니다. |
| `userIdentity.onBehalfOf`의 `identityStoreArn`과 `userId` | 두 값이 함께 기록되면 해당 디렉터리의 사용자를 식별합니다. | 한 사용자가 여러 세션을 동시에 가질 수 있습니다. 사용자 이름이나 저장소가 빠진 사용자 ID만으로는 식별 근거가 약합니다. |
| 대상 계정의 `s3.amazonaws.com` / `GetObject` 같은 이벤트 | CloudTrail 수집 범위에 포함됐다면 API 요청, 리소스, 역할, 결과를 확인합니다. | 요청과 처리 결과를 따로 읽습니다. 읽기 성공만으로 당시 장치 앞에 있던 사람이나 데이터의 후속 사용, 업무 승인 여부를 알 수 없습니다. |

<figure>
  <img src="{{ '/assets/diagrams/aws-identity-center-session-ko.svg' | relative_url }}" alt="로그인 이벤트는 로그인 안에서 워크플로 ID를 공유합니다. 포털 이벤트는 지원되는 맥락에서 포털 세션 또는 OIDC 액세스 토큰 ID를 사용합니다. 대상 계정 서비스는 API 동작과 역할을 기록합니다. 지원되는 경우 저장소 ARN과 사용자 ID 쌍으로 같은 사용자를 확인하며 세션 연결에는 별도 증거가 필요합니다.">
  <figcaption>화살표는 접근 단계를 나타냅니다. 각 단계의 식별자는 서로 다른 질문에 답합니다.</figcaption>
</figure>

## 2. 정상적인 AWS 계정 접근 따라가기

다음은 가상 사례이며 시각은 UTC입니다. 표기는 실제 식별자를 대신한 예시로 자격 증명은 포함하지 않습니다.

1. **09:00, 디렉터리 인증.** 평소 읽기 전용 권한 세트를 쓰는 지원 담당자가 로그인합니다. `CredentialChallenge`와 `CredentialVerification`으로 어떤 요소를 확인했고 결과가 어땠는지 봅니다. 같은 워크플로의 `UserAuthentication`은 로그인 절차가 성공적으로 마무리됐음을 보여 줍니다. 외부 IdP를 사용하는 경우 Identity Center는 어설션 확인 흐름을 기록합니다. 실제로 어떤 MFA나 장치 조건이 적용됐는지는 IdP의 감사 기록을 확인합니다.
2. **09:01, 포털.** 문서에서 설명하는 OIDC 기반 AWS CLI 흐름에서 `ListAccounts`와 성공한 `GetRoleCredentials`가 같은 포털 액세스 토큰 맥락에 속합니다. 두 번째 작업은 할당된 역할의 임시 STS 자격 증명을 반환합니다. 관측 가능한 범위에서 요청된 계정과 역할, 성공·실패 여부를 확인합니다. API 응답 규격에는 자격 증명이 정의돼 있지만 CloudTrail 기록의 응답 필드는 일부를 생략하거나 가릴 수 있습니다. 비밀 액세스 키, 세션 토큰, 베어러 토큰은 조사 메모에 남기지 않습니다.
3. **09:02, 대상 리소스.** 워크로드 계정에 승인된 시험 객체의 성공한 S3 `GetObject`가 기록됩니다. 이 예시의 환경은 역할 세션과 `onBehalfOf`의 저장소·사용자 쌍을 기록합니다. 해당 디렉터리 사용자를 대신해 성공한 요청임을 알 수 있습니다. 문제의 CLI 발급 건을 이 요청에 연결하려면 세션 수준의 근거가 더 필요합니다. 신뢰할 수 있는 발급 기록에 STS 액세스 키 ID가 있다면 대상 이벤트의 `userIdentity.accessKeyId`와 비교하고 계정, 역할, 시각을 맞춥니다. 그런 증거가 없다면 포털 토큰 ID나 시각이 가깝다는 이유로 대체하지 말고 공백을 기록합니다.

## 3. 필드 변경과 오탐 가능성 검토하기

AWS는 IAM Identity Center CloudTrail 이벤트의 필드 변경을 공지했고 **2025-11-26**에 배포 완료를 알렸습니다. 이 변경이 적용된 Identity Center 이벤트에서는 기존 `userIdentity.userName`과 `userIdentity.principalId`가 빠졌습니다. 기록에 두 값이 있다면 저장소 ARN과 사용자 ID를 함께 사용하세요. 과거 기록과 다른 이벤트 종류에서는 사용자 이름이 다른 방식으로 나타날 수 있습니다. AWS 문서상 **신뢰할 수 있는 ID 전파의 간소화 방식**을 켜면, 지원되는 서비스에서 사용자 맥락을 실은 요청의 `userIdentity.onBehalfOf`에 `subject`, `subjectType`, `issuer`가 추가될 수 있습니다. 서비스, 자격 증명, 인스턴스 설정에 따라 적용 여부가 다릅니다. 필드를 필수로 가정하기 전에 조사 시점의 원본 이벤트를 확인하세요. `AssumedRole`, `IdentityCenterUser`, 역할 세션 이름은 서로 다른 맥락을 보여 줍니다. `AWSReservedSSO_`로 시작하는 역할 이름은 권한 세트에서 만들어진 역할의 단서이며 사용자 자체를 특정하지는 못합니다.

- **세션 탈취나 오용 가능성.** 이미 발급된 자격 증명으로 활동하면 같은 시간대에 새 로그인이 없을 수 있습니다. 처음 보는 계정·역할·리소스 접근은 업무상 기대되는 행동, 승인된 변경, 디렉터리 할당, 단말 또는 IdP 증거와 함께 확인하세요. 예약된 작업이나 이전 세션의 정상 재사용도 가능한 설명입니다.
- **기록 공백과 동작 부재.** 데이터 이벤트 선택기, 계정·리전 범위, 전달 실패나 보존 기간 때문에 대상 이벤트를 볼 수 없을 수 있습니다. 사용자 맥락을 전파하지 않는 접근 경로에서는 `onBehalfOf`도 빠질 수 있습니다. 어떤 데이터가 수집됐는지와 인증 방식부터 확인합니다.
- **같은 이름이나 ID 문자열.** 디렉터리가 다르면 같은 이름이나 ID 문자열이 다른 사용자를 가리킬 수 있습니다. 완전한 저장소·사용자 쌍을 비교하세요. 오늘 조회한 사용자 이름은 사고 당시 이름과 다를 수 있습니다. 출발지 IP나 User-Agent는 조사 방향을 잡는 단서지만 단독으로 행위자나 침해를 확정할 수 없습니다.

## 4. 블루팀의 수집·탐지·대응

1. **수집 범위를 정하고 로그 원본을 보존합니다.** IAM Identity Center 활동이 기록된 계정·리전과 대상 활동이 기록된 멤버 계정·리전의 원본을 확보합니다. `eventTime`, `eventID`, `requestID`, `recipientAccountId`, 이벤트 소스와 이름, 분류, 응답·오류, 식별 필드를 보존합니다. 수집 지연, 내보내기 필터, 확보하지 못한 자료도 기록합니다. 외부 인증이라면 승인된 IdP 감사 기록과 사고 시점에 적용된 할당·정책 이력을 확보하세요.
2. **각 단계부터 재구성합니다.** 로그인 이벤트는 워크플로로, 포털 이벤트는 문서화된 해당 맥락의 식별자로만 묶습니다. 리소스 호출은 세션 발급 역할과 동작·객체, 계정, 처리 결과를 확인합니다. S3 객체 읽기를 보려면 당시 트레일 또는 이벤트 데이터 스토어가 해당 객체 범위를 **데이터 이벤트**로 수집했는지 확인해야 합니다. 일반 Event history는 계정·리전별 최근 90일의 관리 이벤트 범위라 객체 읽기를 보완할 수 없습니다. 필드가 기록되지 않은 경우와 파서가 중첩 필드를 빠뜨린 경우를 구분하도록 원본을 보존합니다.
3. **평소 활동과 비교해 이상을 찾습니다.** 범위를 정한 뒤 계정 자격 증명 조회 성공에 이어 같은 저장소·사용자가 예상 밖의 계정이나 리소스에 접근했는지, 할당 변경 뒤 낯선 접근이 생겼는지, 차단 뒤 거부 기록이 있는지 살핍니다. 사용자 일치와 정확한 세션 일치는 각각 어떤 근거가 있는지 남깁니다. 로그인 건수를 읽기 횟수로 세지 말고 대상 서비스 결과를 확인합니다. 전송량이나 후속 사용까지 판단해야 한다면 서비스 증거를 더 대조합니다.
4. **포털과 역할 접근을 각각 차단하고 확인합니다.** 사고 대응 절차에 따라 IdP와 AWS 담당자가 조율하고, 영향받은 다른 계정과 감사 기록을 확인합니다. AWS 문서에 따르면 포털 세션을 종료해도 콘솔이나 CLI에서 이미 실행 중인 IAM 역할 세션은 끝나지 않습니다. 기존 역할 세션은 별도 평가하고, 필요한 경우 권한 세트에서 만든 활성 역할 세션을 차단하는 승인된 AWS 절차를 적용합니다. 승인 범위에서 새 발급과 기존 역할 자격 증명으로의 접근을 모두 확인하고 세션 수명을 고려합니다. 조치 범위와 시각, 확보할 수 있는 거부 증거를 기록하세요.

## 5. 승인된 오프라인 실습

<a href="{{ '/assets/labs/review-identity-center.py' | relative_url }}" download>Python 실습 파일</a>을 내려받아 자신의 작업 공간에서 Python 3.10 이상으로 실행하세요. 메모리에 담은 가상 기록만 사용합니다. `plane`, `portal_context`, `result`는 실습에서 정한 필드 이름입니다. 네트워크에 연결하지 않으며 AWS 계정이나 자격 증명, 외부 패키지, 내보낸 로그가 필요 없습니다.

```bash
python3 review-identity-center.py
```

| 비교할 출력 줄 | 기대 결과 |
| --- | --- |
| `one login workflow`, `OIDC portal pair` | 해당 단계 안에서 로그인 워크플로 일치 또는 포털 세션·토큰 맥락 일치를 확인합니다. |
| `login vs portal`, `browser vs OIDC`, `portal vs resource` | 같은 디렉터리 사용자라는 단서는 있지만 정확한 세션 연결은 입증되지 않습니다. 일부 예시는 맥락이 다른 식별자에 일부러 같은 문자열을 넣었습니다. |
| `same label in different stores`, `resource without scoped identity` | 서로 다른 디렉터리 사용자이거나 식별 근거가 부족합니다. |
| `observed read`, `observed denial`, `credential issuance alone` | 각각 객체 API 요청 성공, 거부, 읽기 미확인입니다. |

`11/11 controls passed.`가 정상입니다. 기대와 다르면 기대값을 출력하고 0이 아닌 종료 코드를 반환합니다. 결과를 재현하려면 Python 버전과 내려받은 원본을 확인하세요. 범위의 중요성을 직접 보려면 실습 파일의 복사본에서 `different_store`의 `store="STORE-B"`를 `store="STORE-A"`로 바꿔 보세요. 이제 같은 디렉터리 사용자로 판정해 해당 대조 시험이 실패합니다. Python 3.12.16에서 실행했습니다. AWS 서비스 동작과 필드 적용 범위는 공식 문서로 검토했으며 실제 AWS 계정과 운영 CloudTrail은 사용하지 않았습니다.

## 6. 확인 문제와 완료 기준

1. **자격 증명 검사는 성공했지만 `UserAuthentication`은 보이지 않습니다. 무엇을 알 수 있나요?** 한 요소를 통과했을 수 있습니다. 성공 또는 실패를 판단하기 전에 같은 워크플로의 후속 기록, ID 소스, 수집 범위를 확인하세요.
2. **로그인 기록과 포털 기록의 `credentialId`가 같은데 연결할 수 있나요?** AWS가 로그인 값을 내부용이라고 명시합니다. 동일 사용자 근거와 정확한 세션을 입증할 근거를 구분해 보존하세요.
3. **포털 세션을 종료한 뒤 S3 호출이 성공했습니다. 포털이 다시 사용됐나요?** 이전에 발급된 역할 자격 증명이 계속 동작했을 수 있습니다. 역할 세션, 발급 기록과 실제 차단 기록을 확인합니다.
4. **객체 데이터 이벤트에 역할 ARN은 있지만 `onBehalfOf`가 없습니다. 어디까지 알 수 있나요?** 역할 세션과 동작을 조사할 수 있습니다. 사용자를 특정하려면 신뢰할 수 있는 발급 기록이나 독립적인 식별 증거가 더 필요하며, 끝내 확인되지 않을 수도 있습니다.

세 단계를 재구성하고, 각 연결이 입증하는 범위와 빠진 관측을 설명할 수 있으면 완료입니다. 이어서 [AWS IAM 역할 조사]({{ '/ko/wiki/aws-iam-role-evidence/' | relative_url }}), [STS 출처 식별 값 조사]({{ '/ko/wiki/aws-sts-source-identity-evidence/' | relative_url }}), [S3 객체 읽기 조사]({{ '/ko/wiki/s3-object-read-evidence/' | relative_url }})를 살펴보세요.

## 공식 참고자료

검토일은 2026-12-13입니다. CloudTrail과 IAM Identity Center의 현행 AWS 설명서를 기준으로 했으며, 2025년 공지는 과거 필드 전환 시점을 설명합니다.

- [AWS · IAM Identity Center 로그인 이벤트](https://docs.aws.amazon.com/singlesignon/latest/userguide/understanding-sign-in-events.html)와 [이벤트 예시](https://docs.aws.amazon.com/singlesignon/latest/userguide/sign-in-events-examples.html).
- [AWS · CloudTrail 조사 사례와 연결 범위](https://docs.aws.amazon.com/singlesignon/latest/userguide/sso-cloudtrail-use-cases.html) 및 [CloudTrail 사용자 필드와 포털 이벤트](https://docs.aws.amazon.com/singlesignon/latest/userguide/sso-info-in-cloudtrail.html).
- [AWS Security Blog · CloudTrail 이벤트 변경](https://aws.amazon.com/blogs/security/modifications-to-aws-cloudtrail-event-data-of-iam-identity-center/). 2025년 11월 배포 완료 안내가 포함돼 있습니다.
- [AWS · GetRoleCredentials API](https://docs.aws.amazon.com/singlesignon/latest/PortalAPIReference/API_GetRoleCredentials.html) 및 [CloudTrail userIdentity](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html).
- [AWS · CloudTrail 데이터 이벤트](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html), [Event history 범위](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html) 및 [IAM Identity Center 인증 세션 수명](https://docs.aws.amazon.com/singlesignon/latest/userguide/authconcept.html).
- [AWS · 활성 권한 세트 세션 차단](https://docs.aws.amazon.com/singlesignon/latest/userguide/revoke-user-permissions.html). 필요한 사전 요건을 갖춘 승인된 사고 대응자가 적용하는 절차입니다.
