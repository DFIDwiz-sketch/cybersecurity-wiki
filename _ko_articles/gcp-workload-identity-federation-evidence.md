---
title: "Google Cloud 워크로드 아이덴티티 제휴 · STS 토큰 교환 추적"
description: "외부 워크로드에서 STS, 선택적인 서비스 계정 위임, 대상 API까지 이어지는 경로를 감사 로그로 확인합니다."
category: cloud
tags: [Google Cloud, Workload Identity Federation, IAM, Audit Logs, Blue Team, DFIR]
level: Beginner
updated: "2026-12-09"
translation_url: /wiki/gcp-workload-identity-federation-evidence/
---

외부 CI의 빌드 작업이 Google Cloud에서 Pub/Sub 주제를 만들었습니다. 대상 로그에는 서비스 계정이 기록돼 있습니다. 실제로 어떤 외부 작업이 실행됐고, 보안 토큰 서비스(STS)의 교환 로그로는 어디까지 확인할 수 있을까요? 외부 ID를 신뢰하는 단계부터 살펴보고, 리소스 변경을 조사할 때 필요한 기록을 연결해 봅니다.

**학습 경로** · [OAuth와 OpenID Connect]({{ '/ko/wiki/oauth-oidc-evidence/' | relative_url }}) → 워크로드 아이덴티티 제휴 → [서비스 계정 위임 증거]({{ '/ko/wiki/gcp-service-account-impersonation-evidence/' | relative_url }}) → [IAM Deny 조사]({{ '/ko/wiki/gcp-iam-deny-evidence/' | relative_url }})

## 1. 외부 워크로드가 Google Cloud에 접근하는 과정

**워크로드 아이덴티티 제휴(WIF)**는 외부에서 발급된 자격 증명으로 워크로드가 Google Cloud에 임시로 접근하는 방식입니다. CI에서 실행하는 작업도 워크로드입니다. **ID 공급자(IdP)**는 작업이나 신원에 대한 정보인 클레임을 자격 증명에 담아 발급합니다. 이 장에서 다루는 외부 자격 증명은 OpenID Connect(OIDC) 토큰입니다. **워크로드 아이덴티티 풀**은 외부 주체를 구분하는 이름 공간이고, 풀 안의 **공급자**는 신뢰할 외부 발급자와 클레임 처리 방식을 지정합니다. **STS**는 공급자 설정에 따라 교환 요청을 평가하고 성공하면 제휴 토큰을 반환합니다.

1. CI 작업이 외부 자격 증명을 받습니다. 발급자(issuer)는 어떤 시스템이 서명했는지, 대상(audience)은 누구에게 전달하려는 자격 증명인지 알려 줍니다. 주체(subject)는 발급자의 규칙에 따라 특정 신원을 나타냅니다.
2. 공급자에 설정된 신뢰 조건에 따라 자격 증명을 검사하고, 클레임을 `google.subject` 같은 Google 속성에 매핑합니다. 속성 조건이 있다면 지정한 CI 조직에 속하는 경우처럼 교환을 허용하는 범위를 좁힙니다. 교환에 성공하면 매핑된 주체가 풀 안에서 제휴 주체를 식별합니다.
3. **직접 접근**에서는 지원되는 대상 API를 제휴 자격 증명으로 호출하고, 리소스가 그 제휴 주체의 권한을 평가합니다. **서비스 계정 위임**에서는 먼저 서비스 계정으로 활동할 권한이 필요합니다. 제휴 주체가 IAM Credentials를 통해 해당 계정의 단기 자격 증명을 받으면, 대상 API는 그 서비스 계정의 접근 권한을 평가합니다. 각 단계의 결과는 따로 확인합니다.

| 구성 요소 | 어떤 질문에 답하나요? |
| --- | --- |
| 발급자와 대상 | 누가 외부 자격 증명을 발급했고, 이 신뢰 관계에서 사용하도록 발급했나요? |
| 속성 매핑과 조건 | 공급자는 어떤 신원을 도출하며 어떤 클레임을 가진 자격 증명을 받아들이나요? |
| 서비스 계정 바인딩 | 위임 경로를 쓸 때 이 제휴 주체가 이 서비스 계정으로 활동할 수 있나요? |
| 대상 리소스 정책 | 실제 호출 주체가 지금 이 리소스에서 해당 작업을 수행할 수 있나요? |

<figure>
  <img src="{{ '/assets/diagrams/gcp-wif-evidence-ko.svg' | relative_url }}" width="440" height="360" alt="CI 자격 증명을 STS에서 교환한 제휴 주체는 지원되는 대상 API를 직접 호출하거나 서비스 계정의 단기 자격 증명을 발급받은 뒤 호출할 수 있습니다.">
  <figcaption>STS 교환, 선택적인 서비스 계정 자격 증명 발급, 대상 API 호출은 별개의 감사 대상입니다.</figcaption>
</figure>

## 2. 승인된 변경에서 증거 읽기

가상 사례입니다. 신원 프로젝트의 `build-demo` 풀에 `ci` 공급자가 있습니다. 승인된 작업의 외부 주체는 `workload-42`입니다. 이 공급자는 주체를 `/workloadIdentityPools/build-demo/subject/workload-42`로 끝나는 제휴 주체 URI에 매핑합니다. 조사할 때는 프로젝트 번호와 풀 ID를 포함한 전체 URI를 보존하세요. 서비스 계정은 별도의 배포 프로젝트에 있고 Pub/Sub 주제는 세 번째 프로젝트에 있습니다.

| 시각(UTC) | 증거 출처 | 확인할 수 있는 사실 |
| --- | --- | --- |
| 14:00:10 | 신원 프로젝트의 STS Data Access 로그. 메서드는 `google.identity.sts.v1.SecurityTokenService.ExchangeToken` | 이 OIDC 사례의 `authenticationInfo.principalSubject`는 외부 주체, `metadata.mapped_principal`은 매핑된 URI, `resourceName`은 공급자입니다. 이 기록에서 `status`가 비어 있거나 빠져 있으면 교환이 성공한 것입니다 |
| 14:00:12 | 서비스 계정 프로젝트의 `GenerateAccessToken` Data Access 로그 | `authenticationInfo.principalSubject`는 발급을 요청한 제휴 주체입니다. `resource.labels.email_id`가 있으면 어떤 서비스 계정의 자격 증명인지 확인할 수 있습니다. 요청이 성공했다면 발급 근거가 됩니다 |
| 14:00:30 | 대상 프로젝트의 Pub/Sub 주제 생성 Admin Activity 로그 | API가 성공했다면 기록된 서비스 계정이 변경을 수행했습니다. 서비스가 `serviceAccountDelegationInfo`를 남겼다면 그 안의 주체를 제휴 신원과 대조할 수 있습니다 |

이 예시에서는 배포 기록의 승인 작업과 예상 주제가 일치하며 각 단계의 식별자도 연결됩니다. 다만 같은 주체의 교환 기록 두 건이 모두 대상 호출보다 먼저 나올 수도 있습니다. 주체와 시각이 맞아도 해당 교환은 후보로 남습니다. 후보를 한 건만 수집했더라도 독립적인 요청이나 작업 증거 없이 특정 토큰과 호출을 일대일로 연결하지 마세요. 지원되는 API에 직접 접근한 경우에는 서비스 계정 발급 기록 없이 대상 이벤트가 생길 수 있습니다.

**먼저 STS의 요청 상태를 확인하세요.** `authorizationInfo`의 `sts.identityProviders.checkLogging`에 `granted=false`가 있으면 로깅 관련 권한을 검사한 것입니다. Google 문서에 따르면 이 검사가 교환을 실패시키지는 않습니다. 같은 기록에서 교환은 성공할 수 있습니다. 문서에 나온 교환 이벤트의 요청 상태 코드가 0이 아니면 교환 오류입니다. 잘못된 자격 증명이나 인수 같은 클라이언트 오류로 교환이 실패한 경우에는 이 STS 감사 로그가 생성되지 않는다고 Google은 설명합니다. 실패 신고에 해당하는 STS 기록이 없다면 로그 수집 범위와 함께 클라이언트와 IdP의 작업 로그를 확인하세요.

## 3. 블루팀의 수집·탐지·대응

1. **조회 전에 수집 범위를 확인합니다.** 교환을 관찰하려면 Google이 안내한 대로 풀과 공급자가 있는 프로젝트의 IAM 및 STS Data Access **Admin Read** 설정을 확인합니다. 위임 경로에서는 서비스 계정 프로젝트에 단기 자격 증명 발급을 기록하는 Data Access 설정이 필요합니다. 대상 메서드의 로그 종류와 프로젝트는 해당 서비스 문서에서 확인하세요. 현재 조회하는 버킷 또는 뷰, 싱크 필터나 제외 규칙, Data Access 열람 권한, 보존 기간도 확인합니다. 프로젝트의 Logs Viewer 역할만으로는 `_Default` 버킷의 Data Access 로그를 열람할 수 없습니다.
2. **신원과 정책 이력을 보존합니다.** `logName`, `insertId`, 이벤트의 시각, 공급자, 외부 주체, 매핑된 주체, 서비스 계정과 대상 리소스가 포함된 원본을 보존하세요. 이벤트 당시 공급자의 조건과 매핑, 승인된 배포와 IdP의 작업 식별자도 확보합니다. 로그 식별자는 그 기록의 맥락을 파악하는 데 쓰이며, 서비스 사이의 호출을 자동으로 연결해 주지는 않습니다. 일부 대상 서비스가 원래 호출자를 기록하지 않는다면 외부 주체를 확인할 수 있는 범위가 줄어듭니다.
3. **여러 신호를 함께 평가합니다.** 승인된 기준과 비교해 새 공급자나 예상 밖 외부 주체의 교환 성공을 조사합니다. 특히 승인되지 않은 공급자·정책 변경이나 예상하지 못한 대상 리소스 작업이 함께 나타나면 우선순위를 높일 근거가 됩니다. 하나의 발급자 URL을 여러 고객 조직이 공유할 수 있으므로 발급자와 대상뿐 아니라 조직 제한 조건도 확인하세요. 이름은 재사용될 수 있고 외부 주체 둘이 같은 `google.subject`로 매핑될 수 있습니다. Google은 GitHub Actions에서 이름에만 의존하기보다 `repository_owner_id`, `repository_id`와 같이 안정적인 숫자 클레임을 쓰도록 권고합니다. 공급자를 분리해야 하는지와 주체 매핑이 고유한지도 검토합니다.
4. **확인된 변경에 대응합니다.** 공급자와 리소스 IAM 이력을 보존하고 CI, 신원, 서비스 담당자와 조율합니다. 승인되지 않은 변경으로 확인되면 정상 변경 절차를 통해 승인된 조건이나 바인딩을 복원합니다. 이미 발급된 자격 증명과 영향을 받은 리소스 호출은 별도로 조사합니다. 변경 후 정상 작업과 리소스 접근이 기대대로 동작하는지 확인하고 남은 가시성 공백을 기록하세요.

**Logs Explorer**에서 읽기 전용으로 조사하려면 신원 프로젝트의 Data Access 기록을 볼 수 있는 승인된 뷰를 선택하고 UTC 시간 범위를 좁히세요. 아래는 문서화된 STS 교환 기록을 찾는 검색식입니다. 필요에 따라 조회 범위를 넓히거나 다른 서비스 로그와 대조합니다. 검색식은 공식 문서로 검토했으며 실제 Google Cloud 프로젝트에서는 실행하지 않았습니다.

```text
log_id("cloudaudit.googleapis.com/data_access")
protoPayload.methodName="google.identity.sts.v1.SecurityTokenService.ExchangeToken"
```

검색 결과가 0건이면 프로젝트·뷰·시간 범위가 잘못됐는지, 수집 설정·라우팅·보존에서 빠졌는지, 문서에 명시된 클라이언트 오류의 공백에 해당하는지 확인합니다. 0건이라는 사실만으로 시도가 없었다고 결론 내릴 수 없습니다.

## 4. 오프라인 증거 실습

자신이 소유하거나 명시적으로 승인받은 환경에서 <a href="{{ '/assets/labs/gcp-wif-log-review.py' | relative_url }}" download>gcp-wif-log-review.py</a>를 내려받고 Python 3.8 이상에서 실행합니다. 내장된 가상 교환 기록과 비교용으로 정리한 후속 호출의 신원 값을 읽습니다. 클라우드에 요청을 보내거나 자격 증명을 교환하지 않습니다. 120초는 실습의 검색 범위입니다. 실제 조사에서는 작업 시간과 시스템 간 시각 차이, 확보한 로그에 따라 범위를 정합니다.

```bash
python3 --version
python3 gcp-wif-log-review.py
```

| 확인 항목 | 기대 결과 |
| --- | --- |
| `logging check and omitted status`, `explicit zero status`, `nonzero status` | 각각 성공, 성공, 오류 |
| `one candidate`, `two exchanges for one identity` | 일치하는 교환 기록을 후보로 표시 |
| `distinct external subjects` | 같은 제휴 주체에 매핑된 외부 신원이 검색 구간에 둘 이상 있음을 표시 |
| `missing delegation` | 외부 호출자는 미확인으로 남김 |
| `only failed exchange`, `outside lookback`, `different pool` | 가상 자료에서 조건에 맞는 후보가 없음을 표시 |

클라우드 Python 3.12.16에서 합성 사례 10건이 모두 통과했습니다. 공급자 설정, 검색과 실제 접근 동작은 Google 공식 문서로 검토했습니다. 파일을 열 수 없으면 작업 경로와 파일명을 확인하세요. 가상 값을 수정한 뒤 검사가 실패하면 전체 주체 URI, 요청 상태와 예시의 상대 시각을 대조합니다. 교육에 필요하지 않은 운영 로그 필드는 가상 자료에서 생략했습니다.

## 5. 확인 문제와 완료 기준

1. **STS 교환 성공으로 주제가 생성됐다고 말할 수 있나요?** 교환 성공만 확인됩니다. 생성은 대상 API의 메서드, 리소스, 신원과 결과로 확인하세요.
2. **`granted=false`가 있는데 교환은 어떻게 성공할 수 있나요?** 어떤 권한을 검사한 행인지 확인하세요. 문서에 나온 `sts.identityProviders.checkLogging` 검사는 요청의 성공 여부를 결정하지 않습니다.
3. **공급자가 다른데 주체 문자열이 같으면 같은 외부 신원인가요?** 공급자와 외부 주체를 함께 확인하고 전체 제휴 주체 URI와 매핑 이력을 대조합니다. 매핑이 충돌하면 후속 로그에서 외부 신원을 구분하기 어렵습니다.
4. **대상 기록에 서비스 계정만 있으면 어떻게 해석할까요?** 기록된 호출 주체는 확인할 수 있습니다. 외부 호출자는 미확인으로 남기고 발급 기록과 IdP 로그를 각각 찾아 대조하세요.

직접 접근과 서비스 계정 위임 경로를 그리고 각 단계의 로그를 수집할 프로젝트를 적어 보세요. 교환 기록 누락, 주체 일치, 리소스 작업 성공이 각각 어떤 결론을 뒷받침하는지 구분하면 이 장을 마친 것입니다.

## 공식 참고자료

검토일은 2026-12-09입니다. 아래 Google Cloud WIF 문서는 2026-12-07 UTC에 갱신된 것으로 표시됩니다. 로그 예시는 현재 제품 동작을 설명합니다. 과거 사건에는 사건 당시의 설정과 수집된 필드를 사용하세요.

- 직접 접근, 풀·공급자 정의와 서비스 계정 위임. [Google Cloud 워크로드 아이덴티티 제휴](https://docs.cloud.google.com/iam/docs/workload-identity-federation)
- 교환 요청 상태, 로그 설정, 후속 호출 예시. [Google Cloud WIF 감사 로그 예시](https://docs.cloud.google.com/iam/docs/audit-logging/examples-workload-identity)
- 조직 제한, 변경되지 않는 속성 매핑, 주체 충돌. [Google Cloud WIF 권장사항](https://docs.cloud.google.com/iam/docs/best-practices-for-using-workload-identity-federation)
- CI 클레임과 숫자 식별자. [Google Cloud 배포 파이프라인 가이드](https://docs.cloud.google.com/iam/docs/workload-identity-federation-with-deployment-pipelines)
- 수집 설정과 열람 권한. [Google Cloud Data Access 설정](https://docs.cloud.google.com/logging/docs/audit/configure-data-access) · [Cloud Audit Logs 개요](https://docs.cloud.google.com/logging/docs/audit)
