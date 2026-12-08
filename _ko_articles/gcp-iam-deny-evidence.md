---
title: "Google Cloud IAM Deny · 권한이 거부된 이유 찾기"
description: "대상 리소스 계층에서 IAM 허용·거부 정책을 함께 확인하고, 오프라인 예제 9개로 접근 거부의 증거를 해석합니다."
category: cloud
tags: [Google Cloud, IAM, Cloud Security, Audit Logs, Blue Team, DFIR]
level: Beginner
updated: "2026-12-08"
translation_url: /wiki/gcp-iam-deny-evidence/
---

**학습 순서** · [서비스 계정 가장 증거]({{ '/ko/wiki/gcp-service-account-impersonation-evidence/' | relative_url }}) → IAM Deny 증거 → [Cloud Storage 객체 읽기 증거]({{ '/ko/wiki/gcs-object-read-evidence/' | relative_url }}).

보고서 생성 작업이 객체 읽기 권한이 포함된 역할을 가진 서비스 계정을 사용합니다. 한 프로젝트의 객체는 읽었지만 다른 프로젝트에서는 권한 오류가 납니다. 이유를 알아보려면 **실제 호출 주체**, **검사한 권한**, **대상 리소스**를 먼저 확인하세요. 역할 바인딩은 권한이 어디에서 부여됐는지 보여줍니다. 대상의 상위 계층에서 상속된 정책이 그 권한의 사용을 막을 수도 있습니다.

## 대상 리소스에서 상위 정책까지 찾기

**허용 정책(allow policy)**은 주체에 역할을 부여합니다. 역할은 여러 권한을 묶은 것이며, 조건이 붙은 바인딩은 해당 조건에 따라 적용됩니다. **IAM 거부 정책(deny policy)**은 조직·폴더·프로젝트에 연결하며, 그 리소스와 하위 리소스에서 지원되는 권한의 사용을 막을 수 있습니다. 호출에 쓰인 서비스 계정이 다른 프로젝트에 있어도 **대상 리소스**의 소속 계층을 확인하세요. Cloud Storage에서는 버킷, 관리형 폴더, 객체에 IAM 거부 정책을 직접 연결할 수 없습니다.

<figure>
  <img src="{{ '/assets/diagrams/gcp-iam-deny-evidence-ko.svg' | relative_url }}" alt="대상 리소스의 프로젝트, 폴더, 조직에서 상속된 거부 규칙을 확인합니다. 적용되는 거부가 있으면 차단되고, 없으면 허용과 다른 제어를 확인합니다.">
  <figcaption>대상 리소스의 계층을 따라 정책을 찾습니다. 과거에 실제로 일어난 일은 당시 요청과 감사 기록을 함께 살펴봅니다.</figcaption>
</figure>

| 증거 또는 정책 | 무엇을 확인하나요? | 해석할 때 주의할 점 |
|---|---|---|
| 역할 바인딩과 허용 조건 | 이 주체가 대상에서 해당 권한을 부여받을 수 있나요? | 상속된 거부가 적용되면 부여된 권한도 사용할 수 없습니다. |
| 거부 정책의 연결 위치와 규칙 | 예외와 조건까지 고려할 때 이 규칙이 주체와 권한에 적용되나요? | 대상의 상위 계층까지 적용 가능한 모든 규칙을 봅니다. |
| 주체 액세스 경계(PAB) | 경계가 제어하는 권한에 대해 대상이 이 주체의 접근 가능 범위에 들어오나요? | 범위에 포함되어도 권한은 별도로 부여받아야 합니다. |
| Policy Troubleshooter 설명 | 분석가가 볼 수 있는 지원 정책은 입력한 요청 조건에서 어떻게 평가되나요? | 정책, 그룹 정보, 맥락이 빠졌는지 확인합니다. Cloud Storage ACL에 의한 권한 부여, Unified Access Policies, VPC Service Controls는 도구 범위 밖입니다. |
| 요청 결과와 감사 기록 | 호출 당시 어떤 결과가 관측됐고 어떤 정책 변경이 기록됐나요? | 권한 거부 한 건으로 차단 규칙을 특정할 수 없습니다. 확보 가능한 기록은 서비스와 로깅 범위에 따라 다릅니다. |

**개별 거부 규칙**에서는 먼저 `deniedPrincipals`(거부할 주체)와 `deniedPermissions`(거부할 권한)을 확인하고, `exceptionPrincipals`(주체 예외)와 `exceptionPermissions`(권한 예외)를 확인합니다. 예외는 일치하는 항목에 대해 해당 규칙의 효과만 없앱니다. 허용은 따로 필요하며 다른 규칙은 그대로 평가됩니다. `denialCondition`이 있다면 지원되는 리소스 태그 함수로 평가합니다. 다른 요건이 일치하는 경우 조건이 참이거나 **평가 불가**이면 규칙이 적용됩니다. 거짓이면 해당 규칙은 적용되지 않습니다. 평가기가 조건을 평가할 수 없는 경우와 분석가에게 정책이나 맥락이 보이지 않는 경우를 구별하세요.

## 정상 읽기와 상속된 거부 비교

가상의 보고서 서비스 계정이 실습 버킷 두 곳에서 `storage.objects.get`을 부여받았다고 가정합니다. 첫 프로젝트에서는 차단 정책이 적용되지 않아 승인된 애플리케이션 로그에 읽기 성공이 기록됩니다. 두 번째 프로젝트는 제한된 폴더에 속합니다. 이 폴더에 연결된 규칙에는 보고서 서비스 계정과 `storage.googleapis.com/objects.get`이 포함되어 있습니다. 후자는 같은 권한을 거부 정책에 쓰는 표기입니다. 해당 규칙이 적용되면 역할 바인딩이 있어도 읽기가 차단됩니다.

별도의 복구용 주체가 폴더 규칙의 예외라면 그 주체의 허용 바인딩과 다른 차단 정책도 확인하세요. 조직에서 일치하는 다른 규칙이 적용되면 복구용 주체도 차단될 수 있습니다. 첫 프로젝트의 읽기 성공으로 두 번째 프로젝트의 접근을 판단할 수 없고, 두 번째 프로젝트의 권한 오류 한 건으로 이 폴더 규칙이 원인이라고 결론 내릴 수도 없습니다. 실제 호출 주체, 리소스 계층, 규칙, 요청 조건을 대조하세요.

## 블루팀의 수집·탐지·대응

1. **호출 증거 확보.** UTC 시각, 전체 리소스 이름, 메서드, 애플리케이션 또는 서비스에 기록된 정확한 검사 권한, 상태, 확인 가능한 요청 식별자를 보존합니다. 서비스 계정 가장을 사용했다면 최초 주체와 실제 호출 주체를 따로 적습니다. Cloud Storage에서는 Data Access 로깅 설정과 해당 로그 범위의 조회 권한을 확인합니다. `authorizationInfo`가 있다면 개별 권한 판단과 서비스의 전체 처리 결과를 함께 봅니다. 권한 검사 한 건이 통과해도 서비스 작업은 실패할 수 있습니다.
2. **정책에 들어간 정보 복원.** 대상의 조직·폴더·프로젝트, 상속된 거부 정책, 역할 바인딩, 관련 그룹과 태그 상태, 적용 가능성이 있는 PAB와 서비스 제어를 확인합니다. 권한 표기가 해당 정책에서 지원되는지도 확인합니다. API를 쓸 수 있는 승인된 프로젝트에서 Policy Troubleshooter에 실제 호출 주체, 지원되는 전체 리소스 이름, 검사 권한을 입력하고 필요한 정책 유형을 포함하는 모드를 선택합니다. 분석가가 볼 수 있었던 정책과 맥락의 범위를 기록합니다. 과거 호출을 조사할 때에는 당시 스냅샷이나 변경 기록을 확보합니다.
3. **정책 변경은 별도 증거로 대조.** 아래 Logs Explorer 필터는 대상 계층에 연결된 IAM 정책의 Admin Activity를 조회할 수 있는 범위에서 실행합니다. IAM v2 정책 메서드만 조회하므로 환경에서 사용하는 다른 API 버전이나 정책 체계는 별도로 확인합니다. 장기 실행 작업의 메타데이터, 정책 연결 위치, 변경 주체, 시각, 승인 티켓을 대조합니다. 정책 생성·갱신 기록과 개별 접근 요청의 결과는 각각 별도의 증거입니다.
4. **기준선에서 벗어난 변경 조사.** 전에 없던 주체 예외, 새로 제외된 권한, 승인 내역이 없는 거부 삭제를 검토된 정책과 대조합니다. 프로젝트 이동이나 태그 변경 이후의 거부 급증은 정상 배포와 함께 조사합니다. 변경이 필요하면 범위를 좁혀 검토한 뒤 승인된 성공·실패 대조 요청으로 확인합니다. 확인할 수 없었던 범위를 기록하고, IAM 평가가 통과로 보이는데 서비스가 막았다면 도구의 범위 밖에 있는 제어도 살펴봅니다.

```text
log_id("cloudaudit.googleapis.com/activity")
protoPayload.serviceName="iam.googleapis.com"
protoPayload.methodName=(
  "google.iam.v2.Policies.CreatePolicy" OR
  "google.iam.v2.Policies.UpdatePolicy" OR
  "google.iam.v2.Policies.DeletePolicy"
)
```

## 오프라인 실습 · 가상 정책 증거 9개

[review-iam-deny.py]({{ '/assets/labs/gcp-iam-deny-evidence/review-iam-deny.py' | relative_url }}){: download="review-iam-deny.py"}를 사용이 승인된 실습 디렉터리에 저장하세요. Python 3.8 이상이 필요합니다. 예제에는 각 규칙의 일치 여부와 조건의 평가 결과가 미리 주어집니다. 허용과 거부의 판단만 재현하며 CEL, 그룹 소속, PAB 또는 서비스 제어는 평가하지 않습니다. 스크립트는 자격 증명을 사용하거나 네트워크를 호출하지 않습니다.

```sh
python3 review-iam-deny.py
```

| 케이스 | 기대 결과 |
|---|---|
| `ancestor-deny`, `scope-other-project`, `different-permission` | 일치하는 상속 거부는 차단합니다. 다른 계층이나 다른 권한의 규칙은 이 가상 호출을 차단하지 않습니다. |
| `exception-without-grant`, `exception-other-deny`, `permission-exception` | 한 규칙의 예외는 권한을 부여하지 않으며 다른 규칙에 영향을 주지 않습니다. |
| `tag-condition-false`, `tag-condition-unevaluable` | 조건이 거짓이면 건너뜁니다. 조건을 평가할 수 없고 나머지 요건이 일치하면 거부가 적용됩니다. |
| `policy-visibility-gap` | 확인하지 못한 정책이 있으면 모형의 검사를 통과한다고 결론 내릴 수 없습니다. |

결과 9줄과 종료 상태 0을 확인하세요. 실패 대조는 사본에서 첫 기대 값을 `passes-modeled-iam-checks`로 변경하고, 불일치 메시지와 0이 아닌 종료 상태를 확인합니다. 실행을 시작할 수 없다면 Python 버전, 파일 이름, 현재 디렉터리를 확인하세요. **검증 범위** · 클라우드 Linux의 Python 3.12에서 오프라인 예제와 실패 대조를 실행했습니다. Google Cloud의 정책 동작과 Logs Explorer 구문 및 서비스 로깅은 공급자 문서로 확인했습니다.

## 확인 문제와 완료 기준

1. **프로젝트 A의 서비스 계정이 프로젝트 B의 객체를 읽습니다. 상속된 거부는 어느 경로를 확인하나요?** 객체가 속한 프로젝트 B와 그 폴더·조직을 확인합니다. 계정의 소속 프로젝트도 조사에 쓰이지만, 이 읽기의 거부 정책을 찾는 출발점은 대상입니다.
2. **허용 바인딩이 없는데 거부 규칙에 예외가 있으면 읽을 수 있나요?** 허용이 필요합니다. 예외는 일치하는 주체나 권한에 대해 그 규칙의 효과만 없앱니다.
3. **상위 정책을 볼 권한이 없는 상황과 거부 조건의 평가 불가는 같은가요?** 전자는 조사 증거의 공백입니다. 후자는 나머지 요건이 일치하는 규칙의 평가 결과입니다.

아홉 결과를 각각 설명하고, 주체·권한·대상 계층·관련 규칙·증거의 한계를 포함한 짧은 조사 결론을 작성하면 실습을 마친 것입니다.

## 공식 참고자료

**2026-12-08 검토.** 아래 Google Cloud 문서에서 IAM v2 거부 규칙과 현재 Policy Troubleshooter 및 감사 로깅의 적용 범위를 확인했습니다. 운영 환경에서 사용하기 전에 해당 권한과 도구의 지원 범위를 확인하세요.

- [Google Cloud IAM · 거부 정책, 상속, 예외](https://docs.cloud.google.com/iam/docs/deny-overview)
- [Google Cloud IAM · 거부 정책에 사용할 수 있는 권한](https://docs.cloud.google.com/iam/docs/deny-permissions-support)
- [Cloud Storage · IAM 및 거부 정책 연결 범위](https://docs.cloud.google.com/storage/docs/access-control/iam)
- [Google Cloud · Policy Troubleshooter](https://docs.cloud.google.com/policy-intelligence/docs/troubleshoot-access)
- [Google Cloud IAM · 감사 로깅](https://docs.cloud.google.com/iam/docs/audit-logging)
- [Cloud Storage · 감사 로깅](https://docs.cloud.google.com/storage/docs/audit-logging)

## 대상 호출 전 외부 신원 추적하기

외부 자격 증명이 사용됐다면 후속 API 기록을 판단하기 전에 STS 교환, 매핑된 주체, 수집 범위를 확인하세요. [워크로드 아이덴티티 제휴 증거]({{ '/ko/wiki/gcp-workload-identity-federation-evidence/' | relative_url }})
