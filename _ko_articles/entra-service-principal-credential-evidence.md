---
title: "Microsoft Entra 서비스 주체 · 자격 증명 교체 검증하기"
description: "디렉터리 변경, 서비스 주체 로그인, 대상 API 처리를 연결하고 가상 사례 10건으로 교체 결과를 판단합니다."
category: cloud
tags: [Microsoft Entra ID, Service Principals, Cloud Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-14"
translation_url: /wiki/entra-service-principal-credential-evidence/
---

**학습 경로** · [Entra 로그인 조사]({{ '/ko/wiki/entra-signin-evidence/' | relative_url }}) → 서비스 주체 자격 증명 교체 → [Azure 관리 ID 증거]({{ '/ko/wiki/azure-managed-identity-evidence/' | relative_url }}) · [Key Vault 작업 증거]({{ '/ko/wiki/azure-key-vault-read-evidence/' | relative_url }}).

예약 작업에서 새 인증서를 사용하도록 배포했습니다. 변경 티켓에는 인증서 추가가 적혀 있고 대상 리소스에서는 조회 성공이 계속 보입니다. 교체를 검증하려면 배포 후 어느 주체가 어떤 자격 증명으로 인증했는지부터 확인합니다. 대상 API에서 요청을 어떻게 처리했는지도 별도 기록으로 확인합니다.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/entra-service-principal-credential-evidence.ko.svg' | relative_url }}" width="600" height="360" style="max-width:100%;height:auto" alt="디렉터리 감사에서는 자격 증명 변경을, 워크로드 로그인에서는 자격 증명 사용을, 리소스 로그에서는 API 결과를 확인합니다.">
  <figcaption>자격 증명 등록, 로그인 성공, 리소스 작업 성공은 각각 다른 사실을 보여 줍니다.</figcaption>
</figure>

## 먼저 어떤 ID인지 구분합니다

**애플리케이션 개체**는 홈 테넌트에 등록된 앱의 구성을 담습니다. **애플리케이션 ID**, 또는 클라이언트 ID는 해당 앱을 식별합니다. 애플리케이션 **서비스 주체**는 특정 테넌트에서 그 앱을 나타내는 로컬 개체입니다. 서로 다른 테넌트에서 같은 앱 ID를 쓰면서 서비스 주체 개체 ID는 다를 수 있습니다. 조사 범위는 원본 테넌트와 로컬 서비스 주체 개체 ID로 정합니다. 자격 증명 변경의 대상이 애플리케이션 개체였는지 서비스 주체 개체였는지 보존하고 두 개체의 관계를 확인하세요.

**자격 증명 ID**는 자격 증명 레코드의 식별자입니다. 비밀 값이나 개인키와는 다릅니다. 인증서 자격 증명에는 지문이 있을 수 있고, 페더레이션 자격 증명에서는 값이 기록된 경우 `FederatedCredentialId` 같은 별도 근거를 봅니다. 이 장의 이전 키·새 키 비교는 비밀 또는 인증서로 인증했고 로그인 내보내기에 `ServicePrincipalCredentialKeyId`가 남은 경우를 대상으로 합니다. 키 ID가 없으면 어느 쪽으로도 분류하지 않습니다. 관리 ID도 서비스 주체로 표현되지만 Entra에서는 관리 ID 전용 로그인 로그를 사용합니다. 사용자 컨텍스트가 있는 비대화형 사용자 로그인도 별도 로그입니다.

## 승인된 교체 한 건 따라가기

| 단계 | 가상 증거 | 확인할 수 있는 사실 |
|---|---|---|
| 09:00 UTC, 디렉터리 변경 | 보고 앱에 새 인증서 자격 증명을 추가한 감사 활동이 성공했습니다. 대상 개체와 메타데이터가 배포 승인과 일치합니다. | 새 자격 증명이 등록됐습니다. 예약 작업에서 불러왔는지는 로그인 증거가 필요합니다. |
| 09:12 UTC, 새 키 사용 | 앱의 로컬 서비스 주체가 대상 리소스에 대해 새 키 ID로 로그인에 성공했습니다. | Entra에 새 자격 증명 사용이 기록됐습니다. 모든 작업이 전환됐는지는 실행 환경별로 확인합니다. |
| 09:14 UTC, 이전 키도 관측 | 합의한 09:10 전환 시각이 지난 뒤에도 같은 주체에서 이전 키 로그인 성공이 남았습니다. | 관측한 인증 중 하나 이상이 이전 키를 사용했습니다. 아직 전환하지 않은 작업이나 인스턴스, 이전 구성을 찾아봅니다. |
| 09:16 UTC, 리소스 이벤트 | 대상 서비스가 예상한 ID의 작업을 성공으로 기록했습니다. | 리소스가 해당 작업을 받아들였습니다. 특정 토큰이나 로그인과 연결하려면 양쪽 문서에 정의된 식별자를 대조합니다. |

워크로드가 교체 전 받은 액세스 토큰을 캐시에 보관할 수 있습니다. 같은 시간대에 새 로그인 없이도 리소스 작업이 이어질 수 있습니다. 반대로 새 키로 인증했지만 리소스 권한이 부족해서 API가 거부할 수도 있습니다. 앱 ID가 같거나 시각이 가깝다는 점, IP 주소 또는 User-Agent만으로 특정 로그인과 API 호출을 연결할 수 없습니다.

## 수집하고 판독하기

1. **변경 기록을 보존합니다.** Entra 디렉터리 감사에서 시작 주체, 활동 시각, 결과, 대상 개체 유형과 ID, 변경된 속성이 있으면 확보합니다. Microsoft의 활동 목록에는 `Update application - Certificates and secrets management`, `Add service principal credentials` 등이 있습니다. 실제 표시되는 활동은 개체와 작업에 따라 달라집니다. 승인된 이전·새 자격 증명 식별자와 변경 예정 구간을 보존하세요. 비밀 값, 개인키, 베어러 토큰은 조사 메모로 내보내지 않습니다.
2. **수집 범위를 확인합니다.** 원본 테넌트, 진단 내보내기, 대상 작업 영역, 접근 권한, 시간 범위와 보존 기간을 점검합니다. Entra 포털은 서비스 주체 로그인을 묶어 보여 줍니다. 묶인 항목을 펼쳐 개별 활동 시각을 보고, 화면의 행 수를 요청 수로 해석하지 않습니다. 내보낸 데이터에 실패 이벤트나 빈 필드가 있는지도 확인합니다. 결과가 0건이라면 수집 범위를 확인하기 전까지는 조회한 데이터의 결과로만 기록합니다.
3. **로그인 비교 범위를 정합니다.** 호출 서비스 주체 ID, 앱 ID, 자격 증명 유형, 기록된 키 ID나 지문, 리소스 주체, 결과와 상관 필드를 남깁니다. 실제 활동 시각을 전환 시각과 비교하고 테이블의 시각은 따로 보존합니다. 알려진 정상·실패 사례로 결과 값의 표기를 확인한 뒤 성공을 분류하세요. 이전 키의 실패 기록은 시도 흔적일 수 있으나 성공한 사용을 보여 주지는 않습니다.
4. **리소스의 판정과 영향을 확인합니다.** 대상 작업, 리소스, 호출자, 결과를 리소스 감사 또는 데이터 영역 로그에서 찾습니다. 토큰의 대상과 리소스 측 호출자 필드도 확보 가능하면 보존하세요. Entra의 `CorrelationId`가 리소스의 요청 ID와 자동으로 일치한다고 가정하지 않습니다. 확실한 연결 키를 확보하지 못했다면 로그인과 리소스 작업을 각각의 관측으로 설명합니다.

### Log Analytics 읽기 전용 조회 예시

Entra의 **ServicePrincipalSignInLogs** 진단 범주를 수신하고 `AADServicePrincipalSignInLogs`를 읽을 권한이 있는 작업 영역에서 사용합니다. 의도한 Entra 디렉터리만 수집하는 작업 영역이나 검증된 원본 필터로 범위를 제한합니다. 작업 영역 ID를 디렉터리 ID로 대체해 쓰지 않습니다. 가상 서비스 주체 ID와 UTC 범위는 조사 값으로 바꿉니다. 화면의 시간 선택 범위는 활동 시간뿐 아니라 수집 지연도 포함하도록 설정합니다.

```kusto
let since = datetime(2026-12-14T08:50:00Z);
let until = datetime(2026-12-14T09:40:00Z);
let principal = "11111111-1111-1111-1111-111111111111";
AADServicePrincipalSignInLogs
| where CreatedDateTime between (since .. until)
| where ServicePrincipalId == principal
| project CreatedDateTime, TimeGenerated, Id, AppId, ServicePrincipalId,
          ServicePrincipalCredentialKeyId, ServicePrincipalCredentialThumbprint,
          ClientCredentialType, FederatedCredentialId, ResourceServicePrincipalId,
          ResultType, ResultSignature, ResultDescription, CorrelationId
| order by CreatedDateTime asc
```

조회식은 결과 값을 가공하지 않고 보여 줍니다. 테이블 스키마와 대조했으며 실제 작업 영역에서는 실행하지 않았습니다. 예상한 기록이 없으면 앱 고유 자격 증명 대신 관리 ID나 위임된 사용자 컨텍스트를 썼는지 확인하고, 내보내기 범위와 수집 지연을 점검합니다.

## 예상하지 못한 변경 조사하기

승인된 겹침 기간에는 배포가 끝날 때까지 이전 키와 새 키를 함께 쓸 수 있습니다. 설명할 수 없는 자격 증명 추가, 예상 밖 변경 주체, 승인 구간 밖의 로그인 성공은 디렉터리 감사, 배포 이력, 리소스 작업을 대조할 근거가 됩니다. 유출되거나 무단으로 추가된 자격 증명을 이용하면 앱에 부여된 권한 범위에서 해당 앱으로 인증할 수 있습니다. 로그인에 남은 키 ID만으로 키 재료를 어떻게 확보했는지나 실제 운영자를 식별할 수는 없습니다.

계획된 변경에서는 실행 환경별로 새 키 사용을 확인하고, 대상 리소스에 필요한 작업이 성공하는지 확인한 뒤 이전 키를 정리합니다. 침해가 의심된다면 감사 기록을 보존하고 앱 담당자와 자격 증명 폐기나 격리 범위를 조율하세요. 영향받은 토큰의 유효 기간에 걸쳐 이후 인증 시도와 리소스 작업을 확인합니다. 이전 자격 증명을 제거했다는 사실로 이미 발급된 토큰이 리소스에서 모두 거부됐다고 판단할 수 없습니다.

## 승인된 오프라인 실습

[Python 실습 파일 다운로드]({{ '/assets/labs/entra-service-principal-credential-evidence.py' | relative_url }}). 직접 관리하는 작업 디렉터리에서 Python 3.10 이상으로 실행합니다.

```sh
python3 entra-service-principal-credential-evidence.py
```

스크립트는 내장된 가상 기록만 처리합니다. 정규화한 성공 값과 UTC 기준 상대 분을 사용하고 전환 시각과 같은 기록도 전환 이후 범위에 포함합니다. Entra에 연결하거나 로그를 조회하지 않습니다. 클라우드에서 가상 사례 10건이 통과했습니다. `old and new after cutoff`와 `old only before cutoff`를 비교하고, `key not recorded`를 왜 별도로 남기는지 설명해 보세요. `no exported events`에서는 키 사용을 판단할 근거가 없습니다. 값을 바꾼 사례가 실패한다면 예상 결과를 바꾸기 전에 주체 범위, 시각, 정규화한 결과부터 확인합니다. 이 실습의 검증 범위는 오프라인 증거 해석입니다.

## 확인 문제와 완료 기준

1. **인증서 추가에 성공했습니다. 작업은 새 키로 전환됐나요?** 새 키 ID로 성공한 워크로드 로그인과 예상 실행 환경의 근거를 찾습니다.
2. **서로 다른 테넌트에서 앱 ID가 같습니다. 같은 로컬 서비스 주체로 집계해도 되나요?** 원본 테넌트와 로컬 서비스 주체 개체 ID로 나눕니다.
3. **키 ID가 없는 로그인 성공을 이전 키나 새 키로 집계할 수 있나요?** 해당 키를 확인할 독립 증거가 없다면 분류를 보류합니다.
4. **새 키로 로그인했으나 API가 거부했습니다. 업무가 복구됐나요?** 인증은 성공했습니다. 리소스 권한을 검토하고 조치 후 실제 작업을 확인합니다.

한 건의 교체에 대해 자격 증명 등록, 관측한 사용, 리소스의 요청 수락, 증거 공백을 각각 설명할 수 있으면 이 장을 마친 것입니다.

## 공식 참고자료

검토일은 2026-12-14입니다. 조사 절차는 검토 시점의 Microsoft Entra ID 로그인·감사 문서, Microsoft Graph v1.0 자격 증명 메타데이터, Azure Monitor 테이블 스키마를 기준으로 합니다.

- Microsoft Learn, [애플리케이션 개체와 서비스 주체](https://learn.microsoft.com/en-us/entra/identity-platform/app-objects-and-service-principals) 및 [서비스 주체 로그인](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-service-principal-sign-ins).
- Microsoft Learn, [감사 활동 참고서](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities) 및 [진단 설정](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-configure-diagnostic-settings).
- Azure Monitor, [AADServicePrincipalSignInLogs 열 참고서](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadserviceprincipalsigninlogs).
- Microsoft Graph v1.0, [passwordCredential](https://learn.microsoft.com/en-us/graph/api/resources/passwordcredential?view=graph-rest-1.0) 및 [keyCredential](https://learn.microsoft.com/en-us/graph/api/resources/keycredential?view=graph-rest-1.0).
