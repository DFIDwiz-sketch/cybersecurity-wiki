---
title: "Azure Key Vault 복구 · 일시 삭제, 영구 제거, 서비스 복원 구분하기"
description: "Azure 플랫폼·Key Vault 감사 기록으로 보존 상태와 영구 제거 여부를 확인하고, 복구된 리소스를 워크로드가 쓸 수 있는지 검증합니다."
category: cloud
tags: [Azure, Key Vault, Azure Monitor, Cloud Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-13"
translation_url: /wiki/azure-key-vault-recovery-evidence/
---

Key Vault 변경 뒤 애플리케이션이 설정값을 읽지 못합니다. 한 팀은 비밀이 삭제됐다고 하고, 다른 팀은 자격 증명 모음을 복구했다고 합니다. 두 설명이 모두 맞아도 애플리케이션은 여전히 작동하지 않을 수 있습니다. 무엇이 삭제됐는지, 어느 API가 작업을 받았는지, 애플리케이션의 접근까지 복구됐는지를 확인해 봅시다. 이 장은 Azure Key Vault의 자격 증명 모음과 그 안의 비밀을 다룹니다. 값을 읽은 기록의 범위는 [Azure Key Vault 비밀 조회 조사]({{ '/ko/wiki/azure-key-vault-read-evidence/' | relative_url }})에서 먼저 살펴보세요.

## 1. 어떤 대상이 어느 상태인지 확인하기

**자격 증명 모음(vault)**은 Azure Resource Manager로 관리하는 Azure 리소스입니다. 그 안의 **비밀(secret)**은 데이터 평면의 객체입니다. 비밀 하나에는 이름과 여러 버전이 있을 수 있습니다. Microsoft의 Delete Secret API는 이름으로 식별한 비밀 전체에 적용됩니다. 특정 버전에서 발생한 애플리케이션 장애와 삭제 이벤트를 비교할 때 이 범위를 구분하세요.

**일시 삭제(soft delete)** 상태에서는 모음이나 객체에 평소 방식으로 접근할 수 없지만, 보존 기간 안에는 복구할 수 있습니다. Microsoft 문서상 보존 기간은 모음 생성 시 7~90일로 정하며 지정하지 않으면 90일입니다. **영구 제거(purge)**는 일시 삭제된 항목을 영구적으로 없애는 작업입니다. **영구 삭제 방지(purge protection)**를 켜면 보존 기간 중 이 작업을 할 수 없으며 관리자도 해제하거나 우회할 수 없습니다. 항목이 보존되어 있고 호출자에게 권한이 있으면 기간 내에 복구할 수 있습니다. 기간이 지나면 서비스가 해당 항목을 영구 제거할 수 있습니다. 보존 중인 항목의 복구와 별도 백업에서의 복원은 서로 다른 기능입니다.

| 관측 | 무엇을 뒷받침하나요? | 다음에 확인할 것 |
| --- | --- | --- |
| 비밀 삭제 성공 | 해당 이름의 비밀에 대한 데이터 평면 삭제가 성공함 | 삭제된 객체의 메타데이터와 영구 제거 예정 시각 |
| 삭제된 객체 조회 결과가 있음 | 관측 시점에 보존 중인 삭제 기록이 조회됨 | 권한, 복구 가능 기간, 정확한 대상 범위 |
| 영구 제거 요청이 거부됨 | 기록된 요청이 성공하지 못함 | 실제 오류와 영구 삭제 방지 설정. 상태 코드 하나로 거부 원인을 특정하기 어렵습니다. |
| 비밀 영구 제거가 HTTP 204를 반환함 | 문서에 정의된 데이터 평면 영구 제거가 성공을 보고함 | 승인된 조회로 대상, 결과와 그 이후 상태 대조 |
| 리소스 또는 비밀이 다시 활성 상태임 | 관측한 시점에 복구가 리소스나 객체 상태에 반영됨 | 외부 연동 설정과 워크로드 접근 경로 |

## 2. 정상 복구 과정 따라가기

<figure>
  <img src="{{ '/assets/diagrams/azure-key-vault-recovery-evidence-ko.svg' | relative_url }}" alt="대상 자격 증명 모음 또는 비밀을 식별합니다. 일시 삭제 상태의 보존 여부를 확인하고, 복구 뒤에는 활성 상태와 외부 연동, 애플리케이션 접근을 확인합니다." width="460" height="390">
  <figcaption>그림 1. 리소스 복구와 워크로드 복구는 각각 증거가 필요합니다.</figcaption>
</figure>

1. **삭제 전.** 가상의 애플리케이션이 자체 관리 ID로 설정 비밀을 읽습니다. 예상 모음 리소스 ID와 비밀 이름, 버전 지정 방식을 기록합니다. 특정 버전을 지정한 애플리케이션과 버전을 생략한 애플리케이션은 다르게 동작할 수 있습니다. 평소 접근 권한과 네트워크 경로도 남깁니다.
2. **초기 조사.** 모음 자체는 활성 상태지만 해당 비밀의 삭제 기록이 있습니다. 승인된 삭제 비밀 조회에서 `deletedDate`와 `scheduledPurgeDate`가 반환됩니다. 그 시점에 보존 중이라는 증거입니다. 누가 복구할 권한이 있는지, 애플리케이션이 캐시된 값의 사용을 멈췄는지는 별도로 확인합니다.
3. **승인된 복구 후.** 비밀이 활성 상태에 나타나고 애플리케이션 설정에 맞는 버전을 사용할 수 있는지 확인합니다. 평소 워크로드 ID와 네트워크 경로로 테스트하세요. 관리자의 성공과 애플리케이션의 성공은 다른 질문에 답합니다. 비밀 값을 기록하지 않는 안전한 상태 점검으로 서비스 동작을 검증합니다.
4. **모음 자체가 삭제된 경우.** 관리 평면 작업을 확인한 뒤 리소스가 활성 상태로 돌아왔는지 봅니다. Microsoft에 따르면 일시 삭제된 모음을 복구해도 삭제된 Azure RBAC 역할 할당과 Event Grid 구독 같은 연동 설정은 자동 복원되지 않습니다. 승인된 구성과 대조한 뒤 워크로드 경로를 검증하세요. ARM의 Create Or Update API는 복구 모드도 지원하므로 모음 쓰기 로그만으로는 복구 작업이었다고 단정하기 어렵습니다.

복구 가능 상태는 실수나 승인되지 않은 삭제로 인한 가용성 저하에 대비하는 기능입니다. 이미 노출된 값을 회수할 수는 없으며, 복구한 값이 현재 연결 서비스가 요구하는 값과 다를 수도 있습니다. 노출 가능성이 높다면 값 교체와 의존 서비스 점검을 복구 조사와 함께 진행하세요.

## 3. 관리 평면과 데이터 평면 증거 대조하기

| 증거 출처 | 어디에 도움이 되나요? | 수집 요건 |
| --- | --- | --- |
| Azure 활동 로그 | 자격 증명 모음 리소스 수준의 관리 작업 | 해당 구독과 UTC 구간을 선택합니다. 기록 출처, 작업과 상태 단계, 호출자, 대상 범위, 제공되는 상관관계 ID를 보존합니다. |
| Key Vault `AuditEvent` | `SecretDelete`, `SecretRecover`, `SecretPurge`, `SecretGet` 등 객체 작업 | 사건 당시 진단 설정에서 해당 범주가 전달됐어야 합니다. 목적지, 보존 기간과 읽기 권한을 확인합니다. |
| 삭제 객체 조회와 활성 객체 조회 | 보존 표시, 영구 제거 예정 시각, 현재 상태 확인 | 올바른 모음과 객체를 승인된 ID로 조회하고 시각과 범위를 함께 보존합니다. |
| 애플리케이션·ID 기록 | 복구 후 실제 워크로드 권한과 동작 | 예상 워크로드, 환경, 버전에 해당하는 로그를 확보합니다. 관리자 복구는 성공했어도 애플리케이션 읽기가 거부되거나 캐시된 값이 쓰일 수 있습니다. |

Key Vault `AuditEvent`가 `AzureDiagnostics`로 전달되는 작업 영역에서 아래 읽기 전용 검색식을 사용할 수 있습니다. 승인된 모음 리소스 ID로 바꾸고 Logs에서 사건 UTC 시간 범위를 선택하세요. 해당 작업 영역의 스키마를 먼저 확인합니다. HTTP 상태 열이 없으면 빈 값으로 남으므로 원본 자료를 검토하세요. 빈 값은 성공을 뜻하지 않습니다.

```kusto
AzureDiagnostics
| where _ResourceId =~ "<approved vault resource ID>"
| where Category == "AuditEvent"
| where OperationName in~ ("SecretDelete", "SecretRecover", "SecretPurge", "SecretGet")
| extend HttpStatus = toint(column_ifexists("httpStatusCode_d", real(null)))
| project TimeGenerated, _ResourceId, OperationName, HttpStatus
| order by TimeGenerated asc
```

상세 조사에서는 접근이 제한된 원본 기록에서 객체 식별자, 호출자 ID 클레임, 결과와 요청 ID를 확보해 대조합니다. 작업 이름과 가까운 시각만으로 같은 요청이라 판단하기 어렵습니다. 비밀 값이나 원본 URI 전체를 공유 메모에 옮기지 마세요. 예상 밖의 삭제와 영구 제거 시도를 대상 범위와 역할별로 탐지하고, 배포 기록과 그 전후의 조회 실패를 대조합니다. 결과가 없다면 로깅 공백, 다른 작업 영역, 관리 평면에서 수행된 작업을 확인하세요. 이후 404는 일반 삭제나 영구 제거 외에도 잘못된 경로·버전·조회 범위에서 나타날 수 있습니다. 여러 증거가 맞는지 확인한 뒤 원인을 판단합니다. 검색식과 이벤트 의미는 공식 문서로 검토했습니다.

## 4. 오프라인 실습 · 복구 판단 일곱 건

자가 소유 또는 승인된 환경에서 Python 3.10 이상을 사용합니다. <a href="{{ '/assets/labs/azure-key-vault-recovery-evidence.py' | relative_url }}" download>Python 실습 파일</a>을 내려받고 해당 폴더에서 실행하세요.

```sh
python3 azure-key-vault-recovery-evidence.py
```

가상 사례 일곱 건은 각각 하나의 모음이나 비밀을 다룹니다. 스크립트는 미리 대조한 관측을 분류합니다. Azure 호출, Kusto 실행, 삭제 작업이나 비밀 값 읽기 없이 실행됩니다.

| 사례 | 기대 결과 |
| --- | --- |
| 삭제와 보존 표시, 403과 보존 표시 | 둘 다 보존을 관측했습니다. 403만으로는 거부 원인을 알 수 없습니다. |
| 비밀 영구 제거 204, 보존 확인 없는 삭제 | 영구 제거 성공 응답은 이후 상태와 대조합니다. 삭제만 확인한 경우에는 보존 상태가 미확인입니다. |
| 연동이 빠진 활성 모음, 워크로드 테스트를 안 한 활성 비밀 | 활성 조회에서 복구를 확인했지만 서비스는 미확인입니다. |
| 활성 비밀과 일치하는 워크로드 점검 | 시험한 경로에서 애플리케이션 복구를 확인했습니다. |

마지막에 `7 synthetic recovery checks matched`가 나와야 합니다. 대조 실험으로 복사본의 안쪽 `if evidence.workload_check_ok:`를 `if evidence.actively_present:`로 바꾸세요. 활성 모음만 보고 워크로드가 복구됐다고 분류하므로 연동 설정이 빠진 사례에서 실패해야 합니다. 원본이 실패하면 Python 버전과 첫 불일치에 나온 기대·실제 결과를 확인합니다. 원본과 대조 실험은 Python 3.12.16에서 실행했습니다.

## 5. 확인 문제와 완료 기준

1. **403이면 영구 삭제 방지가 요청을 막았다고 볼 수 있나요?** 적용 설정과 ID의 권한, 구체적인 오류를 확인하세요. 403은 거부를 보여 주고, 무엇이 거부했는지는 추가 증거가 필요합니다.
2. **모음을 복구하면 애플리케이션의 RBAC 접근도 돌아오나요?** 실제 역할 할당을 확인하세요. Microsoft는 삭제된 Azure RBAC 역할 할당과 Event Grid 구독 같은 연동 설정이 자동 복원되지 않는다고 설명합니다.
3. **복구 후 SecretGet이 성공하면 업무가 재개됐다고 볼 수 있나요?** 해당 ID와 대상에 대한 값 요청은 성공했습니다. 워크로드가 정상 ID와 버전을 사용했는지, 상태 점검이 통과했는지 대조하세요.

두 평면에서 확보할 증거를 고르고, 보존 상태를 읽고, 일곱 사례와 대조 실험을 재현해 보세요. 서비스 장애를 종료하려면 어떤 추가 증거가 필요한지 설명할 수 있으면 이 장을 마친 것입니다. 워크로드 ID는 [Azure 관리 ID 조사]({{ '/ko/wiki/azure-managed-identity-evidence/' | relative_url }})에서 이어집니다.

## 공식 참고자료

검토일은 2026년 12월 13일입니다. API 자료는 비밀 데이터 평면(2025-07-01)과 모음 ARM API(2024-11-01)를 구분합니다. Azure Monitor 자료는 검토일에 공식 문서에서 확인한 수집 스키마를 다룹니다.

- Microsoft Key Vault 삭제, 보존과 복구, 영구 삭제 방지 동작. [일시 삭제 개요](https://learn.microsoft.com/en-us/azure/key-vault/general/soft-delete-overview) · [복구 관리](https://learn.microsoft.com/en-us/azure/key-vault/general/key-vault-recovery)
- Microsoft 데이터 평면과 관리 평면 API. [비밀 삭제](https://learn.microsoft.com/en-us/rest/api/keyvault/secrets/delete-secret/delete-secret?view=rest-keyvault-secrets-2025-07-01) · [삭제된 비밀 조회](https://learn.microsoft.com/en-us/rest/api/keyvault/secrets/get-deleted-secret/get-deleted-secret?view=rest-keyvault-secrets-2025-07-01) · [삭제된 비밀 영구 제거](https://learn.microsoft.com/en-us/rest/api/keyvault/secrets/purge-deleted-secret/purge-deleted-secret?view=rest-keyvault-secrets-2025-07-01) · [모음 생성·갱신](https://learn.microsoft.com/en-us/rest/api/keyvault/keyvault/vaults/create-or-update?view=rest-keyvault-keyvault-2024-11-01)
- Microsoft Azure Monitor 수집, 이벤트 이름과 활동 로그. [Key Vault 로깅](https://learn.microsoft.com/en-us/azure/key-vault/general/logging) · [모니터링 참조](https://learn.microsoft.com/en-us/azure/key-vault/general/monitor-key-vault-reference) · [Azure 활동 로그](https://learn.microsoft.com/en-us/azure/azure-monitor/platform/activity-log)
