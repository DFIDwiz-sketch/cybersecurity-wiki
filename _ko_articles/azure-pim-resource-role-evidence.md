---
title: "Azure PIM 리소스 역할 조사 · 활성화에서 실제 사용까지"
description: "역할 활성화 자격, 요청, 기간이 정해진 할당, 실제 리소스 작업을 오프라인 사례 11건으로 구분합니다."
category: cloud
tags: [Azure, Microsoft Entra ID, PIM, Azure RBAC, Key Vault, Blue Team, DFIR]
level: Beginner
updated: "2026-12-17"
translation_url: /wiki/azure-pim-resource-role-evidence/
---

팀원이 유지보수를 위해 임시 권한을 활성화했습니다. 승인 기록이 남았고, 이후 볼트에는 비밀 조회가 기록됐습니다. 조사에서는 어떤 역할이 어디에 활성화됐는지와 볼트가 요청에 어떻게 응답했는지를 각각 확인해야 합니다. 이 장의 범위는 **Azure 리소스 역할용 PIM**과 Azure 역할 기반 접근 제어(Azure RBAC)입니다. Microsoft Entra 디렉터리 역할과 PIM for Groups에는 별도의 할당·감사 화면이 있습니다.

## 1. 네 단계에서 남는 증거가 다릅니다

**Microsoft Entra Privileged Identity Management(PIM)**는 역할 활성화 자격이 있는 사람에게 필요한 기간 동안 권한을 부여할 수 있습니다. **보안 주체(principal)**는 권한을 받는 신원입니다. **역할 정의**는 할 수 있는 작업을 정합니다. **범위(scope)**는 구독, 리소스 그룹, 특정 볼트처럼 역할이 적용되는 Azure 영역입니다. **활성화 자격이 있는 할당(eligible assignment)**으로 활성화를 요청할 수 있습니다. 활성화 뒤 **활성 할당(active assignment)**이 만들어지면 정해진 기간 동안 역할이 부여됩니다. 적용 가능한 상위 범위의 상속 권한도 확인하세요.

| 단계 | 찾을 증거 | 따로 확인할 것 |
| --- | --- | --- |
| 활성화 자격 | 보안 주체 개체 ID, 역할 정의 ID, 범위, 자격 부여 일정 | 실제 활성화 요청 여부와 적용 정책 |
| 활성화 요청 | 요청 유형·상태, 연결된 자격, 사유, 정책상 필요한 경우 승인 기록 | 요청한 범위에 역할이 실제로 만들어졌는지 |
| 활성 할당 | 연결된 일정과 인스턴스, 주체·역할·범위와 시작·종료 시각 | 해당 리소스가 특정 작업을 받고 허용했는지 |
| 리소스 작업 | 리소스 ID, 작업, 호출자 신원, 발생 시각과 결과 | 여러 권한이 겹칠 때 어떤 권한으로 허용됐는지 |

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/azure-pim-resource-role-evidence-ko.svg' | relative_url }}" width="360" height="490" alt="Azure 리소스 역할을 활성화할 자격이 있는 사용자가 요청을 제출합니다. 정책과 승인을 거쳐 기간이 정해진 할당이 생길 수 있습니다. 실제 리소스 작업은 별도의 감사 결과를 남깁니다.">
  <figcaption>그림 1. 활성화 자격, 요청의 승인, 기간이 정해진 권한 부여, 리소스 응답은 각각 별도의 증거입니다.</figcaption>
</figure>

## 2. 요청이 만든 할당을 찾아 연결합니다

1. 승인된 작업이나 접근 요청부터 확인하세요. **테넌트**, 보안 주체 개체 ID, 역할 정의 ID, 전체 ARM 범위를 남깁니다. 화면의 표시 이름은 바뀔 수 있으므로 범위는 ARM 리소스 ID로 구분하고, 사건 당시 시각은 UTC로 기록합니다.
2. Azure PIM에서 사용자가 자격을 직접 활성화하는 일정 요청은 `requestType=SelfActivate`로 표시됩니다. 공식 ARM API `2020-10-01`에서 `linkedRoleEligibilityScheduleId`가 채워져 있다면 활성화 대상 자격을 식별합니다. `PendingApproval`은 승인 대기 상태입니다. 승인 또는 요청에 대한 HTTP 성공과 최종 `Provisioned` 상태는 각각 확인합니다.
3. 요청의 `targetRoleAssignmentScheduleId`를 해당 역할 할당 일정 인스턴스의 `roleAssignmentScheduleId`와 대조하세요. 당시 자료가 남아 있다면 주체, 역할, 범위, `startDateTime`과 `endDateTime`도 비교합니다. 식별자의 형식과 유효 범위를 확인하고, 표시 이름이나 가까운 시각만으로 레코드를 묶지 마세요. 현재 인스턴스 목록은 지금의 스냅샷입니다. 지금 보이지 않아도 과거에는 존재했을 수 있습니다.
4. 같은 테넌트 또는 확인된 테넌트 맥락, 주체, 리소스, 시각의 실제 작업 기록을 따로 찾으세요. 상속 범위가 있으면 대조합니다. 다른 임시·상시 할당도 해당 작업을 허용한다면, 시각이 겹친다는 사실만으로 어느 권한을 사용했는지 확정할 수 없습니다.

PIM 역할 설정에 따라 승인, 다단계 인증(MFA), 사유 입력 등 다른 요구 사항이 적용될 수 있습니다. 당시 적용된 정책과 감사 이력을 확보하세요. Microsoft는 활성화와 비활성화 전후에 권한 반영과 클라이언트 캐시의 영향이 있을 수 있다고 설명합니다. 작업이 허용되거나 차단됐는지는 해당 리소스의 결과로 확인합니다.

## 3. 정상적인 Key Vault 조회를 따라갑니다

가상의 볼트는 **Azure RBAC** 권한 모델을 사용합니다. 자격이 있는 엔지니어가 유지보수에 사용할 일회용 실습 값을 읽기 위해 볼트 A 범위에서 30분간 **Key Vault Secrets User**를 활성화하도록 승인받았습니다. 연결된 인스턴스의 시작은 09:02, 승인 기간의 종료는 09:32 UTC입니다. 09:05에 볼트 감사 로그는 같은 신원과 볼트의 `SecretGet` 성공을 보여 줍니다. 이 흐름은 승인된 작업과 일치합니다. 다만 임시 역할만으로 허용됐는지, 호출자가 응답으로 받은 값을 이후에 사용했는지까지는 입증하지 못합니다.

요청이 승인됐지만 보존된 자료에 일치하는 인스턴스가 없다면 그 공백을 기록하세요. 기간 안에 볼트가 거부했다면 먼저 거부로 기록하고, 실제 역할 권한, 볼트 권한 모델, 네트워크 정책, 전파 상태를 확인합니다. 기간 뒤에 성공이 보이면 리소스 기록을 보존하고 시각과 시계 상태를 확인하세요. 원인을 판단하기 전에 상속·상시 권한, 정책 변경, 캐시 가능성을 대조하세요. [Key Vault 비밀 조회 조사]({{ '/ko/wiki/azure-key-vault-read-evidence/' | relative_url }})에서 리소스 쪽 증거를 더 자세히 볼 수 있습니다.

## 4. 증거에 맞는 시스템에서 수집하고 대응합니다

| 출처 | 수집할 정보 | 흔한 판단 오류 |
| --- | --- | --- |
| PIM의 **Azure resources** 리소스 감사 | 해당 리소스의 요청, 역할·정책 변경. 사건, 수행자와 대상, 범위·역할, 승인과 기록돼 있다면 사유·티켓 | Entra 디렉터리 역할 이벤트를 조사 중인 Azure 리소스 권한으로 해석 |
| ARM 요청과 일정 인스턴스 자료 | 정확한 ID, 상태, `principalId`, `roleDefinitionId`, 범위, UTC 시각. 승인 범위에서 내보내기나 스냅샷 보존 | 현재 인스턴스 목록을 전체 과거 이력으로 해석 |
| Azure Activity Log | 수집·보존 범위 안의 관리 작업, 상태와 상관관계 필드 | 관리 평면의 성공을 데이터 평면의 비밀 조회 성공으로 해석 |
| Key Vault 리소스 로그와 독립된 앱 기록 | 필요에 따라 볼트의 **AuditEvent** 진단 범주를 수집·보존. `SecretGet`, 리소스, 결과, 존재한다면 신원 클레임과 요청 ID | 두 로그에서 이름이 같은 ID의 범위를 확인하지 않고 연결하거나 행이 없다는 이유로 미접근 확정 |

Microsoft 문서에서 Azure 리소스 역할의 PIM 리소스 감사 조회 기간은 최근 30일입니다. Azure Monitor의 Azure Activity Log 기본 보존은 90일입니다. 장기 보존과 리소스 진단은 각자 필요한 수집 설정을 확인하세요. 구독과 볼트, 진단 대상, UTC 기간, 알려진 공백을 남깁니다. 비밀 값과 베어러 토큰은 조사 내보내기나 메모에 남기지 않습니다.

탈취된 신원이나 부적절한 승인이 정상 활성화 기능을 통해 권한 행사로 이어질 수 있습니다. 예상 밖 역할·범위, 시각과 승인 맥락, 별도 로그인 증거를 대조하세요. 업무 시간이나 IP 위치 하나로 오용을 확정할 수 없습니다. 독립된 증거가 대응을 뒷받침하면 신원·리소스 담당자와 함께 요청, 할당과 리소스 기록을 보존합니다. 겹치는 권한을 확인하고 대응 조치 뒤 해당 리소스에서 차단 효과를 검증하세요. 로그인 정황은 [Entra 로그인 조사]({{ '/ko/wiki/entra-signin-evidence/' | relative_url }})에서 이어서 볼 수 있습니다.

## 5. 승인된 오프라인 실습

[Python PIM 증거 실습 다운로드]({{ '/assets/labs/azure-pim-resource-role-evidence.py' | relative_url }})를 받아 Python 3.9 이상에서 실행하세요. 표준 라이브러리와 가상 기록만 사용하며 Azure에 연결하거나 테넌트 정보를 입력받지 않습니다. 각 사례는 활성화 자격이 있는 한 가상 신원을 대상으로 합니다. 시각은 같은 가상 UTC 시계의 분 단위입니다. 실습에서는 볼트에 직접 부여하는 권한 하나와 `시작 <= 작업 시각 < 종료`를 사용합니다. 실제 조사에서는 시간 정밀도, 정책, 상속, 취소 이력과 다른 권한을 확인하세요.

```sh
python3 azure-pim-resource-role-evidence.py
```

| 사례 | 기대하는 판단 |
| --- | --- |
| 자격만, 승인 대기, 인스턴스 없음, 잘못된 일정 | 요청 상태와 일치하는 활성 인스턴스의 관측을 구분 |
| 리소스 감사 없음, 일치하는 성공, 거부, 결과 미확인 | 데이터 평면에서 관측한 결과와 수집 한계를 구분 |
| 다른 볼트, 다른 테넌트, 기간 종료 후 | 해당 활성화의 작업으로 연결할 수 있는지 재검토하고 다른 맥락이나 시각을 확인 |

예상 마지막 줄은 `11/11 cases matched.`입니다. Python 3.12.16에서 실행했습니다. 실패하면 출력된 사례의 식별자와 시각을 기대값과 비교하고, 파일을 수정한 경우 원본을 다시 받으세요. 승인된 테스트 테넌트에서 제품 동작을 검증할 때는 볼트 한 곳에 기간이 정해진 역할과 시험용 값을 사용하고, 요청과 대응하는 인스턴스를 보존한 뒤 기간 내·외의 허가된 관측을 비교합니다. 이번 작업에서 실제 Azure 역할 활성화나 비밀 조회를 실행하지 않았습니다.

## 6. 확인 문제와 완료 기준

1. **승인 기록이 있습니다. 역할이 활성 상태였다고 보고해도 될까요?** 승인 사실을 남긴 뒤, 최종 요청 상태와 대상 범위의 당시 인스턴스를 확인해야 합니다.
2. **기간 내에 볼트가 읽기에 성공했습니다. 반드시 PIM 권한으로 허용됐나요?** 이 기록은 활성화와 일치할 수 있습니다. 다른 권한과 확인 가능한 인가 세부 정보도 비교하세요.
3. **종료 시각이 지났는데 읽기에 성공했습니다. PIM이 실패했나요?** 독립된 다른 접근 경로, 시각, 캐시나 전파와 서비스 증거를 확인하세요. 성공 작업과 종료된 기간은 별개로 기록합니다.
4. **리소스 감사 행이 없습니다. 무엇을 결론 내릴 수 있나요?** 확인한 수집 범위와 빠진 증거를 적으세요. 진단 설정, 보존과 조회 구간을 확인한 뒤 설명을 좁힙니다.

열한 사례를 재현하고 요청·인스턴스·리소스 작업을 각각 연결하는 근거를 설명할 수 있으면 완료입니다. [Entra 로그인 조사]({{ '/ko/wiki/entra-signin-evidence/' | relative_url }}) 또는 [Key Vault 조회 가이드]({{ '/ko/wiki/azure-key-vault-read-evidence/' | relative_url }})를 이어서 읽을 수 있습니다.

## 공식 참고자료

검토일 2026-12-17.

- [PIM에서 Azure 리소스 역할 활성화](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-resource-roles-activate-your-roles), [PIM 리소스 감사 이력](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/azure-pim-resource-rbac) · 2026년 12월 검토. 활성화·비활성화와 Azure 리소스 감사 범위.
- [ARM 역할 할당 일정 요청](https://learn.microsoft.com/en-us/rest/api/authorization/role-assignment-schedule-requests/get?view=rest-authorization-2020-10-01), [일정 인스턴스](https://learn.microsoft.com/en-us/rest/api/authorization/role-assignment-schedule-instances/list-for-scope?view=rest-authorization-2020-10-01) · API 2020-10-01의 상태, 식별자와 인스턴스 필드.
- [Azure Activity Log](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log) · 2026년 12월 검토. 관리 작업과 보존.
- [Key Vault Azure RBAC 안내](https://learn.microsoft.com/en-us/azure/key-vault/general/rbac-guide), [Key Vault 로깅](https://learn.microsoft.com/en-us/azure/key-vault/general/logging) · 2026년 12월 검토. 역할 권한과 `SecretGet` 작업.
