---
title: "Windows 이벤트 4719 · 감사 정책 변경과 로그 범위 확인"
description: "시스템 감사 정책의 변경 내역을 읽고, 원본 로그와 수집 공백을 구분한 뒤 가상 사례 일곱 건으로 복구를 검증합니다."
category: dfir
tags: [Windows, Event Logs, Audit Policy, Group Policy, Blue Team, DFIR]
level: Intermediate
updated: "2026-12-03"
translation_url: /wiki/windows-audit-policy-change-evidence/
---

사고를 조사하던 중 한 워크스테이션의 프로세스 생성 이벤트가 더 이상 들어오지 않는다는 사실을 발견했습니다. 공백 직전에 4719가 있었다면 어떤 설정이 바뀌었는지부터 확인하세요. 그다음 원본 호스트와 수집기를 따로 살펴봅니다. 이 글은 [Windows 보안 로그 공백]({{ '/ko/wiki/windows-log-continuity/' | relative_url }})에서 다룬 감사 정책 변경을 더 자세히 설명합니다.

## 1. 정책이 의도한 값, 실제 설정, 관측한 이벤트

**범주(category)**는 관련 감사 설정을 묶습니다. **하위 범주(subcategory)**는 더 구체적입니다. 예를 들어 **상세 추적(Detailed Tracking)**에는 **프로세스 생성(Process Creation)**이 포함됩니다. 성공(Success)과 실패(Failure)는 별도 설정이며, 어떤 활동과 결과에 이벤트가 생기는지는 하위 범주마다 다릅니다. 프로세스 생성의 성공 감사 이벤트인 4688은 프로세스가 만들어졌음을 기록합니다.

**기준선**은 호스트 역할별로 기대하는 설정입니다. 그룹 정책 개체(GPO)나 로컬 정책에는 적용하려는 값이 들어 있습니다. 시스템 감사 정책을 조회하면 해당 호스트에 조회 시점에 적용된 시스템 설정을 볼 수 있습니다. 기대값, 조회 시점의 실제 설정, 원본 이벤트를 각각 보존하세요. 조사 중인 이벤트에 해당한다면 사용자별 정책과 이벤트 고유의 생성 요건도 확인합니다.

레거시 범주와 고급 하위 범주 설정이 구성에 함께 남아 있을 수 있습니다. Microsoft는 고급 하위 범주에 우선순위를 주는 보안 옵션을 문서화합니다. GPO 편집 화면에서 본 값은 실제 호스트의 설정 및 적용 정책과 대조하세요.

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/windows-audit-policy-change-ko.svg' | relative_url }}" width="360" height="320" alt="승인된 기준선을 실제 정책과 4719 변경 내역에 대조합니다. 원본 Security 로그에서 이벤트를 확인한 다음 수집기에서 같은 이벤트를 찾습니다.">
  <figcaption>그림 1. 감사 정책 변경, 설정을 조회한 시점, 생성에서 수집까지 확인한 결과를 한 타임라인에 놓습니다.</figcaption>
</figure>

## 2. 4719가 기록하는 정보

Microsoft는 `Microsoft-Windows-Security-Auditing` 공급자의 Security 이벤트 **4719**를 시스템 감사 정책 변경 기록으로 정의합니다. **Audit Policy Change** 하위 범주의 설정과 관계없이 원본에서 생성되는 이벤트입니다. 전달 필터, 보존 기간, 읽기 권한에 따라 조사 환경에서 보이지 않을 수 있습니다.

| 읽을 항목 | 용도 | 함께 확인할 자료 |
| --- | --- | --- |
| 원본 컴퓨터, 채널, 시각, 레코드 번호 | 해당 원본 로그의 기록 순서와 범위를 파악 | 원본 EVTX·XML과 별도로 기록한 수집 시각 |
| `SubjectUserSid`, `SubjectLogonId` | 이벤트에 기록된 보안 컨텍스트를 식별 | 같은 호스트·부팅 범위의 관련 4624 세션 기록과 정책 관리 기록 |
| `SubcategoryGuid` | 표시 언어에 관계없이 감사 항목을 식별 | 해당 호스트의 하위 범주 목록과 승인된 기준선 |
| `AuditPolicyChanges` | 성공·실패 설정의 변경을 각각 읽기 | 원본 XML, 화면의 표시값, 시각을 붙인 실제 정책 조회 결과 |

한 이벤트에 성공 추가와 실패 제거처럼 여러 변경이 들어갈 수 있습니다. 각 값을 모두 보존하세요. 원본 XML에는 표시 문구 대신 `%%8448` 같은 메시지 리소스 토큰이 들어갈 수 있습니다. 원본을 보존하고 수집기가 변환한 값은 원본의 표시 결과와 대조하세요. 해석할 수 없는 토큰은 미확인으로 남깁니다. 4719는 바뀐 항목을 기록하므로 이전 설정과 이후 정책 재적용도 조사에 필요할 수 있습니다.

## 3. 정상 적용과 의심스러운 공백 읽기

**가상 정상 사례.** 09:00 UTC에 워크스테이션이 표준 GPO를 적용합니다. 원본 Security 로그의 4719에서 프로세스 생성의 **성공 추가**가 보입니다. 보안 컨텍스트는 Local System이며 변경 기록에는 GPO 개정 버전과 적용 대상이 있습니다. 09:03에 대응 담당자가 승인된 테스트 앱을 실행하고 원본의 4688을 확인한 뒤 같은 원본 레코드를 수집기에서 찾습니다. 이 결과는 해당 동작을 수행한 시점의 수집 범위를 보여 줍니다.

**가상 조사 사례.** 중요 서버에서 예정된 변경 시간 외에 프로세스 생성의 **성공 제거**가 기록되고 SIEM에 새 4688이 들어오지 않습니다. 권한이 있는 주체가 정책을 변경하면 프로세스 증거가 덜 생성될 수 있으므로 조사 우선순위를 높이고 전후 기록을 보존합니다. 미승인 변경, 기준선 이탈, 정책 충돌, 전달 장애에서 비슷한 증상이 나타날 수 있습니다. Local System은 보안 컨텍스트이므로 실제 변경을 시작한 사람이나 관리 서비스는 관리 시스템 기록과 승인 내역에서 확인합니다.

| 확인한 사실 | 가능한 해석 | 다음 증거 |
| --- | --- | --- |
| 조사 대상에서 성공 제거가 있었고 실제 조회에서도 성공 감사가 꺼져 있음 | 원본의 감사 범위가 바뀌었다는 근거 | 이전 스냅숏과 복구 기록으로 영향 시간대의 경계를 좁히기 |
| 예상한 4688이 원본에 있는데 같은 레코드가 하류에 보이지 않음 | 해당 레코드의 전달 또는 수집에 공백이 있을 수 있음 | 구독 대상, 수집기 도착 및 파서 상태, 색인 시각 |
| 성공이 추가됐지만 해당 조건의 테스트 동작이 없었음 | 설정은 변경됐으며 실제 복구 범위는 측정 전 | 승인된 정상 동작을 실행해 원본부터 수집까지 추적 |
| 4719가 다른 하위 범주를 가리킴 | 기록은 다른 설정의 변경을 설명 | 조사 대상 하위 범주와 원본 이벤트의 생성 조건 |

## 4. 증거 수집, 탐지, 복구 확인

1. 사건 전후의 원본 Security 로그를 보존합니다. 원본 컴퓨터, 채널, EventRecordID, UTC 시각, 공급자와 원본 데이터를 기록하세요. 수집기와 SIEM 시각은 따로 저장합니다. 레코드를 연결할 때는 원본 호스트와 Security 로그 수명이 같은지 확인하세요. 로그온 세션을 연결할 때는 부팅 범위도 확인합니다.
2. 권한을 확보하면 호스트에 적용된 시스템 감사 정책을 조회해 이전 스냅숏 및 변경 승인과 대조합니다. 중앙 관리 환경에서는 정책 적용 결과와 대상 범위, GPO 개정 버전, 관리 작업 이력도 확보합니다. 어떤 정책이 호스트에 적용됐는지는 [그룹 정책 적용 증거]({{ '/ko/wiki/gpo-application-evidence/' | relative_url }})에서 이어서 확인하세요.
3. 호스트 역할별로 중요한 하위 범주를 정해 성공 또는 실패 감사가 제거되면 검토합니다. 추가 기록도 남겨 복구와 예상 밖의 반복 변경을 조사할 때 사용하세요. 호스트, 범위, 하위 범주와 배포 일정을 대조하고 해석할 수 없는 값은 별도로 검토합니다. Local System 컨텍스트에서 발생했다는 이유로 경보를 일괄 제외하면 중요한 변경도 놓칠 수 있습니다.
4. 가능하면 복구 전에 증거를 보존하세요. 기준선을 관리하는 경로를 통해 승인된 정책을 복원하고, 실제 설정을 다시 조회합니다. 승인받은 테스트 호스트에서 이벤트 생성 조건을 만족하는 정상 동작을 실행하고 수집 지연을 고려해 원본 기록과 도착을 확인하세요. 스냅숏이나 이벤트가 누락됐다면 영향 기간은 범위로 남깁니다.

아래 명령은 승인된 Windows 호스트에서 실행하는 읽기 전용 점검입니다. PowerShell을 사용하며 Security 로그와 감사 정책 개체를 읽을 수 있는 권한이 필요합니다. 시간 범위는 조사 구간에 맞게 조정하세요. 시스템 정책 조회 결과는 조회 시점을 나타냅니다.

```powershell
auditpol /get /subcategory:*
auditpol /list /subcategory:* /v
Get-WinEvent -FilterHashtable @{
  LogName = 'Security'
  ProviderName = 'Microsoft-Windows-Security-Auditing'
  Id = 4719
  StartTime = (Get-Date).AddHours(-24)
} | ForEach-Object { $_.ToXml() }
```

프로세스 점검에서는 프로세스 생성의 성공 감사 설정과 4688을 확인합니다. 명령줄 정보는 별도의 정책이 필요하며 민감한 값을 포함할 수 있으므로 조사에 필요한 필드만 사용하세요. 조회 결과가 비어 있으면 시간 범위, 채널 읽기 권한, 로그 보존 범위를 확인합니다. 원본에는 4688이 보인다면 [Windows 이벤트 전달 경로 검증]({{ '/ko/wiki/wef-delivery-evidence/' | relative_url }}) 절차를 적용하세요.

## 5. 오프라인 실습과 기대 결과

[windows_audit_4719_lab.py]({{ '/assets/labs/windows_audit_4719_lab.py' | relative_url }})를 내려받아 직접 소유하거나 명시적으로 승인된 환경에서 Python 3.10 이상으로 실행합니다. 실습은 가상 호스트와 미리 정규화한 증거를 사용합니다. 원본과 전달 레코드는 같은 Security 로그 수명에 속하고, 실습에서 제시한 원본 점검 기록은 해당 테스트 동작의 이벤트임을 별도로 확인했다고 가정합니다. 네트워크 연결이나 정책 변경 없이 실행됩니다.

```bash
python3 windows_audit_4719_lab.py
```

처음 두 사례는 감사 범위에 대한 증거는 같고 승인 여부를 뒷받침하는 자료가 다릅니다. 복구 사례에서는 원본과 수집기 기록이 일치합니다. 네 번째 사례처럼 다른 컴퓨터에서 같은 번호가 보여도 이 이벤트가 전달됐다고 볼 수 없습니다. 다른 하위 범주가 변경된 사례에서는 여전히 정상 테스트 이벤트를 확인할 수 있습니다. 마지막 두 사례에서 빠진 증거는 미확인으로 남습니다. 실행이 시작되지 않으면 파일명, 다운로드한 파일이 Python 소스인지, Python이 3.10 이상인지 확인하세요. 결과 비교에 실패하면 예외에 사례 이름과 실제 결과가 표시됩니다. Python 3.12.16에서 가상 사례 일곱 건을 확인했습니다. Windows 명령, GPO 적용, WEF 동작은 공식 문서로 검토했습니다.

## 6. 확인 문제

1. **4719에 성공 제거가 있으면 누가 감사 설정을 바꿨는지 알 수 있나요?** 변경과 그때의 보안 컨텍스트를 확인할 수 있습니다. 변경을 시작한 주체는 독립적인 세션 기록과 관리 이력으로 확인합니다.
2. **4719에 성공 추가가 기록됐지만 새 4688은 없습니다. 복구됐다고 볼 수 있나요?** 실제 적용 설정을 대조하고 알려진 테스트 프로세스를 실행해 원본 이벤트와 전달 기록을 연결하세요.
3. **다른 호스트의 수집 레코드 번호가 같으면 충분한가요?** 레코드 번호가 의미를 갖는 범위는 원본 채널과 그 로그의 수명입니다. 원본 식별 정보와 테스트 동작을 대조하세요.

**완료 기준.** 4719가 보여 주는 변경을 설명하고, 정책이 의도한 값과 실제 이벤트 수집 범위를 구분하며, 가상 사례 일곱 건을 판정할 수 있습니다. Windows에서 직접 검증한다면 알려진 동작 하나에 대해 실제 설정, 원본 기록, 수집기에서 일치한 기록을 함께 남기세요.

## 공식 참고자료

2026-12-03 검토. 2021년 무렵의 이벤트 문서는 필드와 생성 요건을 설명합니다. 현재 명령 참조에는 Windows 11과 Windows Server 2025 등이 포함돼 있습니다. 운영 이벤트를 해석할 때는 배포된 버전과 실제 정책을 함께 확인하세요.

- [Microsoft Learn · 이벤트 4719 참조](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4719), [이벤트 4688 참조](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688).
- [Microsoft Learn · 고급 감사 정책 구성](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration), [레거시 범주에 대한 우선순위 설정](https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/audit-force-audit-policy-subcategory-settings-to-override).
- [Microsoft Learn · auditpol get](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/auditpol-get), [auditpol list](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/auditpol-list).
- [Microsoft Learn · Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent).

## 시스템 정책과 객체의 SACL 비교하기

[Windows 이벤트 4907 조사]({{ '/ko/wiki/windows-4907-sacl-evidence/' | relative_url }})에서 객체 감사 설정과 원본·수집기 사이의 관측 범위를 확인합니다.
