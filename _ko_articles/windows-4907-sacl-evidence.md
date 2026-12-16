---
title: "Windows 이벤트 4907 · SACL 변경 뒤 파일 감사 범위 확인하기"
description: "변경 전후 SACL을 읽고, 확인된 쓰기 작업을 통해 원본 감사 범위와 전달 공백을 구분합니다."
category: dfir
tags: [Windows, NTFS, Event Logs, Audit Policy, Blue Team, DFIR]
level: Intermediate
updated: "2026-12-16"
translation_url: /wiki/windows-4907-sacl-evidence/
---

중요한 파일은 여전히 열리는데 쓰기 이벤트가 수집기에 들어오지 않습니다. 이벤트 4907에는 파일의 감사 설정이 바뀐 기록이 남을 수 있습니다. 객체에서 바뀐 규칙, 호스트에서 실제 적용 중인 정책, 로그 전달 여부를 각각 확인해야 공백의 원인을 좁힐 수 있습니다. 접근 권한 자체를 조사할 때는 [이벤트 4670과 파일 권한]({{ '/ko/wiki/windows-file-permission-change-evidence/' | relative_url }})을 함께 보세요.

## 1. 파일 권한과 감사가 적용되는 위치

**보안 설명자**에는 객체 소유자, 접근 권한, 감사 설정이 들어 있습니다. **DACL**은 누가 객체에 접근할 수 있는지 제어합니다. 이 장에서 살펴보는 **SACL**의 감사 항목은 어떤 주체와 권한을 기록할지, 성공·실패 중 어느 쪽을 기록할지 지정합니다. 목록의 각 항목은 **ACE**, 보안 주체의 식별자는 **SID**, 설명자의 문자열 표현은 **SDDL**입니다. Windows 호스트의 감사 정책도 해당 접근 유형을 기록하도록 적용돼 있어야 합니다.

| 기록 | 확인할 질문 | 해석 범위 |
| --- | --- | --- |
| 보안 4907 | 어느 객체의 감사 설정이 바뀌었나요? | `OldSd`와 `NewSd`는 객체 수준의 변경을 보여 줍니다. 실제 적용 정책과 이후 권한 사용은 따로 확인합니다. |
| 보안 4670 | 감사 대상 객체의 권한이 바뀌었나요? | DACL 변경은 접근 가능한 사람을 바꿀 수 있습니다. 설명자와 권한 변경 감사 요건을 확인합니다. |
| 보안 4719 | 시스템 감사 정책의 어떤 하위 범주가 바뀌었나요? | 하위 범주와 변경 방향을 확인합니다. 개별 파일의 SACL은 별도입니다. |
| 보안 4656 | 핸들을 요청했으며 어떤 권한을 요청했나요? | 요청 기록만으로 나중에 그 권한을 실제 썼다고 판단할 수 없습니다. |
| 보안 4663 | 감사 대상 객체에서 어떤 권한을 사용했나요? | 성공 이벤트입니다. 바이트 수, 파일 내용, 의도는 이 기록으로 알 수 없습니다. |

Microsoft 문서에서는 4907을 **Audit Audit Policy Change** 하위 범주의 성공 감사 이벤트로 분류합니다. 공개 스키마는 파일이나 레지스트리 키 등의 객체를 다루며 Active Directory 객체에는 해당하지 않습니다. 로컬 NTFS 파일 쓰기에 대해 4663을 기대하려면 **Audit File System / 성공 감사**와 해당 작업에 일치하는 유효한 감사 ACE를 확인하세요. Microsoft 문서에 따르면 적용되는 전역 파일시스템 감사 항목과 객체별 감사 항목을 함께 평가합니다. 로컬 항목 하나가 사라져도 전역 항목으로 같은 감사 범위가 유지될 수 있습니다. 상속, 주체의 그룹 구성, 객체 유형도 확인합니다.

## 2. 승인된 설정 변경 한 건 따라가기

<figure>
  <img src="{{ '/assets/diagrams/windows-4907-sacl-evidence-ko.svg' | relative_url }}" alt="4907의 설명자 변경을 읽고 감사 정책과 적용 규칙을 확인합니다. 알려진 쓰기 작업을 원본에서 관측한 뒤 같은 시험 기록이 수집기에 도착했는지 확인합니다.">
  <figcaption>설명자 변경은 조사의 출발점입니다. 수행 사실을 아는 작업으로 원본과 수집기를 모두 점검합니다.</figcaption>
</figure>

가상 사례에서 승인된 작업 요청에 따라 FILELAB-01의 폐기 가능한 NTFS 파일에 쓰기 성공 감사를 추가합니다. UTC 09:00의 4907에는 대상 파일, 변경 계정, 설정을 바꾼 프로세스가 나타납니다. 새 SACL의 일부는 `(AU;SA;0x2;;;WD)`입니다. `AU`는 감사 ACE, `SA`는 성공 감사, `0x2`는 파일이면 WriteData, 디렉터리면 AddFile, `WD`는 Everyone입니다. `FA`는 실패 감사를 뜻합니다. ACE의 성공·실패 플래그와 4907 자체의 성공 분류는 서로 다른 값입니다.

UTC 09:03에 시험 담당자가 기존 파일에 쓰기 작업을 한 번 수행합니다. 원본의 4663에 `AccessMask=0x6`이 남았습니다. 이 값은 `0x4`뿐 아니라 쓰기 비트 `0x2`도 포함합니다. 전체 값이 `0x2`와 같은지만 비교하면 이 기록을 놓칩니다. 수집기에도 같은 원본 이벤트가 도착합니다. 이 결과로 해당 파일, 주체, 시험 시간의 관측 범위를 확인할 수 있습니다. 다른 경로와 사용자, 접근 유형은 별도 확인이 필요합니다.

## 3. 감사 범위 변경과 전달 공백 구분하기

감사 규칙이 바뀌면 파일의 접근 권한이 그대로여도 특정 활동이 보이지 않을 수 있습니다. 승인된 정책 배포, 상속 변경, 승인되지 않은 수정 모두 비슷한 설명자 차이를 남길 수 있습니다. 의도를 판단하기 전에 변경 문맥을 대조하세요.

- **변경 기록과 원본을 보존합니다.** 승인 범위 안에서 XML이나 EVTX, UTC, Computer, 채널, 공급자, 가능한 원본 레코드 ID를 보존합니다. 객체 유형과 정확한 경로, `OldSd`, `NewSd`, 주체 SID, 로그온 ID와 EventData의 `ProcessId`·`ProcessName`을 대조합니다. System 영역의 공급자 실행 PID는 다른 값입니다. 4624·4688과 연결할 때 같은 호스트와 부팅 구간에서 세션과 프로세스를 확인하세요. `0x0` 핸들 ID는 연결에 사용할 수 없고, 0이 아닌 핸들도 프로세스 범위의 값으로 재사용될 수 있습니다.
- **실제 적용 설정과 관측 시간을 확인합니다.** 이벤트를 승인 변경 내역과 현재 파일의 감사 설정에 대조합니다. 상속, 전역 리소스 정책, 4719, 호스트 감사 설정을 확인합니다. 현재 스냅샷은 수집 시점의 상태입니다. 불완전한 SDDL 문자열이나 지원하지 않는 ACE는 원시 기록을 확인할 때까지 미해결로 남겨 둡니다. 이벤트 수가 줄었다면 실제 작업량, 원본 보존 기간, 시계와 수집 범위도 확인하세요.
- **원본과 수집기를 함께 시험합니다.** 이미 적절한 감사가 설정된 폐기 가능한 파일에 승인된 쓰기 작업을 한 번 수행하고 주체, 정확한 경로, UTC 구간을 남깁니다. 원본에서 기대한 4663을 확인하고 원본 식별자·객체·문맥으로 전달 기록을 대조하세요. 원본에서도 보이지 않으면 정책과 유효 SACL, 시험의 유효성, 로컬 로그 범위를 확인합니다. 원본에는 있지만 수집기에 없다면 필터, 전달 지연, 보존 기간과 파서 누락을 살펴보세요. [Windows 이벤트 전달 조사]({{ '/ko/wiki/wef-delivery-evidence/' | relative_url }})도 참고할 수 있습니다.
- **승인된 기준에 따라 복구합니다.** 감사 범위를 복원하기 전에 증거를 보존합니다. 필요하면 조직의 절차에 따라 승인된 감사 기준을 다시 적용하고 같은 쓰기 작업을 검증합니다. 공백 동안은 백업·엔드포인트 관측·애플리케이션 로그에서 보강할 수 있는 증거를 찾아 관측 한계와 함께 보고합니다.

### 승인된 Windows 환경에서 읽기 전용 수집하기

보안 로그를 읽을 수 있고 SACL 조회 권한이 있는 승인된 계정을 사용하세요. 아래 경로와 30분 조회 구간은 실제 승인된 시험 대상과 시간에 맞춰 조정합니다. 오류 출력도 함께 남기고, 원본과 수집기 기록은 UTC로 대조합니다.

```powershell
$target = 'C:\AuditLab\sample.txt'
Get-Acl -LiteralPath $target -Audit | Select-Object Path,Sddl,Audit
Get-WinEvent -FilterHashtable @{
  LogName = 'Security'
  ProviderName = 'Microsoft-Windows-Security-Auditing'
  Id = 4907, 4719, 4670, 4656, 4663
  StartTime = (Get-Date).AddMinutes(-30)
} | ForEach-Object { $_.ToXml() }
```

XML 출력에는 다른 객체와 정책 이벤트도 포함될 수 있습니다. 스키마의 필드로 범위를 좁히고 원본과 시각을 보존하세요. 접근 오류나 빈 조회 결과는 수집 가능 범위를 보여 줍니다. 변경이 없었다고 확정할 근거로 쓰지 마세요. 명령은 PowerShell 공식 문서로 검토했습니다.

## 4. 오프라인 증거 검증 실습

[Python 실습 파일 다운로드]({{ '/assets/labs/windows-4907-review.py' | relative_url }}). 승인된 시험 환경에서 Python 3으로 실행합니다. 가상 XML 사례 8건을 읽고, 실습에 나온 단순한 Everyone 감사 ACE만 비교합니다. 사례마다 통제된 시험 시간 하나에 해당하는 가상 원본·전달 기록을 사용합니다. 실제 Windows 로그를 읽거나 유효 감사 정책을 평가하거나 설정을 바꾸지 않습니다.

```sh
python3 windows-4907-review.py
```

| 사례 | 증거 | 기대 결과 |
| --- | --- | --- |
| R01 | 확인된 쓰기와 일치하는 4663이 원본·수집기에 있음 | 양쪽에서 시험 기록 관측 |
| R02 | 로컬 쓰기 성공 감사 항목이 실패 감사로 바뀜 | 로컬 성공 감사 항목 감소 |
| R03 | 실습이 처리할 수 없는 SDDL | 설명자 미해결 |
| R04 | 원본에는 쓰기 기록이 있으나 수집기에는 없음 | 전달 미확인 |
| R05 | 쓰기 기록이 다른 컴퓨터에서 생성됨 | 기대한 원본 기록 미관측 |
| R06 | 파일과 컴퓨터는 일치하지만 읽기 마스크만 있음 | 기대한 쓰기 미관측 |
| R07 | 수행 사실을 아는 쓰기가 없음 | 감사 범위 검증용 양성 시험 없음 |
| R08 | 변경 기록이 4670임 | 다른 이벤트 |

마지막 줄에 `Passed 8 fictional cases.`가 출력돼야 합니다. R05나 R06이 잘못 분류된다면 원본 컴퓨터와 쓰기 비트를 보세요. R02는 로컬 규칙 변화입니다. 유효한 감사 범위가 줄었는지는 전역·상속 설정을 확인한 뒤 판단합니다. CPython 3.12.16에서 실행했고, 시험 사본이 컴퓨터를 무시하거나 0이 아닌 모든 마스크를 쓰기로 처리하면 예상대로 실패했습니다. 실제 Windows 이벤트 생성, PowerShell 조회, WEF 동작은 문서로 검토했습니다.

## 5. 확인 문제와 완료 기준

1. **4907로 파일 내용이 바뀌었다고 판단할 수 있나요?** 객체의 감사 변경을 기록한 이벤트입니다. 내용 변경은 별도의 접근·데이터 증거를 확인합니다.
2. **로컬 성공 감사 ACE 하나가 사라지면 관련 감사가 모두 사라지나요?** 호스트 정책, 상속과 전역 항목, 범위를 정한 시험 작업을 확인합니다.
3. **원본에는 4663이 있는데 수집기에서는 보이지 않습니다. 어디를 조사하나요?** 그 이벤트의 전달 경로와 시간, 보존 기간, 필터와 파싱을 확인합니다.
4. **4663 마스크가 `0x6`이면 쓰기 비트 검사에 일치하나요?** `0x2`가 포함됩니다. 비트의 의미는 객체 유형에 맞춰 해석합니다.

R02·R04·R06에서 관측한 증거, 그 증거가 뒷받침하는 판단, 아직 확인할 사항을 한 문장씩 적으면 완료입니다.

[이전 · 이벤트 4670과 파일 권한]({{ '/ko/wiki/windows-file-permission-change-evidence/' | relative_url }}) · [다음 · Windows 이벤트 전달]({{ '/ko/wiki/wef-delivery-evidence/' | relative_url }}) · [관련 · 이벤트 4719]({{ '/ko/wiki/windows-audit-policy-change-evidence/' | relative_url }})

## 공식 참고자료

2026년 12월 16일 검토했습니다. 이벤트 예시는 Microsoft의 이전 Windows 문서에서 확인했습니다. 실제 설치된 Windows 빌드에서 정책과 생성 동작을 확인하세요.

- Microsoft Learn의 보안 이벤트 스키마와 상관 분석 필드. [4907](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4907) · [4663](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4663)
- Microsoft Learn의 호스트 감사, 파일시스템 감사, 전역 감사 설정. [Audit Audit Policy Change](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-audit-policy-change) · [Audit File System](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-file-system) · [전역 파일시스템 감사](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/file-system-global-object-access-auditing)
- Microsoft Win32 및 PowerShell 7.6 참고 문서. [ACE 문자열](https://learn.microsoft.com/en-us/windows/win32/secauthz/ace-strings) · [Get-Acl](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/get-acl?view=powershell-7.6) · [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.6)
