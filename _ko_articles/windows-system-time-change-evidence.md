---
title: "Windows 이벤트 4616 · 시스템 시각 변경 전후 재구성하기"
description: "변경 전후의 시각과 원본 로그 기록 순서를 비교하고 독립 증거로 시스템 시각 변경을 해석합니다."
category: dfir
tags: [Windows, Event Logs, Windows Time, Incident Timeline, DFIR, Blue Team]
level: Intermediate
updated: "2026-12-03"
translation_url: /wiki/windows-system-time-change-evidence/
---

같은 Security 로그에서 로그인 뒤에 기록된 프로세스 생성의 시각이 오히려 더 이릅니다. 사건 순서를 거꾸로 해석하기 전에 호스트 시계가 바뀌었는지 확인해 봅시다. [사고 타임라인]({{ '/ko/wiki/incident-timeline-evidence/' | relative_url }})에 이어 Windows에서 시계 값, 로그 기록 순서와 독립된 관측 시각을 구분하는 방법을 다룹니다.

## 1. 어떤 시각을 보고 있는지 구분하기

**시스템 시계의 시각(wall-clock time)**은 호스트가 현재의 날짜와 시각으로 인식하는 값입니다. **시각 단계 변경(clock step)**은 그 값이 한 번에 앞이나 뒤로 이동하는 것입니다. **시계 속도 조정**은 시계가 진행하는 속도를 바꾸며 눈에 띄는 불연속이 없을 수 있습니다. UTC 표기는 값이 어떤 기준으로 표현됐는지 알려 줍니다. 당시 시계가 동기화돼 있었는지는 별도로 확인합니다. 표시 시간대가 바뀌면 시스템 시계가 이동하지 않아도 화면의 시각은 달라질 수 있습니다.

`Microsoft-Windows-Security-Auditing`의 **Security 이벤트 4616**은 시스템 시각 변경을 기록합니다. Microsoft Windows 이벤트 문서에 따르면 이 이벤트는 **Audit Security State Change** 하위 범주의 설정과 관계없이 기록됩니다. 이는 원본에서 이벤트가 생성되는 조건입니다. 실제 보존 기간, 로그 접근 권한, 전달 필터와 설치된 빌드에 따라 조회 가능 여부가 달라집니다. 4616 검색 결과가 없다는 사실만으로 시계가 정확했다고 결론 내릴 수 없습니다.

| 증거 | 확인할 수 있는 사실 | 해석의 한계 |
| --- | --- | --- |
| `EventData/PreviousTime`과 `NewTime` | 이벤트가 기록한 변경 전과 후의 UTC 시계 값 | 두 값의 차이는 보고된 변경량입니다. 독립 기준과 비교한 오차는 아닙니다 |
| `System/TimeCreated` | 이벤트 자체에 붙은 시각 | 호스트 시계는 이동할 수 있습니다. 본문의 변경 전후 값과 따로 읽습니다 |
| `System/EventRecordID` | 이벤트가 기록될 때 할당된 번호 | 확인된 동일 원본 호스트·채널의 연속 구간에서 비교합니다. 기록 순서가 전체 행위의 시간순을 보장하지 않습니다 |
| 수집기 도착 시각과 독립 센서의 관측 시각 | 사본이 도착한 때 또는 다른 곳에서 활동을 본 때 | 전달과 인덱싱에 지연이 있습니다. 독립 관측 지점의 시계와 이벤트 연결 근거를 확인합니다 |

`NewTime − PreviousTime`이 양수면 앞으로, 음수면 뒤로 바뀐 것입니다. 소수점 자리까지 포함해 원래 문자열을 보존하고, 계산할 때는 UTC 값으로 파싱합니다.

## 2. 시각이 뒤로 바뀐 사례 따라가기

**가상 호스트**의 Security 로그에서 레코드 120은 `12:00:00Z`로 기록된 로그온입니다. 레코드 121의 이벤트 4616에서 `12:00:02Z`가 `11:58:02Z`로 바뀌었습니다. 변경량은 −120초입니다. 레코드 122의 프로세스 생성 시각은 `11:58:07Z`입니다. 시각만 정렬하면 프로세스 생성이 로그온보다 앞에 옵니다. 원본 번호를 보면 같은 로그 흐름에서 나중에 기록됐습니다.

| 원본 Security 레코드 | 기록된 시각 | 추가 관측 |
| --- | --- | --- |
| 120 · 4624 | 12:00:00Z | 로그온 기록 |
| 121 · 4616 | 11:58:02Z | 이벤트 본문에서 12:00:02Z → 11:58:02Z |
| 122 · 4688 | 11:58:07Z | 프로세스 생성 기록 |

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/windows-system-time-change-ko.svg' | relative_url }}" alt="Security 레코드 120은 12시입니다. 레코드 121이 120초 뒤로 이동했다고 보고한 뒤 레코드 122는 번호가 높아도 11시 58분 7초로 기록됩니다.">
  <figcaption>시계가 바뀌면 같은 원본의 기록 순서와 시각순이 어긋날 수 있습니다. 이 예에서 로그온과 프로세스의 인과관계는 알 수 없습니다.</figcaption>
</figure>

예시에서 4616의 `TimeCreated`와 `NewTime`이 같은 값을 갖지만 항상 같다고 가정하지는 않습니다. 기록 순서와 변경 전후 값은 원본 타임라인을 나눌 경계를 찾는 데 도움이 됩니다. 실제 행위가 언제 일어났는지 확인하려면 독립된 인증, 애플리케이션, 네트워크 기록과 대조해야 합니다. 정상적인 시각 보정, 부팅이나 절전 복귀, 하이퍼바이저 동기화와 승인된 관리 작업도 원인이 될 수 있습니다. 승인되지 않은 시각 변경은 조사를 어렵게 하고 시간에 의존하는 제어에 영향을 줄 수 있습니다. 실행 경로나 SYSTEM 컨텍스트만으로 의도를 판단하기는 어렵습니다.

## 3. 블루팀의 수집·탐지·대응

1. **원본을 보존합니다.** 원본 Security EVTX나 이벤트 XML과 별도로 수집기 사본 및 수집 시각을 확보합니다. 원본 컴퓨터, 공급자, 채널, 레코드 ID, 이벤트 버전과 시각, 원래 이벤트 데이터를 보존하세요. 부팅과 로그 연속성도 확인합니다. 전달·정규화 자료에서 레코드 ID의 의미와 범위를 확인한 뒤 비교하고, 인덱싱 순서를 원본 기록 순서로 사용하지 않습니다.
2. **기록된 주체와 프로세스를 확인합니다.** `SubjectUserSid`와 `SubjectLogonId`, 그리고 있는 경우 EventData의 `ProcessId`와 `ProcessName`을 봅니다. EventData의 PID와 이벤트 XML의 `System/Execution` PID는 다른 필드입니다. 같은 호스트의 적절한 부팅·시간 범위에서 당시 성공 감사와 수집이 가능했다면 4624 로그온 ID나 4688 프로세스 생성과 대조합니다. PID 재사용을 고려하세요. Microsoft 문서에서는 정상 보정에서 LOCAL SERVICE가 흔하다고 설명합니다. 서비스, 시간원과 변경 이력을 함께 확인합니다.
3. **동기화 자료와 대조합니다.** 지원되고 보존된 경우 Windows Time 서비스의 Operational 채널을 확인합니다. 동기화 상태, 구성, 시간원과 시계 조정이 기록될 수 있습니다. 승인된 Windows 호스트에서 필요한 권한으로 `w32tm /query /source`와 `w32tm /query /status`를 실행하면 현재 상태를 확인할 수 있습니다. 과거 구간은 VM의 게스트 동기화 설정과 독립 자료를 봅니다. 시각 변경을 NTP 결과로 판단하기 전에 시간원부터 확인하세요.
4. **근거가 있는 구간으로 나눕니다.** 각 원본의 연속 구간에서 기록 순서를 확인하고, 모든 원래 UTC 시각과 의심되는 변경 경계를 남깁니다. 독립 측정값을 구할 수 있다면 변경 전과 후에 시계 오차와 불확실성을 각각 추정합니다. 하나의 변경량을 이 호스트의 모든 기록에 일괄 적용하지 않습니다. 불확실성 구간이 겹치거나 이벤트가 연결되지 않으면 미확인으로 표시합니다.
5. **정상 기준과 비교해 대응합니다.** 호스트 역할별 변경량과 방향, 주체와 프로세스, 시간원 변경, 보안·서비스 활동과 가까운 정도를 봅니다. 도메인 컨트롤러에서 예상 밖의 보정이 반복되거나 예기치 않은 권한 활동과 가까운 시각에 바뀌었다면 우선 확인합니다. 재부팅·유지보수·동기화 이력과 대조하세요. 승인된 절차에 따라 증거를 보존하고 시간원을 복구한 뒤 여러 출처의 타임라인이 다시 일치하는지 확인합니다.

Security 로그 읽기 권한이 있는 Windows에서 아래 조회는 조건에 맞는 최근 레코드를 최대 30건 찾아 XML을 표시합니다. 사건 전체를 수집할 때는 승인된 EVTX 내보내기와 더 넓은 범위를 사용하세요. 시계가 이동하면 조사 대상이 단순 시각 필터 밖에 있을 수 있습니다.

~~~powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    ProviderName = 'Microsoft-Windows-Security-Auditing'
    Id = 4616
} -MaxEvents 30 | ForEach-Object { $_.ToXml() }
~~~

## 4. 승인된 오프라인 실습 · 검사 6개

<a href="{{ '/assets/labs/review_windows_clock_change.py' | relative_url }}" download>review_windows_clock_change.py</a>를 내려받아 본인 작업 디렉터리에서 Python 3으로 실행합니다. 가상 XML만 사용하며 시스템 시각을 바꾸거나 실제 Windows 로그를 읽지 않습니다. 실습의 출처와 구간 표지는 따로 검증했다고 가정한 외부 메타데이터입니다.

~~~bash
python3 review_windows_clock_change.py
~~~

| 검사 | 예상 결과 |
| --- | --- |
| 뒤로 이동과 앞으로 이동 | 각각 −120초와 +120초 |
| 소수점 일곱째 자리 | 가상 변경량 0.0000001초의 정밀도를 계산에서 유지. 장비 시계가 그만큼 정확하다는 뜻은 아님 |
| 기록 순서와 시계 값 | 인접한 120 → 121에서 시각순이 뒤집힘 |
| 범위 확인 | 다른 출처, 호스트, 로그 구간을 따로 처리 |
| 변경 본문 필드 누락 | 변경량 미확인 |

마지막에 `6 controls passed.`가 나옵니다. 실패하면 출력의 항목 이름과 내려받은 파일을 확인하세요. 실습 입력은 UTC를 명시하며 소수점 아래 최대 일곱 자리를 지원합니다. 클라우드 Linux의 Python 3.12.16에서 검증을 실행했습니다. Windows 이벤트 생성과 PowerShell, W32Time은 공식 문서로 검토했습니다.

## 5. 확인 문제와 완료 기준

- **마지막에 `Z`가 있으면 시계가 정확한가요?** UTC 표기라는 뜻입니다. 정확도는 동기화 상태와 독립 기록으로 확인합니다.
- **레코드 번호가 더 큰데 시각이 이르면 시계 변경일 수 있나요?** 원본의 연속 구간이라면 가능한 설명입니다. 4616의 본문과 다른 수집·기록 원인도 확인하세요.
- **이후 이벤트에 모두 120초를 더해도 되나요?** 변경량은 두 시계 값의 차이입니다. 구간별 보정에는 적절한 독립 기준이 필요합니다.
- **4616만으로 공격자나 로그온과 프로세스의 인과관계를 확인할 수 있나요?** 호스트, 프로세스 실행 기간, 로그온 문맥과 독립 관측을 대조해야 합니다.

**완료 기준.** 검사 6개를 재현하고 −120초와 시각순이 뒤집힌 이유를 설명하세요. 변경 전과 후의 이벤트를 하나씩 골라 어떤 독립 증거로 시점을 확인할지 적습니다.

[이전 · 사고 타임라인]({{ '/ko/wiki/incident-timeline-evidence/' | relative_url }}) · [다음 · Windows 로그 연속성]({{ '/ko/wiki/windows-log-continuity/' | relative_url }})

## 공식 참고자료

2026년 12월 3일 검토했습니다.

- Microsoft Learn의 [이벤트 4616](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616)(Windows 이벤트 버전 0과 1)과 [EventRecordID](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-eventrecordid-systempropertiestype-element)(Windows Event Log 스키마).
- Microsoft Learn의 [Windows Time 추적성](https://learn.microsoft.com/en-us/windows-server/networking/windows-time-service/windows-time-for-traceability)(Windows 10 버전 1703, Windows Server 버전 1709부터 지원되는 기록)과 [Windows Time 도구 및 설정](https://learn.microsoft.com/en-us/windows-server/networking/windows-time-service/windows-time-service-tools-and-settings)(검토 시점의 지원 제품 문서).
- Microsoft Learn의 [Windows PowerShell 5.1 Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-5.1). 조회 범위와 필터 매개변수.
