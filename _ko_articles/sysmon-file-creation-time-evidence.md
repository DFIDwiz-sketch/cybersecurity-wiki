---
title: "Sysmon 이벤트 2 · 파일 생성 시각 변경 조사하기"
description: "변경 전후의 생성 시각을 읽고 ProcessGuid로 변경 프로세스를 연결하며, 파일 생성 및 시스템 시계 변경과 구분합니다."
category: dfir
tags: [Windows, Sysmon, NTFS, Incident Timeline, Blue Team, DFIR]
level: Beginner
updated: "2026-12-16"
translation_url: /wiki/sysmon-file-creation-time-evidence/
---

10:04 UTC에 센서가 한 파일의 생성 시각이 작년으로 바뀌었다는 기록을 남겼습니다. 언제 변경됐고, 어떤 프로세스가 바꿨으며, 파일은 언제 들어왔을까요? 시각 값 하나만으로는 세 질문에 모두 답할 수 없습니다.

## 1. 각각의 시각이 가리키는 대상

파일에는 시각이 여러 개 기록될 수 있습니다. 생성 시각은 파일에 저장된 속성이고, 마지막 쓰기 시각은 다른 속성입니다. NTFS는 파일 시각을 UTC로 저장합니다. 탐색기나 기타 도구는 이를 로컬 시각으로 표시할 수 있고, 앱은 파일 시각을 명시적으로 바꿀 수 있습니다. 복원이나 마이그레이션에서 원본 시각을 보존하는 것은 정상일 수 있습니다. 표시된 값은 관측 당시 저장된 속성을 보여 주므로 도구와 파일 시스템 정보도 함께 남깁니다.

Sysmon **이벤트 2**는 프로세스가 파일의 생성 시각을 명시적으로 바꿨을 때, 해당 이벤트가 수집되는 조건에서 기록됩니다. 필터 설정에서는 `FileCreateTime`으로 부릅니다. 이벤트에는 관측 시각과 **속성값 두 개**가 있습니다. `PreviousCreationUtcTime`은 변경 직전 값, `CreationUtcTime`은 새 값입니다. 어느 쪽도 해당 볼륨에 그 파일이 처음 존재한 시각이라고 단정할 수 없습니다. 이벤트의 `System/TimeCreated`와 공급자 필드 `UtcTime`은 별도로 보존합니다. UTC로 해석하되 원본 정밀도를 유지하세요. 수집 시각은 다른 시스템이 기록을 받거나 색인한 시점입니다.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/sysmon-file-creation-time-evidence-ko.svg' | relative_url }}" alt="생성 시각 변경 이벤트에서 변경 전후 속성값을 읽습니다. 원본 호스트와 ProcessGuid로 변경 프로세스를 연결하고, 파일 생성 이벤트와 파일 식별 증거로 유입 이력을 대조합니다.">
  <figcaption>변경이 관측된 시각과 파일에 기록된 전후 값을 나누어 읽습니다. 파일 이력은 별도 증거로 확인합니다.</figcaption>
</figure>

## 2. 기록마다 답할 수 있는 질문

| 기록 또는 필드 | 확인할 수 있는 사실 | 이어서 확인할 자료 |
| --- | --- | --- |
| Sysmon 2의 `CreationUtcTime`, `PreviousCreationUtcTime` | 관측된 파일 생성 시각 속성 변경 | 대상 경로, 원본 호스트, 변경 프로세스 |
| 같은 `ProcessGuid`의 Sysmon 1 | 같은 호스트에서 수집한 변경 프로세스의 생성 문맥 | 이미지, 상위 프로세스, 계정과 승인된 작업 |
| Sysmon 11 `FileCreate` | 관측한 경로에서 파일을 생성하거나 덮어쓴 기록 | 파일 식별값, 이름 변경·교체 이력, 시각 |
| Security 4616 | 호스트 시스템 시계가 변경된 기록 | 시간축을 연결하기 전에 시스템 시계와 원본 순서 확인 |
| NTFS USN 또는 보존한 파일 스냅숏 | 관측 범위 안의 파일 식별과 변경 기록 | 저널 연속성, 볼륨, 수집 위치 |

이벤트 1과 2는 원본 호스트와 `ProcessGuid`로 연결하세요. PID는 재사용될 수 있습니다. 이벤트 11은 경로와 이벤트 시각으로 후보를 찾고, 같은 파일 객체였는지 추가로 확인합니다. 경로 문자열은 이름 변경, 교체 또는 덮어쓰기 후 재사용될 수 있습니다. 가능하면 볼륨과 파일 참조값, 별도로 수집한 파일이나 보존 기록을 확인하세요. 뒤에 받은 복사본의 해시가 같다는 사실은 내용 일치를 뒷받침하지만 경로 이력까지 입증하지는 않습니다.

## 3. 정상 상황과 추가 조사가 필요한 상황

**가상 예시**에서 Sysmon 11은 10:03 UTC에 `C:\Lab\report.txt`를 기록합니다. 10:04의 이벤트 2에는 당일 10:03이 `PreviousCreationUtcTime`으로, 작년 날짜가 `CreationUtcTime`으로 들어 있습니다. 같은 호스트의 이벤트 1로 변경 프로세스를 복원 도구에 연결했고, 승인 티켓과 백업 로그가 날짜를 보존한 이유를 설명합니다. 새로 복원한 파일에 과거 속성값이 들어갈 수 있습니다. 경로 일치 기록 두 건을 같은 객체로 확정하기 전에는 가능하면 파일 식별값을 대조하세요.

비슷한 변경을 승인되지 않은 프로세스가 수행했고 예정된 작업이 없다면 더 조사할 근거가 됩니다. 저장된 생성 날짜만으로 파일을 거르는 검색은 파일 시각이 실제 유입과 다를 때 놓칠 수 있습니다. 변경이 관측된 시각, 승인 기록, 변경 프로세스의 출처, 해당 호스트의 다른 활동을 대조하세요. 날짜가 얼마나, 어느 방향으로 바뀌었는지만으로 행위 의도나 실행을 판단할 수 없습니다. 4616이나 독립적인 시각 증거가 조사 구간의 시계 변경을 보여 주면 원본 기록 순서와 외부 로그로 전후 관계를 재구성하세요. 이벤트 레코드 ID는 같은 원본 기록 스트림에서 의미가 있으며 서로 다른 채널이나 호스트의 공통 시계가 아닙니다.

## 4. 블루팀 수집·대조·대응

1. **원본과 수집 범위를 확인합니다.** Sysmon Operational EVTX나 승인된 방법으로 수집한 XML을 보존하세요. 원본 컴퓨터, 공급자, 채널, 이벤트 버전, UTC 이벤트 시각, 레코드 ID와 이벤트 데이터를 함께 기록합니다. 당시 Sysmon이 실행 중이었는지, 적용된 필터가 대상 경로와 이벤트 유형을 관측했는지 확인합니다. 로컬과 전달 사본을 비교할 때는 보존 기간과 수집 누락, 호스트 필드 이름 변경을 고려하세요.
2. **변경 프로세스와 파일을 각각 연결합니다.** 원본 호스트와 `ProcessGuid`가 같은 이벤트 1을 찾습니다. 시계가 정상이라면 프로세스 시작이 관측된 변경보다 앞선지도 확인하세요. 변경 전후 값, 대상 경로와 프로세스 이미지를 남깁니다. 가까운 이벤트 11과 USN 기록은 파일 식별값이 확인될 때까지 별도의 후보로 유지합니다.
3. **정상 작업과 대조합니다.** 예정된 복원, 동기화, 설치가 설명이 될 수 있지만 특정 실행 기록과 영향받은 경로를 확인하세요. 승인되지 않은 프로세스, 관련 엔드포인트 활동, 조사에 중요한 경로가 함께 확인되는 경우 우선순위를 높입니다. 파일 속성 변경, 파일 유입 관측, 대상 파일 실행은 따로 판단하세요.
4. **대응에 앞서 증거를 보존합니다.** 수집 설정을 바꾸거나 조치하기 전에 관련 원본 로그 구간과 구성, 파일 메타데이터, 승인 범위 내 해시를 확보합니다. 추가 증거가 조치를 뒷받침하면 승인된 사고 대응 절차를 따르세요. 수집 공백도 명시합니다. 이벤트 2가 없다는 사실만으로 메타데이터 변경이 없었다고 판단할 수 없습니다.

승인된 Windows 시스템에서 다음 읽기 전용 예제를 쓰려면 Sysmon Operational 채널이 이미 있고 읽기 권한이 있어야 합니다. 최근 24시간의 이벤트 2를 골라 원본 형식의 XML을 출력합니다. 수집할 때 범위와 채널을 확인하세요. 이 필터의 결과만으로 사고 여부를 판단할 수는 없습니다.

```powershell
Get-WinEvent -FilterHashtable @{
  LogName = 'Microsoft-Windows-Sysmon/Operational'
  Id = 2
  StartTime = (Get-Date).AddHours(-24)
} | ForEach-Object { $_.ToXml() }
```

## 5. 오프라인 실습 · 가상 XML 읽기

<a href="{{ '/assets/labs/sysmon-file-creation-time-review.py' | relative_url }}" download>Python 이벤트 2 실습 다운로드</a>

승인된 임시 작업 디렉터리에서 Python 3.12를 사용하세요. 표준 라이브러리와 가상 XML을 쓰며 파일을 생성하거나 네트워크에 연결하거나 시각을 변경하지 않습니다.

```sh
python3 sysmon-file-creation-time-review.py
```

**PASS 여덟 줄**이 기대됩니다. 시각 속성이 과거와 미래 방향으로 바뀐 경우, 같은 호스트의 변경 프로세스 선택, 다른 호스트의 동일 GUID 무시, 다른 공급자 제외, 변경 관측 뒤에 시작된 프로세스 제외, 이전 값이 빠진 경우, 이벤트 11과 2의 구분을 확인합니다. 이 실습은 시계가 안정적인 가상 자료만 UTC로 비교하고, 운영 EVTX 파서를 대체하지 않습니다. 실패하면 공급자·채널과 원본 컴퓨터를 먼저 확인한 뒤 `System/TimeCreated`와 생성 시각 속성값 두 개를 나누어 살펴보세요. Windows 동작과 PowerShell 예제는 Microsoft 문서로 검토했으며 실제 Windows 명령과 Sysmon은 실행하지 않았습니다.

## 6. 확인 문제와 완료 기준

- **새 속성값은 작년이고 이벤트는 오늘입니다. Sysmon은 언제 변경을 관측했나요?** 예시에서는 오늘입니다. 작년 날짜는 새로 저장된 파일 속성입니다.
- **3초 전 이벤트 11에 같은 경로가 있습니다. 같은 객체가 변경됐다는 증거인가요?** 경로와 시각이 맞는 후보입니다. 파일 식별값을 확인하고 교체나 덮어쓰기 가능성을 구분하세요.
- **같은 호스트의 이벤트 1은 없고 다른 호스트에서만 동일한 GUID가 보입니다. 변경 프로세스를 특정할 수 있나요?** 원본 호스트를 확인하고 수집 범위를 점검해야 합니다. 이 기록만으로는 연결할 수 없습니다.

이벤트가 관측된 시각, 파일 속성값 두 개, 시스템 시계 변경을 구분하고, 실습 여덟 건을 재현한 뒤 파일 유입 판단에 필요한 별도 증거를 설명할 수 있으면 이 장을 마친 것입니다. 이어서 [NTFS USN 변경 저널]({{ '/ko/wiki/ntfs-usn-evidence/' | relative_url }})과 [Windows 시스템 시각 변경 조사]({{ '/ko/wiki/windows-system-time-change-evidence/' | relative_url }})를 참고하세요.

## 공식 참고자료

검토일은 2026-12-16입니다. Microsoft Windows 및 Sysinternals 문서, 아래의 과거 Sysmon 스키마와 PowerShell 7.6 레퍼런스를 기준으로 했습니다. 실제 수집에서는 설치된 공급자와 버전을 확인하세요.

- [Sysinternals Sysmon 이벤트와 설정](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#events)과 [Windows Sysmon 이벤트 레퍼런스](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events).
- [Microsoft Sysmon v13.30, 스키마 4.81](https://github.com/microsoft/MSTIC-Sysmon/blob/main/windows/schemas/sysmonv13.30_4.81.xml)은 필드 이름을 확인하기 위한 과거 버전 자료입니다.
- [Windows 파일 시각](https://learn.microsoft.com/en-us/windows/win32/sysinfo/file-times)과 [Security 이벤트 4616](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616).
- [PowerShell 7.6 Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.6).
