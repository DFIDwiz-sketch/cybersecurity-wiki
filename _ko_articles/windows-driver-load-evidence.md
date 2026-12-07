---
title: "Windows 커널 드라이버 증거 · 등록, 정책 판정, 로드 구분하기"
description: "Sysmon 이벤트 6과 코드 무결성 로그, 현재 인벤토리를 연결해 가상 사례 여덟 건을 판독합니다."
category: blue-team
tags: [Windows, Sysmon, App Control, Endpoint Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-08"
translation_url: /wiki/windows-driver-load-evidence/
---

**학습 순서** · [Sysmon 조사]({{ '/ko/wiki/sysmon-investigation/' | relative_url }}) → 커널 드라이버 로드 증거 → [App Control 정책 판정]({{ '/ko/wiki/app-control-evidence/' | relative_url }}).

드라이버는 Windows가 장치와 통신하거나 시스템 기능을 제공하는 데 쓰는 코드입니다. **커널 모드 드라이버**는 운영체제 커널의 높은 권한으로 실행됩니다. 저장 장치, 네트워크, 엔드포인트 보안 제품도 커널 드라이버를 사용할 수 있습니다. 조사 중 새 드라이버가 보이면 등록됐는지, 정책이 해당 시도를 어떻게 판정했는지, 로드가 관측됐는지, 지금 실행 중인지 차례로 확인하세요.

## 등록부터 실행 상태까지 증거를 잇습니다

드라이버 서비스 항목에는 Windows가 드라이버를 시작하는 데 필요한 설정이 들어 있습니다. 설치 프로그램은 드라이버를 로드하기 전에 항목을 만들 수 있고, 시작이 실패해도 항목이 남을 수 있습니다. Windows가 드라이버를 평가하면 코드 무결성(Code Integrity) 로그에 App Control 판정이 남을 수 있습니다. Sysmon 이벤트 6은 드라이버가 로드된 시점과 이미지 정보를 보여 줍니다. 현재 인벤토리는 별도의 조회 시점에 얻은 상태입니다.

<figure>
  <img src="{{ '/assets/diagrams/windows-driver-load-ko.svg' | relative_url }}" alt="드라이버 서비스 항목은 등록을 보여 줍니다. 코드 무결성 로그는 감사 또는 차단 판정을 기록합니다. Sysmon 이벤트 6은 로드 관측을 기록합니다. 인벤토리는 조회 당시 상태를 보여 줍니다.">
  <figcaption>출처마다 답할 수 있는 질문이 다릅니다. 호스트, 시각, 이미지 식별 정보와 시도 맥락을 대조해 기록을 연결합니다.</figcaption>
</figure>

| 출처와 조건 | 확인할 수 있는 사실 | 다음 확인 항목 |
|---|---|---|
| 서비스 항목 또는 `Win32_SystemDriver` 설정 | 드라이버 서비스가 등록돼 있으며 경로·시작 방식 등을 확인할 수 있음 | 설치나 변경 이력을 확인합니다. 항목이 있다고 시작한 것은 아닙니다. |
| `Microsoft-Windows-CodeIntegrity/Operational` 3076 | App Control 정책이 강제 모드였다면 평가한 파일을 차단했을 것임 | 정책 모드와 ID를 확인하고 로드 증거를 따로 찾습니다. |
| 동일 채널 3077 | 강제 모드에서 해당 시도가 차단됐음 | 파일·정책·시도를 연결합니다. 같은 호스트의 다른 시도에는 결과가 다를 수 있습니다. |
| 동일 채널 3089 | 감사 또는 차단 판정에 연결된 서명 정보. 파일에 서명이 여러 개면 여러 건일 수 있음 | `System/Correlation/@ActivityID`가 있으면 코드 무결성 이벤트끼리 연결합니다. 서명 정보 자체로 안전성이나 로드를 판단할 수 없습니다. |
| `Microsoft-Windows-Sysmon/Operational` 이벤트 6 | Sysmon이 드라이버 로드를 관측했음. 설정에 따라 해시와 서명 정보를 포함할 수 있음 | 원본 XML을 보존하고 해시 알고리즘과 필터를 확인합니다. 서명 정보는 비동기로 수집됩니다. |
| `Win32_SystemDriver` 상태 | 조회 당시 Windows가 보고한 드라이버 서비스 상태 | 수집 시각을 함께 남깁니다. 이 스냅샷으로 시작 시점이나 과거의 기록 공백을 설명할 수 없습니다. |

Sysmon 이벤트 7은 프로세스에 로드된 이미지와 관련됩니다. 커널 드라이버 조사에서는 이벤트 6부터 확인하세요. 이벤트 6이 검색되지 않으면 해당 호스트·시간대·제품 버전·필터·수집 경로의 범위를 확인해야 합니다. 충분히 수집된 경우에도 조사 결론에 확인 범위를 명시하세요.

## 가상 사례에서 두 시도를 나눠 봅니다

가상 호스트 `LAB-WIN-03`에서 09:02 UTC에 승인된 장치 업데이트가 `ExampleSensor.sys`를 등록합니다. 09:04에 시험 적용 중인 App Control 정책이 **3076**을 남깁니다. 같은 코드 무결성 활동 ID의 **3089**에서 파일 서명을 확인할 수 있습니다. 이어 같은 호스트에서 해당 이미지의 Sysmon 이벤트 **6**이 관측됩니다. 실제 로드가 관측됐고, 시험 정책을 강제했다면 해당 평가에서 차단됐을 상황입니다. 09:12 인벤토리에서 서비스가 실행 중으로 보인다면 그 조회 시점의 상태가 추가로 확인됩니다.

이후 정책이 바뀌고 다른 시도에서 **3077**이 기록됐다면 앞선 로드와 뒤의 차단을 따로 기록하세요. 파일명만 같다는 이유로 두 레코드를 합치지 않습니다. 호스트, 부팅 또는 관측 범위, 정책 ID, 전체 경로, 해시의 계산 대상을 확인하세요. 같은 경로의 파일도 교체됐을 수 있습니다. 파일 전체 해시와 Authenticode 해시는 둘 다 SHA-256을 사용하더라도 계산에 포함되는 바이트가 다를 수 있습니다. 어떤 일치가 확실하고 어떤 연결이 잠정적인지 남깁니다.

## 블루팀 수집·탐지·대응

1. **출처와 수집 범위를 보존합니다.** Sysmon과 코드 무결성 원본, 이벤트 UTC와 수집 시각, 공급자, 채널, 레코드 ID, 호스트, 확인 가능한 정책 모드·ID, 서명과 해시의 원래 필드명을 보존합니다. 패키지·변경 이력, 드라이버 인벤토리, 엔드포인트 기록과 대조합니다. Sysmon 빌드와 필터, 로컬 보존 기간, 전달 상태를 확인하세요. 코드 무결성 활동 ID로 Sysmon까지 연결할 수 있다고 가정하지 않습니다.
2. **정상 기준에서 벗어난 지점을 확인합니다.** 호스트 용도에 맞게 승인된 패키지와 버전, 동일한 방식으로 계산한 해시를 비교합니다. 처음 본 이미지, 예상하지 못한 경로, 작업 시간 밖 로드, 인접 시점의 엔드포인트·정책 변경을 검토합니다. 정상 공급자 업데이트와 유사한 호스트의 상황도 비교하세요. 서명자나 파일명 하나로 출처나 의도를 단정할 수 없습니다.
3. **서명된 드라이버의 오용 가능성과 보호 범위를 구분합니다.** 정상 서명이 붙은 드라이버에도 취약점이 있을 수 있습니다. 취약한 드라이버를 오용하면 커널 권한으로 동작할 수 있습니다. 적용 중인 Microsoft 취약 드라이버 차단 목록 또는 App Control 정책을 확인하고 실제 로드 결과를 대조하세요. 적용 가능한 Defender 공격 표면 감소(ASR) 규칙은 앱이 악용되는 취약 서명 드라이버를 디스크에 쓰는 동작을 막을 수 있고, 로드 정책은 이미 있는 드라이버의 로드를 차단할 수 있습니다. Windows 릴리스, 패치 수준과 실제 적용 정책을 확인해야 보호 범위를 판단할 수 있습니다.
4. **증거를 확보해 대응 범위를 정합니다.** 승인되지 않은 로드가 여러 자료에서 확인되면 증거를 보존하고 격리와 공급자가 지원하는 복구를 조율합니다. 드라이버를 조사하거나 교체할 때 저장 장치, 네트워크, 보안 제품의 의존성을 확인하세요. 변경 후 서비스 상태와 승인된 환경에서 공급자 권고 대조군에 대한 차단 결과를 확인합니다.

## 승인된 호스트에서 읽기 전용으로 확인하기

두 이벤트 로그와 로컬 CIM을 읽을 수 있는 권한으로 Windows PowerShell에서 실행합니다. 조사에 맞게 시간 범위를 변경하세요. 드라이버나 정책을 변경하지 않는 조회이며, 채널 없음·접근 오류와 정상 조회에서 결과가 없는 경우를 구분합니다. 40건 제한은 초동 표본용이므로 전체 증거 보존을 대신할 수 없습니다.

```powershell
$since = (Get-Date).AddHours(-4)
Get-WinEvent -FilterHashtable @{
  LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 6; StartTime = $since
} -MaxEvents 40 | ForEach-Object { $_.ToXml() }

Get-WinEvent -FilterHashtable @{
  LogName = 'Microsoft-Windows-CodeIntegrity/Operational'; Id = 3076,3077,3089; StartTime = $since
} -MaxEvents 40 | ForEach-Object { $_.ToXml() }

Get-CimInstance -ClassName Win32_SystemDriver |
  Select-Object Name, PathName, StartMode, Started, State
```

## 오프라인 실습 · 가상 증거 여덟 가지

[review-driver.py]({{ '/assets/labs/windows-driver-load-evidence/review-driver.py' | relative_url }}){: download="review-driver.py"}를 학습 디렉터리에 내려받고 Python 3.8 이상에서 실행합니다. 가상 입력은 이미지와 호스트의 범위를 이미 확인했다고 가정합니다. 드라이버를 시작하거나 조회하지 않으며 시스템 로그를 읽거나 네트워크에 연결하지 않습니다.

```sh
python3 review-driver.py
```

| 사례 | 기대하는 해석 |
|---|---|
| `registration`, `inventory` | 등록된 경로와 조회 시점의 실행 상태를 구분합니다. |
| `audit`, `enforcement`, `load-after-audit` | 가상의 차단 판정, 실제 차단, 감사와 별도로 관측된 로드를 구분합니다. |
| `missing-forwarder` | 관련 전달 경로에 공백이 있으면 관측 범위가 불확실합니다. |
| `different-or-unlinked-attempts`, `purported-same-attempt` | 연결 근거가 없으면 기록을 나눕니다. 한 시도에 로드와 차단이 함께 연결된 듯 보이면 상관관계를 재검토합니다. |

출력 여덟 줄과 종료 코드 0을 확인하세요. 실패 대조군으로 복사본의 `audit` 기대값을 `historical-load-observed`로 바꾸면 실제 결과와 비교한 뒤 0이 아닌 값으로 종료합니다. 시작부터 실패하면 파일명, 실행 디렉터리, Python 버전을 확인하세요. **실행 검증 범위** · 클라우드 Linux의 Python 3.12에서 가상 사례와 실패 대조군을 실행했습니다. Windows 조회 명령과 제품 동작은 공식 문서로 검토했습니다.

## 확인 문제와 완료 기준

1. **3076으로 이벤트 6을 대신할 수 있나요?** 3076은 감사 모드의 정책 판정입니다. 로드가 관측됐는지는 별도의 이벤트 6 등으로 확인합니다.
2. **3089를 코드 무결성 판정에 어떻게 연결하나요?** 같은 호스트의 코드 무결성 활동 ID를 일치시키고 시각과 정책 맥락을 확인합니다. 서명이 여러 건 기록될 수 있습니다.
3. **어젯밤 이벤트 6이 있으면 지금도 실행 중인가요?** 현재 상태를 시각과 함께 조회해야 합니다. 과거에 로드됐다는 증거는 별도로 보존합니다.

가상 사례 여덟 개의 결과를 설명하고, 등록·정책 판정·로드 관측·현재 인벤토리의 출처와 시각을 분리해 타임라인을 적으면 실습을 완료한 것입니다.

## 공식 참고자료

**2026-12-08**에 검토했습니다. Sysinternals 문서의 독립 설치형 Sysmon은 v15.22(2026년 9월) 기준입니다. 설치형 또는 내장형 Sysmon의 실제 스키마와 Windows 릴리스에 맞는 App Control 문서를 확인하세요.

- [Microsoft Sysinternals · Sysmon과 이벤트 6](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-6-driver-loaded)
- [Microsoft Learn · App Control 이벤트 ID와 서명 연결](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/operations/event-id-explanations)
- [Microsoft Learn · 권장 드라이버 차단 규칙과 ASR 범위](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules)
- [Microsoft Learn · Win32_SystemDriver](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-systemdriver)
- [Microsoft Learn · Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent)
