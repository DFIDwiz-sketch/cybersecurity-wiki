---
title: "Windows 이름 있는 파이프 조사 · Sysmon 17과 18 읽기"
description: "파이프 생성, 연결, 프로세스 신원과 SMB 접근 단서를 구분하고 가상 사례 일곱 건으로 로그 대조를 실습합니다."
category: dfir
tags: [Windows, Windows Security, Sysmon, Event Logs, ProcessGuid, SMB, Blue Team, DFIR]
level: Beginner
updated: "2026-12-04"
translation_url: /wiki/windows-named-pipe-evidence/
---

**학습 목표.** Windows의 이름 있는 파이프 이벤트를 보고 무엇이 관측됐는지 설명합니다. 연결 상대 후보를 찾고 실제 상대 프로세스나 원격 출발지를 확인하려면 어떤 증거가 더 필요한지 판단합니다. 이벤트 로그가 처음이라면 [Sysmon 수집 범위와 ProcessGuid]({{ '/ko/wiki/sysmon-investigation/' | relative_url }})부터 살펴보세요.

## 1. 이름을 정하고 연결하기까지

**이름 있는 파이프(named pipe)**는 서로 다른 프로세스가 데이터를 주고받을 수 있는 Windows 통신 통로입니다. 여는 방식에 따라 한 방향 또는 양방향으로 통신합니다. **서버**는 파이프 인스턴스를 만들고 **클라이언트**는 그중 하나에 연결합니다. 같은 프로그램도 통신 상대에 따라 두 역할을 모두 수행할 수 있습니다. **인스턴스**마다 별도의 핸들과 버퍼가 있지만 이름은 여럿이 공유할 수 있습니다. 한 인스턴스에서 연결을 끊은 뒤 다른 클라이언트가 연결할 수도 있습니다.

로컬 응용 프로그램은 `\\.\pipe\ExamplePrint.Status`와 같은 경로를 사용할 수 있습니다. 점은 자신의 컴퓨터를 뜻합니다. 그 자리에 원격 서버 이름이 들어가면 Windows가 SMB를 통해 파이프 통신을 전달할 수 있습니다. 파이프 이름은 대소문자를 구분하지 않습니다. 로그에 Win32 경로의 접두사가 생략된 이름이 기록될 수 있으니, 원래 문자열을 보관하고 형식을 확인한 뒤 정규화하세요.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/windows-named-pipe-evidence-ko.svg' | relative_url }}" alt="서버가 파이프 인스턴스를 만들고 클라이언트가 연결합니다. Sysmon은 생성과 연결을 기록하고 분석가는 호스트, 시각, 프로세스 문맥을 비교해 생성 후보를 찾습니다.">
  <figcaption>생성과 연결은 별개의 관측입니다. 이름으로 관련 기록을 모을 수 있고 여러 인스턴스가 그 이름을 공유할 수 있습니다.</figcaption>
</figure>

## 2. 이벤트마다 무엇을 기록하는지 구분하기

| 출처 | 관측 내용 | 보관할 항목 |
| --- | --- | --- |
| Sysmon 17 · Pipe Created | Sysmon이 관측한 파이프 생성 | 원본 컴퓨터, UTC, 레코드 ID, PipeName, Image, ProcessGuid |
| Sysmon 18 · Pipe Connected | 파이프 양쪽 사이에 연결이 만들어짐 | 17과 같은 항목. 한 프로세스의 신원이 기록되며 상대 프로세스 식별자는 따로 제공되지 않음 |
| Sysmon 1 / 5 · 프로세스 생성 / 종료 | 프로세스의 시작 또는 종료 관측 | ProcessGuid, 원본 컴퓨터, UTC. 연결 전에 종료된 프로세스는 그 시점에 동작 중인 서버 후보에서 제외 가능 |
| 보안 로그 5145 · 상세 파일 공유 감사 | SMB 서버가 공유 객체에 대한 요청 권한을 확인한 기록 | 가능한 경우 ShareName, RelativeTargetName, IpAddress, 권한 검사 결과, SubjectLogonId |

동일한 실행을 찾을 때는 **ProcessGuid**와 원본 호스트를 함께 사용합니다. PID는 프로세스가 끝난 뒤 재사용될 수 있습니다. 제품이 필드명을 다르게 변환했다면 원본 XML과 대조하세요. Microsoft의 17/18 이벤트 스키마에는 각 행에 `ProcessGuid`가 하나씩 있으며 인스턴스 식별자와 상대 주소는 없습니다. 함께 볼 만한 17과 18의 GUID가 서로 다른 것은 정상적인 경우에도 가능합니다. 이름이 같은 레코드가 하나만 남아 있어도 그 레코드는 후보입니다.

## 3. 정상 로컬 통신 예시

워크스테이션 `ws-01`에서 승인된 인쇄 상태 서비스 `PrintStatus.exe`와 화면 알림 도우미 `Notify.exe`가 동작한다고 가정합시다. 도우미는 로컬 파이프에 연결해 작업 상태를 묻습니다. 가상 데이터에서 08:00 UTC의 Sysmon 17에 `\ExamplePrint.Status`와 서비스 프로세스 GUID가 기록됩니다. 같은 부팅 중 08:01의 Sysmon 18에는 같은 호스트와 파이프 이름, 도우미의 GUID가 나옵니다. 각 GUID를 Sysmon 1에서 찾아 프로그램 경로와 시작 문맥을 확인할 수 있습니다.

호스트, 시각과 이름을 대조하면 인쇄 서비스는 연결 상대 후보가 됩니다. 이 예시에서는 응용 프로그램 소유자의 별도 기록으로 알림 도우미가 로컬 클라이언트였음을 확인합니다. Sysmon 두 줄만으로는 인스턴스, 오간 데이터와 상태 조회의 결과가 남아 있지 않습니다. 이름과 GUID가 같은 생성 이벤트가 둘이라면 그 값만으로 어느 인스턴스였는지 가를 수 없습니다.

**원격 연결이 의심되는 경우.** 대상 Windows의 빌드와 감사 정책이 해당 접근을 기록한다면, 서버의 보안 로그 5145에서 IPC$ 공유, 관련 상대 경로와 출발지 주소를 확인합니다. `SubjectLogonId`를 같은 호스트와 부팅 구간의 로그온 증거와 대조하고, SMB 또는 네트워크 자료에서 경로를 확인하세요. [SMB 공유와 파일 감사 증거]({{ '/ko/wiki/smb-file-audit-evidence/' | relative_url }})에서 범위를 비교할 수 있습니다. 권한 검사가 성공했더라도 응용 프로그램이 무엇을 했는지와 원격 클라이언트의 어느 프로세스가 시작했는지는 증거를 더 찾아야 합니다.

## 4. 오용과 정상적인 차이를 함께 고려하기

서비스 도우미, 인쇄 도구와 관리 에이전트는 정상적으로 파이프를 사용합니다. 승인되지 않은 프로그램도 프로세스 사이에서 작업을 조율하는 데 로컬 통신을 쓸 수 있습니다. 서비스가 의도한 클라이언트보다 넓게 접근을 허용하면 예상 밖의 호출자가 서비스를 이용할 수 있습니다. 승인된 이름과 비슷한 문자열의 증명력은 낮습니다. 접근 여부는 파이프의 보안 설명자와 요청 권한에 따라 결정됩니다. 예상한 권한이 적용되는지 확인할 때는 승인된 환경에서 정상 클라이언트를 사용합니다.

서비스가 알려진 호스트 그룹부터 탐지 규칙을 적용하세요. 예를 들어 등록된 서비스 파이프를 새로운 실행 파일이 만들거나, 승인 목록 밖의 이미지가 연결 기록에 나타나면 검토 대상으로 표시합니다. 원본 이벤트와 프로세스 문맥을 보관하고 업데이트, 정식 서비스 교체, 승인된 관리 작업과 대조하세요. 서명 주체나 설치 위치가 예상과 다르거나, 승인되지 않은 서비스 변경 또는 원격 출발지가 다른 증거로 확인되면 조사 범위를 넓힙니다. 실행 파일의 서명 정보는 자산 인벤토리나 수집한 파일에서 가져옵니다. Sysmon 17과 18에는 그 정보가 없습니다.

## 5. 블루팀 수집과 조사 순서

1. **센서에서 수집 범위를 확인합니다.** 해당 구간의 Sysmon 버전과 두 이벤트 ID에 적용된 `PipeEvent` 필터를 확인합니다. 1과 5를 사용할 경우 그 이벤트도 수집됐는지 확인합니다. 원본, 전달본, 인덱스 내용을 비교하세요. 18만 남는 이유에는 필터, 보존 기간, 오래 실행된 서버, 전달 누락이 있습니다.
2. **출처와 원본을 보존합니다.** UTC, 원본 장치, 채널·공급자, 레코드 ID, 파이프 이름, 이미지, 프로세스 GUID와 수집된 사용자를 기록합니다. 원본 XML과 빌드, 필터 버전, 확인된 부팅 구간도 보관하세요. 레코드 ID는 해당 로그 안에서 해석하고 이름이나 PID만으로 전역 대조하지 않습니다.
3. **상대 후보를 좁힙니다.** 같은 호스트와 부팅 구간을 기준으로 이름과 사건 순서를 비교합니다. 연결 전에 종료된 사실이 확인된 프로세스는 당시 실행 중인 서버 후보에서 제외할 수 있습니다. 관측이 서비스 시작 후에 시작됐다면 보존된 범위까지 확인하거나 로컬 서비스 기록을 찾습니다. 후보가 여럿이면 그대로 남깁니다.
4. **다른 증거와 대조하고 대응합니다.** 필요한 경우 승인된 응용 프로그램이나 엔드포인트 관측에서 상대를 확인합니다. 원격 접근이 의심되면 서버 측 SMB와 네트워크를 먼저 조사하세요. 서비스 설정과 파이프 접근 제어는 소유자와 함께 검토합니다. 사고 대응 절차에 따라 격리 전에 로그와 프로세스 문맥을 보존합니다.

### 승인된 Windows에서 선택적으로 읽기 전용 확인하기

Sysmon이 동작하고 17/18이 수집되는 호스트에서 Operational 채널을 읽을 권한과 로그 보존이 필요합니다. 승인된 시험 구간에 맞춰 시간을 조정하세요. 다음은 일치하는 최근 이벤트 최대 20건의 원본 XML을 출력합니다.

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    Id = 17, 18
    StartTime = (Get-Date).AddMinutes(-15)
} -MaxEvents 20 | ForEach-Object { $_.ToXml() }
```

채널이 없다면 설치 상태와 채널 이름을 확인합니다. 권한이 없으면 승인된 수집 계정을 사용합니다. 결과가 없다면 활동이 없었다고 결론 내리기 전에 로그 원본과 필터를 확인합니다.

## 6. 오프라인 실습 · 가상 관측 일곱 건 해석하기

본인이 관리하는 디렉터리에 <a download href="{{ '/assets/labs/windows-named-pipe-evidence/pipe-events.csv' | relative_url }}">pipe-events.csv</a>와 <a download href="{{ '/assets/labs/windows-named-pipe-evidence/pipe-candidates.py' | relative_url }}">pipe-candidates.py</a>를 내려받습니다. 두 파일은 같은 디렉터리에 둡니다. CSV는 **가상 로그를 정리한 자료**입니다. 사례 식별자, 프로세스 GUID를 대신하는 짧은 값, 별도로 부여한 부팅 구간을 포함합니다. 부팅 구간은 17/18의 기본 필드가 아닙니다. Python은 파이프를 만들거나 Windows 호스트에 연결하지 않습니다.

```bash
python3 pipe-candidates.py
```

| 사례 | 기대 결과 | 확인할 점 |
| --- | --- | --- |
| `normal` | `candidate` · N17 | 호스트와 부팅 구간이 같고 이름의 대소문자 차이는 무관함 |
| `multiple-instances` | `ambiguous` · M17a 및 M17b | 생성자 GUID는 같지만 생성 기록이 둘이라 인스턴스를 구분할 수 없음 |
| `ended` | `candidate` · E17b | E05에서 앞선 생성자가 연결 전에 종료됐음을 확인 |
| `other-host` | `creation-not-observed` | 같은 이름이 다른 호스트에서만 생성됨 |
| `other-boot` | `creation-not-observed` | 앞선 생성 기록은 이전 부팅에 속함 |
| `connection-only` | `creation-not-observed` | 이 사례에 생성 기록이 없음 |
| `same-timestamp` | `creation-not-observed` | 실습에서는 연결보다 앞선 시각만 허용하므로 동시 기록에는 별도의 순서 증거가 필요함 |

후보는 조사할 단서입니다. 이 자료에는 파이프 닫기나 핸들 전달에 관한 증거가 없습니다. 운영 환경에서 파이프를 닫은 뒤에도 프로세스는 계속 실행될 수 있습니다. 종료 기록이 없으면 프로세스가 해당 시점에도 동작했는지 추가로 확인해야 합니다. 파일을 열 수 없다면 이름과 위치를 확인하세요. 가상 기록의 사본에서 E05 행을 삭제하고 다시 실행하면 `ended`가 `ambiguous`로 바뀌고 E17a와 E17b가 모두 나와야 합니다. 파일을 원래대로 복원하고 처음 결과를 재현하세요.

**검증 범위.** Python 3.12에서 오프라인 실습을 실행했습니다. Windows Sysmon, SMB와 PowerShell의 동작은 Microsoft 문서에서 확인했습니다. 실제 Windows 이벤트를 수집하는 검증은 수행하지 않았습니다.

## 7. 확인 문제와 완료 기준

1. **이름과 GUID가 같은 17이 두 개입니다. 최신 인스턴스에 18을 연결해도 될까요?** 두 후보를 모두 남기세요. GUID는 프로세스를 가리키고 인스턴스 여럿이 한 이름을 쓸 수 있습니다.
2. **기대한 공유 이름과 출발지 주소가 5145에 있습니다. 원격 프로그램이 작업을 끝냈나요?** 해당 서버와 출발지를 연결할 권한 검사 증거가 확보됐습니다. 실행 내용과 성공 여부는 응용 프로그램이나 엔드포인트 기록을 더 봐야 합니다.
3. **SIEM에 18만 있습니다. 다음으로 어디를 확인하나요?** 원본의 보존 범위, 필터, 수집기까지의 연속성, 서비스 시작 시점을 봅니다.

**완료 기준.** 일곱 행을 재현하고 E05가 왜 후보를 바꾸는지 설명합니다. 관측한 연결과 상대 후보, 확인하지 못한 전송 경로나 응용 프로그램 처리 결과를 구별해 조사 메모를 작성하세요.

## 공식 참고자료

검토일 2026-12-04.

- Microsoft Win32 API 문서. 검토일에 제공된 파이프 모델, 인스턴스와 접근 권한 설명. [이름 있는 파이프](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipes) · [인스턴스](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-instances) · [접근 권한](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights)
- Microsoft Sysinternals Sysmon v15.22, 2026년 9월 공개. 검토일에 Microsoft 공개 이벤트 매니페스트도 확인. [이벤트와 필터](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) · [이벤트 매니페스트](https://github.com/microsoft/SysmonCommon/blob/main/manifest.xml)
- Microsoft Windows 보안 감사, 보관된 Windows 10 이벤트 문서와 XML 예시. 운영 빌드에서 필드를 확인해야 합니다. [5145](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5145)
- Microsoft PowerShell 7.6 문서, Windows 이벤트 조회 문법. [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.6)
