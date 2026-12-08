---
title: "Windows 화면 잠금과 해제 · 이벤트 4800~4803 읽기"
description: "Windows 보안 로그에서 화면 잠금·해제와 화면 보호기를 구분하고, 부팅이나 세션을 넘어 잘못 연결하지 않는 방법을 익힙니다."
category: dfir
tags: [Windows, Windows Security, Event Logs, Blue Team, DFIR]
level: Beginner
updated: "2026-12-09"
translation_url: /wiki/windows-lock-unlock-evidence/
---

워크스테이션에서 화면 보호기 기록이 나온 지 5분 뒤 자산 목록을 갱신하는 작업이 로컬 파일에 접근했습니다. 그때 화면이 잠겨 있었을까요? 화면 보호기 기록 하나만으로는 알 수 없습니다. 이 장에서는 보안 이벤트 4800~4803으로 화면 상태를 추적하고, 실제로 어떤 작업이 수행됐는지 보여 주는 별도 증거와 대조하는 방법을 배웁니다.

**학습 경로** · [Windows 보안 이벤트 조사 입문]({{ '/ko/wiki/windows-logs/' | relative_url }}) → 화면 잠금과 해제 → [RDP 세션 조사]({{ '/ko/wiki/rdp-session-evidence/' | relative_url }}) · [Windows 로그 공백 조사]({{ '/ko/wiki/windows-log-continuity/' | relative_url }})

## 1. 인증과 세션, 화면 상태 구분하기

Windows의 **로그온 세션**은 인증된 신원에 대해 만들어지는 보안 컨텍스트입니다. 로그온 ID는 같은 컴퓨터의 부팅 구간 안에서 식별에 쓰입니다. **세션 ID**는 대화형 작업이 이뤄지는 데스크톱 또는 원격 데스크톱 서비스 세션을 식별합니다. 두 ID의 용도는 다릅니다. 같은 계정에 로그온이나 데스크톱 세션이 여러 개 있을 수 있습니다.

**잠금** 상태에서는 데스크톱에 다시 접근할 때 인증이 필요하지만 세션에서 실행 중인 작업은 계속될 수 있습니다. **화면 보호기**는 시작과 종료를 별도로 기록하는 기능입니다. 정책에 따라 잠금과 함께 동작할 수 있습니다. **잠금 해제**는 데스크톱에 다시 접근할 수 있게 된 상태이고, **로그오프**는 로그온 세션이 종료되는 과정입니다. RDP 연결을 끊으면 클라이언트만 분리되고 재접속할 수 있도록 서버에 세션이 남을 수 있습니다.

| 보안 이벤트 | 의미 | 해석 범위 |
| --- | --- | --- |
| **4800** | 워크스테이션 잠금 | 사용자가 직접 잠갔는지 정책에 의해 잠겼는지는 별도 확인 |
| **4801** | 워크스테이션 잠금 해제 | 실제로 키보드를 조작한 사람, 정확한 인증 방식, 이후 작업은 별도 확인 |
| **4802 / 4803** | 화면 보호기 시작 / 종료 | 화면 보호기 기록만으로 잠겨 있던 구간을 계산할 수 없음 |
| **4624** | 로그온 성공 기록. 유형 2는 대화형, 7은 잠금 해제, 10은 원격 대화형 | 새 데스크톱 로그온으로 집계하기 전에 유형과 범위를 확인 |
| **4647 / 4634** | 계정이 로그오프 시작 / 로그온 세션 종료 | 로그오프를 시작한 시점과 실제 종료를 구분 |
| **4779 / 4778** | Window Station 세션 연결 끊김 / 재연결 | RDP 조사에 쓰지만 다른 상황에서도 발생할 수 있음. 연결 끊김만으로 로그오프를 확정할 수 없음 |

<figure>
  <img src="{{ '/assets/diagrams/windows-lock-unlock-ko.svg' | relative_url }}" width="440" height="360" alt="4800은 데스크톱을 잠금 상태로, 4801은 다시 접근 가능한 상태로 기록합니다. 화면 보호기 기록은 별도로 보고 4634는 로그온 세션 종료를 확인합니다.">
  <figcaption>같은 세션이 유지되는 동안의 잠금과 해제를 연결합니다. 화면 보호기는 별도로 추적하고, 세션이 끝났는지는 종료 증거에서 확인합니다.</figcaption>
</figure>

## 2. 정상 업무 구간 따라가기

가상 사례입니다. 워크스테이션 `desk-a.example`은 재부팅되지 않았고, 테스트 사용자가 이미 대화형으로 로그온해 있었습니다. **02:15 UTC**의 4800에는 `TargetLogonId=0xA41`과 `SessionId=3`이 기록됐습니다. **02:20**의 4801에는 같은 보안 식별자(SID)와 함께 `0x0a41`, `3`이 기록됐습니다. 두 16진수 표기는 같은 값을 뜻합니다. 두 이벤트 사이의 **관측된 잠금 구간은 5분**입니다. 02:18에 파일을 읽은 자산 목록 갱신 작업에는 자체 실행 기록이 있습니다. 잠긴 상태에서도 이런 백그라운드 작업은 진행될 수 있습니다.

4800~4803의 XML에서 `TargetUserSid`, `TargetUserName`, `TargetDomainName`, `TargetLogonId`, `SessionId`가 있으면 보존하세요. 원본 `System.Computer`와 이벤트 생성 시각(UTC)을 사용합니다. 신뢰할 수 있는 원본이나 엔드포인트 기록에서 호스트 신원과 부팅 경계를 확인하세요. 4608이 있으면 보안 감사 초기화 시점에서 시작 단서를 얻을 수 있습니다. 수집이 불완전하면 다른 부팅 이력과도 대조하세요. 수집기 서버 이름을 워크스테이션 이름으로 쓰지 말고, 비교하기 쉽게 16진수를 정규화하더라도 원래 표기를 함께 남겨 둡니다.

| 관측 내용 | 근거가 뒷받침하는 해석 |
| --- | --- |
| 호스트·부팅·SID·로그온 ID·세션 ID가 같은 4800과 4801 | 중간 기록과 시각에 모순이 없다면 두 이벤트 사이를 관측된 잠금 구간으로 볼 수 있음 |
| 잠금 기록 없이 4802와 4803만 있음 | 화면 보호기가 동작한 구간은 확인됨. 실제 적용 정책과 잠금 감사 범위를 별도로 확인 |
| 수집 범위에 4800만 있고 일치하는 4801이 없음 | 해당 범위에서 잠금 해제가 관측되지 않음. 구간을 연장해 해석하기 전에 이후 기록, 로그오프, 재부팅과 수집 상태를 확인 |
| 연결 후보가 여러 개이거나 재부팅 후 ID가 재사용됐거나 범위 정보가 없음 | 개별 관찰을 보존하고 모호함이 해소될 때까지 잠금 시간 계산을 보류 |
| 잠금 구간 중 프로세스 작업이 기록됨 | 프로세스의 신원, 토큰, 세션, 부모 프로세스를 확인. 시각의 일치만으로 사람이 직접 작업했다고 볼 수 없음 |

화면이 어두워졌다는 관찰보다 잠금 이벤트가 정확한 상태 근거입니다. 두 이벤트가 깔끔하게 연결되더라도 알 수 있는 것은 기록된 상태 전환 사이의 시간입니다. 근무 시간이나 실제로 잠금을 푼 사람의 신원까지 판단할 수는 없습니다.

## 3. 수집·탐지·대응하기

1. **원본 장치의 실제 적용 설정을 확인합니다.** 이벤트 4800~4803은 **Audit Other Logon/Logoff Events**에 속합니다. 승인된 정책 절차에 따라 **성공(Success)** 감사가 적용됐는지 확인해야 해당 이벤트를 기대할 수 있습니다. 4624의 Audit Logon과 4634·4647의 Audit Logoff처럼 관련 이벤트에 필요한 감사 설정도 별도로 확인합니다. 정책과 장치 시각, 보존 및 전달 범위를 남기세요. 비활동 제한은 화면이 언제 잠기는지 제어합니다. Microsoft 문서에 따르면 이 정책을 설정한 장치는 화면 보호기가 시작되거나 전원 설정에 따라 디스플레이가 꺼질 때도 잠길 수 있습니다. 4800만으로 계기를 판단하지 말고 관련 설정을 확인하세요. 감사 정책은 그 결과가 기록되는지를 제어합니다.
2. **이벤트 순서를 수집합니다.** 원본 XML 또는 EVTX에서 호스트, 채널, 공급자, 이벤트 레코드 ID와 UTC 시각을 보존합니다. 원본 생성 시각과 수집기 도착 시각은 나눠 기록하세요. 호스트와 부팅 경계를 정한 뒤 계정 SID와 두 ID를 대조합니다. 잠금 시간을 계산하기 전에 이벤트 순서, 시각 변경, 동일 원본의 중복 수집, 로그 공백을 확인하세요. 4801만 보인다면 앞선 4800이 검색 시간 밖에 있거나 누락됐을 수 있습니다.
3. **변경과 의심 활동을 조사합니다.** 데스크톱이 잠겨 있지 않거나 유효한 계정으로 조작됐다면 그 계정이 이미 접근할 수 있는 리소스가 노출될 수 있습니다. 승인된 작업이 없는 시간대에 잠금이 풀렸다면 평소 이용 패턴, 원격 지원 이력, 프로세스 생성과 리소스 접근을 대조하세요. 잠금 정책을 검증할 때는 승인된 시험 장치에서 입력이 없던 구간을 알고 있어야 합니다. 그 구간의 원본 이벤트와 실제 적용된 비활동 설정을 비교하세요. 고의 변경과 설정 실수가 비슷한 결과를 낼 수 있으므로 잠금이나 해제 한 건으로 책임을 단정하지 않습니다.
4. **독립 증거를 바탕으로 대응합니다.** 예상 밖 잠금 해제와 확인된 미승인 작업이 같은 구간에 있다면 워크스테이션과 신원 담당자에게 알리고, 로그가 덮어써지기 전에 보존한 뒤 영향받은 리소스를 조사하세요. 관측 문제는 전달을 바꾸기 전에 원본부터 확인합니다. 수정 후에는 승인된 잠금·해제 시험으로 센서와 수집기 양쪽에서 기록을 확인하세요.

아래는 로컬 Security 로그를 읽을 권한이 있는 승인된 Windows 워크스테이션에서 최근 이벤트 XML을 표시하는 읽기 전용 PowerShell 예시입니다. 관련 이벤트가 생성돼 보존돼 있어야 합니다. 결과가 없거나 권한 오류가 나는 경우 수집이 정상이라는 뜻은 아닙니다. 명령은 Microsoft 공식 문서로 검토했으며 이 장을 작성하면서 실제 Windows에서 실행하지는 않았습니다.

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    ProviderName = 'Microsoft-Windows-Security-Auditing'
    Id = 4800, 4801, 4802, 4803
    StartTime = (Get-Date).AddHours(-2)
} | ForEach-Object { $_.ToXml() }
```

## 4. 가상 XML 실습

직접 소유하거나 명시적으로 승인받은 환경에서 <a href="{{ '/assets/labs/windows-lock-evidence.py' | relative_url }}" download>windows-lock-evidence.py</a>를 다운로드하고 Python 3.8 이상에서 실행하세요. 스크립트는 내장된 가상 XML을 읽습니다. 부팅 식별자는 원본 XML에 있는 값처럼 꾸미지 않고 실습 입력에 따로 제공합니다. 실제 보안 로그를 읽거나 감사 정책과 화면 상태를 변경하지 않습니다.

```bash
python3 --version
python3 windows-lock-evidence.py
```

| 대조 사례 | 기대 결과 |
| --- | --- |
| `same session` | 호스트 이름 대소문자와 16진수 표기가 달라도 **300초** |
| `screen saver only` | 잠금·해제 짝을 만들지 않음 |
| 호스트, 부팅, 로그온, 세션, SID가 다르거나 부팅·세션 정보가 빠짐 | 범위 불일치 또는 정보 부족으로 연결하지 않음 |
| `reversed time` | 계산 전에 이벤트 순서와 타임스탬프 정밀도를 확인하도록 표시 |

클라우드 Python 3.12.16에서 합성 사례 10건이 모두 통과했습니다. Windows의 실제 이벤트 생성과 정책은 공식 문서로 검토했습니다. 파일이 열리지 않으면 작업 경로와 다운로드 이름을 확인하세요. 가상 입력을 바꾼 뒤 검사가 실패하면 부팅 구간을 나타내는 값과 두 ID의 XML 이름을 먼저 확인합니다. 이 실습은 주어진 두 기록을 비교하는 범위이며 부팅 경계를 새로 찾아내거나 전체 세션 타임라인을 만들지는 않습니다.

## 5. 확인 문제와 완료 기준

1. **화면 보호기가 시작과 종료를 기록했지만 4800·4801이 없습니다. 잠겼다고 볼 수 있나요?** 화면 보호기 동작 구간만 확인할 수 있습니다. 잠금 상태의 다른 근거와 실제 적용 정책이 필요합니다.
2. **같은 PC에서 재부팅 전후로 로그온 ID가 같으면 연결해도 되나요?** 부팅 경계에서 비교 범위를 새로 정합니다. ID는 재사용될 수 있습니다.
3. **잠겨 있던 구간에 프로세스가 파일을 만들었다면 잠금 기록이 틀렸나요?** 잠금은 대화형 접근을 제한합니다. 어떤 프로세스와 세션, 신원이 파일을 만들었는지 확인하세요.
4. **4801에 사용자 SID가 있으면 실제로 키보드를 조작한 사람까지 알 수 있나요?** 잠금 해제 이벤트와 계정을 연결할 수 있습니다. 실제 인물 확인은 또 다른 증거가 필요합니다.

예시의 4800·4801을 호스트, 부팅, SID, 두 ID로 연결해 관측 구간을 계산하고 파일 작업을 설명할 별도 증거를 하나 고를 수 있으면 이 장을 마친 것입니다.

## 공식 참고자료

검토일은 2026-12-09입니다. Microsoft의 이전 Windows 이벤트 문서는 XML 예시와 필드 정의가 기준입니다. 2025-05-29에 갱신된 고급 감사 정책 문서는 Windows Server 2016~2025를 다룹니다. 실제 장치의 Windows 버전과 적용 설정을 확인한 뒤 해석하세요.

- 잠금·해제, 화면 보호기 이벤트 XML. [4800](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4800) · [4801](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4801) · [4802](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4802) · [4803](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4803)
- 고급 감사 정책과 로그온 유형. [Microsoft 고급 감사 정책 구성](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration) · [4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- 로그온 ID 범위와 시스템 시작 단서. [4634](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4634) · [4608](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4608)
- 비활동 정책과 읽기 전용 검색 구문. [컴퓨터 비활동 제한](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/interactive-logon-machine-inactivity-limit) · [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent)
