---
title: "Windows 방화벽 규칙 변경 · 로컬 규칙과 그룹 정책 구분하기"
description: "Security 이벤트 4946–4948과 4954를 읽고, 적용 중인 규칙의 출처와 실제 방화벽 판단을 따로 확인합니다."
category: blue-team
tags: [Windows, Windows Firewall, Group Policy, Windows Event Logs, Blue Team, DFIR]
level: Beginner
updated: "2026-12-13"
translation_url: /wiki/windows-firewall-rule-change-evidence/
---

워크스테이션에 Security 이벤트 4947이 남고 그 뒤에 4954가 보입니다. 첫 이벤트에는 방화벽 규칙 이름이, 두 번째에는 그룹 정책이 나옵니다. 무엇이 바뀌었는지, 누가 바꿨는지, 실제로 접속이 가능해졌는지는 각기 다른 증거로 확인해야 합니다.

## 1. 방화벽을 세 가지 관점에서 보기

방화벽 **규칙**에는 방향, 프로토콜, 주소, 포트, 애플리케이션처럼 트래픽과 대조할 조건이 담깁니다. 조건에 맞는 트래픽은 규칙에 따라 허용되거나 차단될 수 있습니다. **프로필**(도메인, 개인, 공용)은 네트워크 상황에 따라 설정이 적용될 범위를 나눕니다. 규칙 하나가 여러 프로필에 적용될 수 있고, 변경 이벤트에 나온 프로필은 그 이벤트가 설명하는 규칙의 적용 범위입니다.

**정책 저장소**는 방화벽 설정의 출처입니다. NetSecurity에서 `PersistentStore`는 해당 컴퓨터의 로컬 영구 저장소입니다. `ActiveStore`는 해당 컴퓨터에 적용되는 여러 저장소를 종합한 현재 방화벽 정책입니다. 로컬 규칙이 저장되더라도 대상 프로필에서 로컬 병합이 제한되면 실제 적용 정책에 반영되지 않을 수 있습니다. Microsoft 문서에 따르면 로컬 그룹 정책에는 별도의 병합 동작이 있으므로, 단말에서 설정한 항목이라도 실제 저장소 출처를 확인해야 합니다.

**WFP 판단**은 Windows Filtering Platform의 필터 계층에서 특정 트래픽에 대해 관측한 별도 기록입니다. 규칙 변경 성공은 설정에 대한 작업을 보여 줍니다. 트래픽 영향은 관련 WFP 기록과 애플리케이션 결과로 확인하세요.

<figure>
  <img src="{{ '/assets/diagrams/windows-firewall-rule-change-ko.svg' | relative_url }}" alt="4946부터 4948까지는 로컬 규칙을 식별하고, 4954는 그룹 정책 적용이나 갱신을 나타냅니다. 정책 출처와 ActiveStore를 대조한 뒤 실제 트래픽 판단을 별도로 확인합니다." width="620" height="354">
  <figcaption>설정 이벤트, 현재 적용 정책, 트래픽 관측을 연결합니다. 기록 시각이 비슷하면 대조할 단서로 사용하세요.</figcaption>
</figure>

## 2. 이벤트 필드부터 확인하기

아래 Security 이벤트의 공급자는 `Microsoft-Windows-Security-Auditing`입니다. Microsoft는 **MPSSVC 규칙 수준 정책 변경 감사(Audit MPSSVC Rule-Level Policy Change)** 하위 범주에서 해당 이벤트를 설명합니다. 승인된 감사 정책으로 해당 호스트의 성공 감사를 수집하고, 로그 전달 설정에서도 이 범주에 해당하는 이벤트가 포함되는지 확인합니다.

| 이벤트 | Microsoft 이벤트 문서의 의미 | 다음에 확보할 증거 |
| --- | --- | --- |
| 4946 | 규칙이 로컬에서 추가됐습니다. 그룹 정책을 통한 추가에는 문서상 이 이벤트가 생성되지 않습니다. | 규칙의 출처, 활성 상태와 일치 조건이 담긴 스냅샷을 확보합니다. |
| 4947 | 규칙이 로컬에서 수정됐습니다. 그룹 정책으로 수정한 경우에는 문서상 생성되지 않습니다. | 변경 전후 상태를 비교합니다. XML은 규칙과 프로필 범위를 식별하며, 바뀐 세부 설정은 추가 증거로 확인해야 합니다. |
| 4948 | 규칙이 로컬에서 삭제됐습니다. 그룹 정책으로 삭제한 경우에는 문서상 생성되지 않습니다. | 이전 스냅샷을 보존하고 같은 트래픽에 적용되는 다른 규칙이 있는지 확인합니다. |
| 4954 | 방화벽 그룹 정책 설정이 적용되거나 그룹 정책이 갱신됐습니다. Microsoft 문서에는 방화벽 설정이 바뀌지 않은 갱신에도 생성될 수 있다고 나옵니다. | 단말 정책 보고서, 실제 GPO 버전과 관련 규칙 스냅샷을 대조합니다. 문서의 이벤트 XML에는 규칙 정보가 없습니다. |
| 5156 또는 5157 | WFP가 연결을 허용하거나 차단했습니다. 별도 하위 범주인 **필터링 플랫폼 연결 감사**를 사용합니다. | 프로세스 식별 정보, 주소·포트·프로토콜, 필터 증거를 연결하고 앱이나 서비스의 결과를 확인합니다. |

4946–4948에서 XML의 이름 있는 필드 `RuleId`, `RuleName`, `ProfileChanged`를 찾습니다. 원본 XML과 함께 공급자, 원본 컴퓨터, UTC 시각, 채널, 이벤트 버전, 레코드 ID를 보존합니다. 호스트와 규칙 식별자를 기준으로 기록을 묶으세요. 표시 이름은 중복되거나 바뀔 수 있습니다. 기록된 ID가 해당 호스트의 규칙 `Name`과 원본 저장소에 어떻게 대응하는지 확인합니다. 문서에 나온 이벤트 XML에는 변경 주체의 계정이나 변경을 실행한 프로세스가 없습니다. `System/Execution`은 이벤트 생성과 관련된 정보이므로 편집자를 식별하는 데 사용할 수 없습니다.

## 3. 정상 변경과 비슷하게 보이는 예외 따라가기

아래는 **가상** 사례이며 시각은 UTC입니다.

1. 10:00에 승인된 설치 과정에서 로컬 텔레메트리 규칙이 추가되고 4946이 기록됩니다. 10:01에 4947이 이어집니다. 전후 스냅샷을 비교해 설치 프로그램이 원격 주소 범위를 줄였음을 확인했습니다. 어느 필드가 바뀌었는지는 4947 본문만으로 알 수 없습니다.
2. 10:02에 같은 표시 이름을 쓰는 다른 ID의 규칙이 생깁니다. 10:03에 기록된 4948은 첫 번째 ID를 가리킵니다. 두 번째 규칙은 여전히 존재하므로 표시 이름으로 묶으면 이력을 잘못 읽게 됩니다.
3. 10:04에 4954가 남습니다. 단말 보고서, GPO 리비전과 규칙 스냅샷에 변화가 없습니다. 이 사례에서 확인할 수 있는 것은 정책 처리가 있었다는 점입니다.
4. 다른 워크스테이션에서는 승인되지 않은 로컬 규칙이 내부 서비스의 접속 범위를 넓힐 수 있습니다. 승인된 설치 프로그램, 관리 에이전트, 수동 변경에서도 비슷한 로컬 이벤트가 나타납니다. 변경 승인 기록, 규칙의 현재 조건과 출처를 확인하고, 사고로 처리하기 전에 호스트가 실제로 어떤 연결을 허용했는지 살펴보세요.

현재 허용 규칙이 해당 트래픽과 일치하더라도 다른 규칙, 프로필 상태, 서비스의 주소·포트 바인딩과 전체 네트워크 경로를 확인해야 합니다. 이후 WFP에서 허용 판단이 나와도 원격 애플리케이션 세션이 완료됐는지는 추가 자료가 필요합니다. [Windows WFP 연결 조사]({{ '/ko/wiki/windows-wfp-connection-evidence/' | relative_url }})에서 트래픽 증거를 확인하는 방법을 이어서 살펴볼 수 있습니다.

## 4. 블루팀의 수집·탐지·대응

승인된 Windows 단말에서 Security 로그 읽기, 컴퓨터 그룹 정책 결과 조회, NetSecurity 사용 권한이 있는 계정을 사용합니다. 첫 명령은 대화형 조사에서 최근 두 시간의 기록을 조회하는 예시입니다. 증거를 내보낼 때는 사고의 시작·종료 범위를 지정하고, 시간을 정규화하기 전에 원본 UTC 시각을 보존하세요.

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    ProviderName = 'Microsoft-Windows-Security-Auditing'
    Id = 4946,4947,4948,4954
    StartTime = (Get-Date).AddHours(-2)
}
```

아래 명령의 방화벽 조회에는 NetSecurity 모듈이 필요합니다. 가능하면 복구 작업 전에 두 저장소를 조회하고 수집 시각을 기록하세요. 대상 규칙을 찾으면 연결된 포트, 주소, 애플리케이션과 서비스 필터도 확인합니다. 포트는 연결된 포트 필터에서 조회하므로 이름 목록만으로 노출 범위를 확인하기 어렵습니다.

```powershell
Get-NetFirewallRule -PolicyStore PersistentStore
Get-NetFirewallRule -PolicyStore ActiveStore -TracePolicyStore
gpresult /scope computer /r
```

규칙 객체에서 `Name`, `DisplayName`, `PolicyStoreSource`, `PolicyStoreSourceType`, `Enabled`, `Direction`, `Action`, `Profile`을 확인합니다. 이 스냅샷은 수집 시점의 상태입니다. 과거 상태는 버전이 기록된 GPO, 설정 백업이나 이전 스냅샷에서 찾습니다. [그룹 정책 적용 조사]({{ '/ko/wiki/gpo-application-evidence/' | relative_url }})에서 적용 대상 GPO 리비전과 단말 결과를 대조하세요. 설치 기록이나 단말 관측 데이터에는 변경 프로세스와 사용자 정보가 남을 수 있습니다. 비슷한 시각에 프로세스가 실행됐거나 로그온이 있었다면 변경과 연결할 추가 자료가 필요합니다.

예상 밖의 로컬 규칙 추가·수정·삭제는 영향받은 호스트, 실제 정책 출처, 민감한 서비스의 적용 범위로 나누어 살펴봅니다. 변경 전후의 조건과 실제 프로필을 비교해 보호가 약해졌는지 확인하세요. 4954만 보이면 정책 처리의 맥락을 살피고 실제 설정 차이가 있는지 확인합니다. 이벤트가 보이지 않는다면 단말의 유효 감사 정책, 원본 보존 범위, 전달 구독을 따로 확인합니다. 승인된 복구 전에 원본 XML과 스냅샷을 보존하고, 복구 뒤에는 새 유효 정책과 통제된 접속 확인에서 나온 WFP·앱 증거를 대조합니다.

## 5. 승인된 오프라인 실습

<a href="{{ '/assets/labs/windows-firewall-rule-change-lab.py' | relative_url }}" download>Python 실습 파일</a>과 <a href="{{ '/assets/labs/windows-firewall-rule-change-fixture.xml' | relative_url }}" download>가상 XML 실습 자료</a>를 같은 폴더에 저장하고 Python 3.11 이상에서 실행하세요. 제공한 자료는 XML 네임스페이스가 지정된 이벤트를 간단한 상위 요소로 감싼 실습용 형식입니다. 실습은 이 파일을 읽으며 Windows 단말에 연결하지 않습니다.

```sh
python3 windows-firewall-rule-change-lab.py
```

| 가상 입력 | 기대 결과 |
| --- | --- |
| 같은 호스트의 첫 번째 ID, 순서가 섞인 이벤트 | 표시된 이력은 `added -> modified -> deleted`입니다. |
| 같은 호스트에 표시 이름이 같은 다른 ID | 별도의 `added` 이력이 나옵니다. |
| 첫 번째 ID를 기록한 다른 호스트 | 별도의 `modified` 이력만 나옵니다. 이전 추가 이벤트는 추정하지 않습니다. |
| 이벤트 데이터가 비어 있는 4954 두 건 | 정책 처리 신호 두 건이며 규칙 변경 내용은 미확인입니다. |
| 다른 공급자·채널에서 같은 번호 4947 | 제외 기록 한 건이 나옵니다. |

마지막 줄에 `PASS`가 표시됩니다. 실패하면 파일 이름, XML 네임스페이스 URI, 이벤트 공급자와 채널을 확인하세요. 추가 비교 실습은 두 파일을 별도 폴더에 복사하고 XML 복사본에서 한 규칙의 `RuleId`를 지운 뒤 같은 파일 이름으로 실행합니다. 표시 이름으로 연결하지 않고 해당 호스트와 이벤트 ID를 보여 주며 실패해야 합니다. Python 3.12로 정상 실행과 ID 누락 대조를 검증했습니다. Windows 명령과 이벤트 동작은 Microsoft 문서로 검토했습니다.

## 6. 확인 문제와 완료 기준

- **4947이 있으면 애플리케이션의 인바운드 포트가 열린 건가요?** 규칙 수정이 기록된 것입니다. 전후 스냅샷과 관련 필터를 비교한 뒤 실제 프로필과 트래픽 판단을 확인합니다.
- **4954 두 건이면 GPO가 두 번 바뀐 건가요?** 정책 처리 신호가 두 번 기록됐습니다. GPO 버전과 단말 기록을 대조해 실제 설정 차이를 찾습니다.
- **규칙을 바꾼 사람이나 프로그램은 어떻게 확인하나요?** 호스트, 규칙 ID, 시각과 출처를 보존해 승인 기록, 설치 로그, 단말 관측 기록과 대조합니다. 해당 작업과 연결되는 증거가 나올 때까지 주체는 미확인으로 남깁니다.

실습의 규칙 이력 세 개를 재현하고, 감사 로그로 확인한 사실, 유효 정책 스냅샷이 보여 주는 상태, 트래픽 증거가 뒷받침하는 결과를 각각 설명할 수 있으면 완료입니다.

## 공식 참고자료

검토일은 2026-12-13입니다. 개별 이벤트 스키마는 2021년에 갱신된 Microsoft Windows 10 참조 문서입니다. 현재 수집에는 Windows 방화벽과 NetSecurity 문서를 참고하고, 지원하는 Windows 빌드에서 이벤트 생성과 전달을 확인하세요.

- Microsoft Learn [MPSSVC 규칙 수준 정책 변경 감사](https://learn.microsoft.com/windows/security/threat-protection/auditing/audit-mpssvc-rule-level-policy-change), [4946](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4946), [4947](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4947), [4948](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4948), [4954](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4954).
- Microsoft Learn [Windows 방화벽 규칙과 정책 병합](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/rules), [Get-NetFirewallRule](https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallrule?view=windowsserver2025-ps), [Get-NetFirewallPortFilter](https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallportfilter?view=windowsserver2025-ps), [gpresult](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/gpresult).
- Microsoft Learn [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-5.1)와 [필터링 플랫폼 연결 감사](https://learn.microsoft.com/windows/security/threat-protection/auditing/audit-filtering-platform-connection).
