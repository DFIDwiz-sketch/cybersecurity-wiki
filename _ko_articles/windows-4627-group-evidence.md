---
title: "Windows 이벤트 4627 · 나뉘어 기록된 로그온 그룹 목록 복원하기"
description: "4624를 같은 로그온의 4627 조각과 연결하고, 그룹 SID가 나타난 맥락과 자원 접근의 증거를 확인합니다."
category: dfir
tags: [Windows, Windows Security, Event Logs, Active Directory, Blue Team, DFIR]
level: Intermediate
updated: "2026-12-16"
translation_url: /wiki/windows-4627-group-evidence/
---

파일 서버에서 네트워크 로그온이 성공했습니다. 수집기에 도착한 그룹 멤버십 이벤트 한 건에 예상한 그룹이 없습니다. 먼저 이 이벤트가 목록 전체를 담고 있는지 확인하세요. 그다음 해당 로그온의 그룹 정보와 이후 자원에 접근한 기록을 대조합니다.

[이전 · Windows 보안 이벤트 조사 입문]({{ '/ko/wiki/windows-logs/' | relative_url }})

## 1. Windows는 로그온할 때 무엇을 기록하나요?

**보안 식별자(SID)**는 사용자나 그룹 같은 보안 주체를 식별합니다. **로그온 세션**은 성공한 로그온에 연결된 로컬 보안 맥락입니다. Windows는 프로세스와 스레드의 보안 맥락을 **액세스 토큰**으로 표현합니다. 토큰 속 그룹 SID에는 접근 검사에 어떻게 쓰일지 정하는 속성이 붙을 수 있습니다. 예를 들어 거부 전용(deny-only) SID는 거부 항목에는 일치할 수 있지만 허용 항목을 통해 접근 권한을 부여하지는 못합니다.

이벤트 **4624**는 대상 컴퓨터에서 성공한 로그온을 기록합니다. 이벤트 **4627**은 해당 로그온의 그룹 SID 정보를 기록합니다. 대화형 로그온은 사용자가 로그인한 컴퓨터에서 수집합니다. SMB 공유 접근처럼 네트워크를 통한 로그온은 자원을 제공한 서버의 기록을 봅니다. Microsoft 문서상 4627은 Windows 10과 Windows Server 2016부터 제공되며, **로그온 감사(Audit Logon)**와 **그룹 멤버십 감사(Audit Group Membership)**에서 모두 성공 감사가 필요합니다. 조사 대상의 실제 Windows 빌드와 사건 시점의 적용 정책을 확인합니다.

| 증거 | 확인할 수 있는 내용 | 별도로 확인할 내용 |
| --- | --- | --- |
| AD 그룹 변경 로그와 승인 기록 | 기록이 남아 있다면 디렉터리의 그룹 멤버십이 언제 변경됐는지 | 자원 호스트에서 생성된 세션의 실제 보안 맥락 |
| 자원 호스트의 4624 | 성공한 로그온이 기록됐는지 | 그 로그온에 해당하는 그룹 SID 목록 |
| 자원 호스트의 4627 | 로그온과 연관된 그룹 SID. 여러 이벤트로 나뉠 수 있습니다. | 목록 전체를 확보했는지, 작업에 사용된 토큰의 그룹 속성 |
| 4672 | 감사가 적용된 경우 새 로그온에 부여된 특수 권한 | 이후 작업이 해당 권한을 실제로 사용했는지 |
| 공유·파일·애플리케이션 감사 | 수집 범위 안에서 관측한 자원 접근 검사나 작업 | 정확한 객체, 결과, 작업 종류와 감사 범위 |

4627의 **Subject**는 로그온을 보고하거나 호출한 맥락을 나타내며 NULL SID(`S-1-0-0`)가 보일 수 있습니다. 실제로 로그인한 계정은 **New Logon**에서 확인합니다. 원본 XML의 `TargetUserSid`와 `TargetLogonId`를 사용해 4624를 찾습니다. 계정 이름을 조회할 수 없어도 SID를 증거로 남기세요. Microsoft의 Entra Kerberos 문서도 4627을 로그온 세션에 연관된 그룹 정보로 설명합니다. 조각을 모두 확보해도 확인 범위는 4627이 기록한 목록까지입니다. Kerberos PAC 원본, 전체 토큰의 속성, 사용 당시의 접근 제어 목록(ACL)은 각각 별도의 증거입니다.

## 2. 가상의 파일 서버 로그온 따라가기

09:15 UTC에 `FILE01.example.test`가 가상 계정 SID 끝자리 `-1108`에 대해 4624 로그온 유형 3을 기록했습니다. Logon ID는 `0x44a`입니다. 같은 호스트와 부팅 구간에서 4627 두 건이 기록됐습니다. 수집기에는 2번 조각이 두 번 도착한 뒤 1번 조각이 들어왔습니다.

| 원본 이벤트 | 대상 Logon ID | 순번 | 확인한 내용 |
| --- | --- | --- | --- |
| 4624 | `0x44a` | — | 유형 3 네트워크 로그온이 기록됐습니다. |
| 4627 | `0X044A` | 2/2 | 가상의 보고서 열람 그룹 SID `-2101`이 보입니다. |
| 중복 전달 | `0X044A` | 2/2 | 같은 원본 이벤트입니다. 전달 이력은 보존하고 순번은 한 번만 셉니다. |
| 4627 | `0x44a` | 1/2 | 나머지 조각이 도착해 보고된 그룹 목록이 완성됩니다. |

16진수 Logon ID는 비교할 때 정규화하고 원래 값도 남깁니다. 원본 컴퓨터, 부팅 구간, 대상 Logon ID, 대상 사용자 SID와 로그온 시각을 함께 맞춥니다. Logon ID는 컴퓨터 내부에서 쓰이며 재시작 후 같은 값이 다시 나올 수 있습니다. 4624 버전 2의 `TargetLinkedLogonId` 값이 있다면 짝이 되는 로그온을 가리킵니다. 연결 관계를 보존하되 각 세션을 별도 기록으로 다룹니다. 4627의 `EventIdx`는 조각 순번이고 `EventCountTotal`은 선언된 전체 조각 수입니다. 1부터 전체 수까지 순번을 확인하세요. 이벤트 레코드 ID는 채널 내 기록을 식별하므로 연속일 필요가 없으며, 연속이라고 해도 목록의 순번을 대신할 수는 없습니다.

<figure>
  <img src="{{ '/assets/diagrams/windows-4627-group-evidence.ko.svg' | relative_url }}" width="550" height="357" alt="자원 호스트의 4624로 시작해 같은 컴퓨터, 부팅 구간, 대상 로그온의 4627 조각을 모읍니다. 모든 순번이 있으면 보고 목록을 완성하고, 빠진 순번이 있으면 부분 목록으로 기록합니다. SID 전체를 대조하고 접근 증거를 별도로 확인합니다.">
  <figcaption>조각이 빠지면 SID의 부재를 판단할 수 있는 범위가 좁아집니다. 출처와 세션을 확인한 조각에서 발견한 SID는 그 관측 자체를 기록할 수 있습니다.</figcaption>
</figure>

순번과 전체 수가 일치하고 모든 조각이 도착하면, 해당 기록 묶음에서 SID가 있었는지 판단할 수 있습니다. 1번만 도착했고 그 안에 대상 SID가 없다면 불완전한 목록에서 관측되지 않았다고 남깁니다. 일부 조각만 있어도 신뢰할 수 있는 조각에서 SID를 확인했다면 관측 사실과 누락을 함께 기록합니다. 같은 순번에서 내용이 다르거나 전체 수가 다르면 원본을 다시 확인하세요. 끝자리 `-2101`로 문자열을 검색하면 `-21010`도 걸릴 수 있으므로 SID 전체를 비교합니다.

## 3. 블루팀 수집·탐지·대응

1. **원본을 확인합니다.** Security EVTX 또는 원본 XML에 공급자, 버전, 원본 컴퓨터, 채널, 레코드 ID와 원본 시각을 보존합니다. 신뢰할 수 있는 시작 이벤트나 단말 기록으로 부팅 구간을 확인합니다. 감사 정책과 보존 기간, 전달 구독 조건과 수집기의 파싱을 확인합니다. 전달된 목록이 불완전하면 자원 호스트의 원본을 확인합니다. 부팅 구간이나 계정이 불명확하면 억지로 연결하지 않습니다.
2. **세션을 맞추고 조각을 검증합니다.** 범위를 좁힌 대상 필드와 시각으로 4624와 4627을 묶습니다. 같은 원본 이벤트는 전달 이력을 보존하면서 중복 집계에서 제외합니다. 전체 수와 고유 순번, 내용이 상충하는 조각, 관측한 SID 전체를 남깁니다. 수집기가 긴 `GroupMembership` 값을 잘라내지 않았는지도 확인합니다. 모든 순번이 있어도 이미 잘린 필드 내용은 복구되지 않습니다.
3. **예상 밖의 SID를 조사합니다.** 민감 그룹이 등장하는 빈도를 자원 호스트, 서비스, 로그온 유형과 계정별 정상 기준과 비교합니다. 중첩 그룹과 로컬 그룹, 승인 기록과 디렉터리 변경 시각을 확인합니다. 이미 생성된 세션에는 이전 시점의 권한 맥락이 남을 수 있습니다. Kerberos 조사에서 그룹 정보의 불일치는 티켓이나 계정 오용을 검토할 근거가 됩니다. 호주 사이버보안센터의 2026년 9월 AD 지침도 이런 불일치를 살피도록 권고합니다. 원인을 판단하기 전에 디렉터리 및 인증 기록, 호스트 활동, 관련 도메인 컨트롤러의 수집 범위를 대조합니다.
4. **영향을 확인하고 조치합니다.** SMB라면 공유 권한과 NTFS 권한을 함께 봅니다. 객체의 시스템 접근 제어 목록(SACL)과 관련 성공 감사 정책이 적용되면, 4663에서 특정 파일 접근 권한이 사용된 기록을 확인할 수 있습니다. 실제 작업과 대상 경로를 읽고 자원 쪽의 로그로 결과를 확인합니다. 정책을 수정하기 전에 서비스 담당자와 증거를 보존하고, 승인된 새 세션으로 개선된 동작을 확인합니다. 침해가 확인되면 기존 사고 격리 절차를 따릅니다.

### Windows 읽기 전용 조회

Security 로그를 읽고 감사 정책을 조회할 권한이 있는 승인된 자원 호스트에서 실행합니다. 예제는 최근 30분을 조회합니다. 조사할 시간대로 바꾸고 조각이 범위의 양쪽에 걸쳐 있을 때는 범위를 넓힙니다. 조회한 이벤트는 조직에서 승인한 증거 내보내기 절차로 보존합니다.

```powershell
auditpol.exe /get /subcategory:*
$filter = @{
    LogName      = 'Security'
    ProviderName = 'Microsoft-Windows-Security-Auditing'
    Id           = 4624, 4627
    StartTime    = (Get-Date).AddMinutes(-30)
}
Get-WinEvent -FilterHashtable $filter | ForEach-Object { $_.ToXml() }
```

두 하위 범주에 성공 감사가 있는지 확인합니다. 운영체제 언어에 따라 범주 이름이 다르게 보일 수 있습니다. 현재 정책 조회 결과와 사건 시점의 정책 기록을 대조하세요. 결과가 없다면 조사 시간대, 권한, 감사 설정, 보존 기간과 전달 상태를 살펴봅니다. PowerShell 예제는 Microsoft 문서에 근거해 검토했습니다.

## 4. 오프라인 실습 · 가상 이벤트 묶음 11건

자가 소유 시스템 또는 승인된 교육 환경에서 Python 3.10 이상으로 실행하세요. 스크립트는 가상 이벤트 XML을 읽고 별도로 제공된 부팅 구간을 사용합니다. 자료는 로그온의 조사 시간대가 이미 정해졌으며, 각 필드가 온전히 남아 있는 상황을 가정합니다. 실습 결과는 제공된 조각의 범위와 일관성을 보여 줍니다. 가상 자료 실습은 클라우드 환경에서 실행했습니다. 실제 Windows의 감사와 접근 검사는 공식 자료로 검토했습니다.

<a href="{{ '/assets/labs/windows-4627-group-evidence.py' | relative_url }}" download>Python 실습 파일 다운로드</a>

```sh
python3 windows-4627-group-evidence.py
```

`11/11 cases passed`가 예상 결과입니다. `hole-with-other-host`와 `sid-in-incomplete-list`를 비교하세요. 둘 다 빠진 순번이 있지만 두 번째에서는 해당 SID가 일부 조각에 있습니다. 내용이 상충하는 두 사례는 정상 결과로 처리하지 않습니다. `lookalike-sid`에서 비슷한 SID는 조회한 SID로 집계되지 않습니다. 부팅 범위를 확인하려면 복사본에서 `boot="boot-B"`를 `boot="boot-A"`로 바꿉니다. 수정된 조각이 목록을 완성하므로 `hole-with-other-boot`만 실패해야 합니다. 변경을 되돌려 다시 실행하세요. 시작할 수 없다면 Python 버전과 파일 이름을 확인합니다. 결과가 다르면 네 가지 식별 기준과 순번, SID 전체를 확인합니다.

## 5. 확인 문제와 완료 기준

- **전달 기록 두 건에 모두 2/2가 있습니다. 목록을 모두 확보했나요?** 고유 순번은 하나입니다. 자원 호스트에서 1번을 찾고 두 건의 전달 출처를 대조합니다.
- **두 서버의 사용자 SID와 Logon ID가 같습니다. 조각을 합쳐도 되나요?** Logon ID는 원본 호스트와 부팅 구간 안에서 해석합니다. 두 서버의 세션을 각각 조사합니다.
- **완전한 목록에 관리자 그룹 SID가 있습니다. 파일을 읽었나요?** 필요한 경우 토큰과 접근 속성을 확인하고, 해당 파일 작업을 자원 쪽 로그로 검증합니다.
- **당시 목록에 없던 그룹이 오늘 AD 목록에 있습니다. 무엇을 확인하나요?** 세션 생성 시점의 그룹 소속과 중첩 관계, 이전 권한 맥락의 사용 여부, 감사 범위, 원본 호스트를 확인합니다.

로그온 범위를 적고, 확보한 조각을 근거로 목록이 완전한지, 일부만 있는지, 내용이 상충하는지 설명합니다. 접근 결과를 확인하는 데 필요한 다음 기록을 한 가지 고르면 완료입니다.

## 공식 참고자료

2026년 12월 16일 검토했습니다. 원본 이벤트 스키마와 유지 관리되는 명령 문서의 발행 시점은 서로 다릅니다.

- Windows 10과 Windows Server 2016 이후의 그룹 목록 스키마와 성공 감사 조건. [4627](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4627) · [4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624) · [그룹 멤버십 감사](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-group-membership)
- Microsoft의 로그 수집과 접근 검사 안내. [Entra Kerberos 문제 해결](https://learn.microsoft.com/en-us/entra/identity/authentication/troubleshoot-microsoft-entra-kerberos#logging) · [SID 속성](https://learn.microsoft.com/en-us/windows/win32/secauthz/sid-attributes-in-an-access-token) · [4663](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4663)
- 조회 명령. [auditpol get](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/auditpol-get) · [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent)
- 2026년 9월 방어 지침 표 11. [ASD·ACSC의 Active Directory 침해 탐지와 완화 가이드](https://www.cyber.gov.au/sites/default/files/2026-11/Detecting%20and%20mitigating%20Active%20Directory%20compromises%20%28September%202026%29.pdf#page=38)

[다음 · AD 보안 그룹 변경 조사]({{ '/ko/wiki/ad-group-membership-evidence/' | relative_url }}) · [관련 · Windows 특권 로그온 조사]({{ '/ko/wiki/windows-privileged-logon-evidence/' | relative_url }}) · [관련 · SMB 파일 감사]({{ '/ko/wiki/smb-file-audit-evidence/' | relative_url }})
