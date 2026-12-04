---
title: "Windows 캐시된 도메인 로그온 · 유형 11 조사하기"
description: "단말 세션, 도메인 인증, 자원 접근을 구분하고 Security 4624 유형 11을 계정 상태 및 단말 기록과 대조합니다."
category: active-directory
tags: [Windows Security, Active Directory, Windows Event Logs, Blue Team, DFIR]
level: Beginner
updated: "2026-12-05"
translation_url: /wiki/windows-cached-domain-logon-evidence/
---

오전에 도메인 계정을 비활성화했는데 오후에 노트북의 성공 로그온 이벤트에서 같은 이름이 보입니다. 퇴직자 접근 차단이 실패했다고 판단하기 전에 단말이 로컬에서 확인한 결과, 도메인 컨트롤러가 기록한 계정 변경, 이후 보호된 자원에서 허용한 요청을 따로 확인해 보세요.

[이전 글 · Windows 보안 로그]({{ '/ko/wiki/windows-logs/' | relative_url }}) · [다음 글 · Active Directory 계정 수명주기 조사]({{ '/ko/wiki/ad-user-account-lifecycle-evidence/' | relative_url }})

## 1. 도메인에 연결되지 않아도 단말을 사용할 수 있는 이유

**도메인 컨트롤러(DC)**는 도메인 사용자 인증을 처리하고 Active Directory 계정에 대한 일부 변경을 기록합니다. **도메인에 가입한 Windows 단말**은 적용 정책과 자격 증명 방식에 따라 이전에 성공한 도메인 로그온 정보를 저장할 수 있습니다. 이후 해당 계정을 인증할 DC에 연결할 수 없을 때, 단말이 저장된 정보로 로그온을 로컬에서 확인합니다. 이동 중이거나 네트워크 연결이 끊겼을 때 업무를 이어 가는 데 필요한 기능입니다. 이 경우 DC의 새 검증 없이 바탕 화면 세션이 만들어질 수 있습니다. 이 로컬 검증 정보는 Kerberos 티켓 캐시, 앱에 저장한 자격 증명, 로컬 SAM 계정과 각각 다른 기능을 합니다.

**대화형 로그온: 캐시할 이전 로그온 수(도메인 컨트롤러를 사용할 수 없는 경우)** 정책은 단말에 저장할 정보의 범위를 정합니다. Microsoft의 Windows 10·11 정책 문서는 0부터 50까지의 값과 클라이언트 유효 기본값 10을 설명합니다. 0은 이 캐시를 사용하지 않는 설정입니다. 조사에서는 실제 단말에 적용된 정책 및 자격 증명 유형을 확인하세요. 값은 저장할 수 있는 사용자 로그온 정보의 용량에 관한 설정이며, 오프라인 로그온 허용 횟수나 유효 기간을 뜻하지 않습니다. 2026년 2월 12일 갱신된 Microsoft의 Windows Client 문제 해결 문서는 새 도메인 로그온이 가장 오래된 항목을 밀어낼 수 있고, System 채널의 LsaSrv 45058이 그 제거를 나타낼 수 있다고 설명합니다. 정책 변경을 검토할 때는 휴대용 단말과 오프라인 사용자에 대한 영향도 함께 살펴보세요.

| Security 4624 로그온 유형 | 기록으로 알 수 있는 것 | 다음에 확인할 근거 |
| --- | --- | --- |
| 2 · Interactive | 이벤트를 남긴 장비에서 대화형 로그온이 이루어졌습니다. | 대상 SID와 도메인을 확인해 로컬 계정과 도메인 계정을 구분하고 인증 경로를 따로 확인합니다. |
| 3 · Network | 이벤트를 남긴 장비로의 네트워크 로그온입니다. | 자원 접근 여부는 해당 서버의 공유·애플리케이션·객체 감사 기록에서 따로 확인합니다. |
| 7 / 13 · Unlock / CachedUnlock | 잠금 해제 관련 유형입니다. | 기존 세션 이력과 적용된 잠금 해제 정책을 확인합니다. 유형 11과 구분합니다. |
| 10 / 12 · RemoteInteractive / CachedRemoteInteractive | 원격 대화형 로그온 맥락입니다. Microsoft는 유형 12를 내부 감사용으로 설명합니다. | RDP 및 터미널 세션 증거를 대조합니다. 이 두 유형을 유형 11로 합치지 않습니다. |
| 11 · CachedInteractive | 저장된 도메인 로그온 정보로 단말 로그온에 성공했습니다. 이 로그온의 자격 증명을 DC에서 검증하지 않았습니다. | 단말과 로컬 세션을 특정하고, 당시 도메인 계정 상태와 이후 자원 접근 여부를 별도로 확인합니다. |

<figure>
  <img src="{{ '/assets/diagrams/windows-cached-domain-logon-evidence-ko.svg' | relative_url }}" width="354" height="282" alt="이전 인증 뒤 단말에 캐시가 남습니다. 이후 단말의 4624 유형 11을 도메인 계정 변경과 자원 서버 기록에 별도로 대조합니다.">
  <figcaption>단말 세션, 도메인 계정 상태, 이후 자원 접근은 서로 다른 기록에서 확인합니다.</figcaption>
</figure>

## 2. 정상 로그온과 조사 사례를 따라가기

**가상 예시.** 월요일에 사용자가 도메인에 연결된 교육용 노트북에 로그인했습니다. 화요일 08:20 UTC에는 DC로 연결할 경로가 없습니다. 노트북이 세션을 만들고 Security 4624에 `LogonType=11`, `TargetUserSid=S-1-5-21-111-222-333-1104`, `TargetLogonId=0x27ac1`을 기록합니다. 사용자는 로컬에서 권한이 있는 자료를 열 수 있습니다. 이 로그온에는 DC의 새 자격 증명 검증이 없습니다. 08:45 UTC에 노트북이 다시 연결되고 파일 서버에 같은 계정의 별도 유형 3 로그온이 보입니다. 어떤 공유나 파일을 실제로 사용했는지는 해당 서버의 활동 로그로 확인하세요.

**별도의 가상 조사 사례.** 승인된 퇴직 처리 요청에 이어 09:07 UTC에 DC가 Security 4725를 기록했습니다. 09:25 UTC에 노트북에서 동일 SID의 `4624/11` 이벤트가 발견됩니다. 기록된 계정 비활성화 이후 단말에서 캐시 로그온이 이루어졌다고 해석할 수 있는 순서입니다. 같은 기록만으로 디렉터리가 새 인증을 받아들였는지, 당시 모든 DC의 상태가 같았는지는 알 수 없습니다. 재활성화 기록, DC의 수집 범위, 복제 문제, 별도 자원 접근도 조사하세요. 중앙에서 암호를 재설정하거나 계정을 비활성화했다는 사실만으로 연결이 끊긴 단말이 이미 변경을 받았다고 볼 수 없습니다.

## 3. 어떤 시스템에서 무엇을 수집하나요?

| 수집 위치와 전제 | 확보할 항목 | 조사에서의 역할 |
| --- | --- | --- |
| 단말 Security · **Audit Logon** 성공 감사가 적용됐고 기록이 보존 또는 전달된 경우 | 4624 원본 XML. 장비, 채널, 공급자, `EventRecordID`, UTC 시각, `LogonType`, `TargetUserSid`, `TargetDomainName`, `TargetLogonId`를 기록합니다. | 로컬 세션과 대상 계정을 식별합니다. 로그온 ID는 같은 장비와 부팅 맥락 안에서만 연결하고, 로그인한 사용자는 새 로그온 항목에서 확인합니다. |
| 단말 System · 기록이 남아 있는 경우 | LsaSrv 45058의 원문 메시지, 장비, 발생 시각, 메시지에 적힌 계정. 당시 적용 정책과 최근 단말 관리·연결 기록도 남깁니다. | 문서에 나온 제거 사례에서는 해당 사용자의 캐시 항목이 밀려났음을 보여 줍니다. 모든 로그인 실패나 현재 캐시 목록을 설명해 주지는 않습니다. |
| DC Security · **Audit User Account Management** 성공 감사와 관련 DC 수집이 적용된 경우 | 4725(비활성화), 4722(활성화). `TargetSid`, 작업 주체, 기록 DC, 시각, 변경 승인 기록을 확인합니다. | 기록된 SID에 대한 관리 작업입니다. 작업을 요청한 주체와 변경된 대상 계정을 구분하고, 누락과 복제 상태를 확인한 뒤 계정 이력을 해석합니다. |
| DC 또는 다른 자격 증명 검증 주체, 자원 서버 · 해당 감사 하위 범주가 적용된 경우 | Kerberos Authentication Service 감사의 DC 4768 또는 Credential Validation 감사의 4776과 각각의 결과 코드. 대상 자원 서버의 로그인·접근 기록도 확보합니다. | 4768은 DC의 TGT 요청과 결과를 보여 줍니다. 4776은 검증 주체의 NTLM 검증 기록으로 목적지 서버를 식별하지 못합니다. 앱이나 파일 서버가 무엇을 허용했는지는 서버에서 확인합니다. |

다음은 승인된 단말에서 Security와 System 채널을 읽을 권한이 있을 때 쓰는 PowerShell 예시입니다. XPath는 이벤트 ID와 이름이 지정된 XML 필드를 함께 비교합니다. 각 명령은 최신 일치 기록을 최대 50건 또는 30건 반환합니다. 사건 조사에서는 명시적인 시간 범위로 내보내고 원본을 보존하세요. 45058은 숫자만 비교하지 말고 공급자가 LsaSrv인지 확인합니다.

```powershell
$query = "*[System[EventID=4624] and EventData[Data[@Name='LogonType']='11']]"
Get-WinEvent -LogName Security -FilterXPath $query -MaxEvents 50 |
    ForEach-Object { $_.ToXml() }

Get-WinEvent -FilterHashtable @{LogName='System'; Id=45058} -MaxEvents 30 |
    Select-Object TimeCreated, MachineName, ProviderName, Id, RecordId, Message
```

검색 결과가 비었다면 일치하는 이벤트가 실제로 없거나, 해당 단말이 수집 대상에서 빠졌거나, 보존 기간·감사 정책·읽기 권한에 문제가 있을 수 있습니다. 원본과 수집기 기록을 대조하세요. DC와 단말의 시각이 근접하면 시계 오차도 확인하고, UTC 시각과 조회 구간, 원본 장비를 기록하세요. 표시 이름이나 서로 다른 장비의 로그온 ID 대신 계정 **SID**로 연결합니다.

## 4. 블루팀의 탐지와 대응

- **정상 상황부터 비교합니다.** 도메인 연결이 없는 곳에서 노트북이 캐시 로그온을 사용하는 일은 정상일 수 있습니다. 지원 작업자나 여러 사용자가 같은 장비에 로그온하면 작은 캐시에서 이전 항목이 밀려날 수 있습니다. 단말 역할, 승인된 원격 근무, VPN·네트워크 기록, 정책을 함께 봅니다.
- **독립적인 증거로 우선순위를 정합니다.** 분실 장비의 유형 11, 민감한 퇴직 처리 중 동일 SID의 4725 이후 유형 11, 특권 계정이 평소 쓰지 않는 단말의 유형 11을 먼저 검토합니다. 장비와 계정 SID를 각각 확인하고, 비활성화 이후 다시 활성화된 기록이나 전달 누락이 있는지 확인합니다.
- **단말과 중앙 자원에서 대응 결과를 따로 확인합니다.** 단말·계정 담당자와 협조해 Security·System 원본과 장비의 마지막 관리 연결 기록을 보존합니다. 필요하면 승인된 단말 격리 또는 회수 절차를 적용하고 실제 적용 여부를 확인하세요. 중앙 자원은 자원 쪽 접근을 별도로 조사하고 필요에 따라 조직의 대응 절차로 차단하거나 권한을 회수합니다. 연결이 끊긴 장비에는 새 관리 조치가 도달하지 않을 수 있으므로 전송 상태와 적용 결과를 각각 추적하세요.
- **로컬 데이터 위험을 줄입니다.** 관리 단말 제어, 디스크 암호화, 공용 시스템에서 최소 권한을 적용합니다. 캐시 요구사항과 오프라인 업무 영향을 시험 단말 그룹에서 검토한 뒤 정책 변경 여부를 결정하세요. 캐시 로그온 경보 하나로 자격 증명 추출을 입증할 수 없습니다.

## 5. 오프라인 실습 · 가상 XML 아홉 건 대조하기

<a href="{{ '/assets/labs/windows-cached-domain-logon-evidence/review-cached-logons.py' | relative_url }}" download>review-cached-logons.py</a>를 내려받아 자신이 관리하는 디렉터리에서 Python 3.9 이상으로 실행하세요. 표준 라이브러리로 필드를 줄인 **가상 XML**을 파싱합니다. 4624 유형 11의 `TargetUserSid`와 DC 계정 변경의 `TargetSid`를 대조하며, 가상 자료에 지정된 DC의 이벤트 중 로그온보다 앞선 것만 사용합니다. 네트워크 접속이나 Windows 캐시 조회, 자격 증명 수집, 정책 변경은 하지 않습니다.

```bash
python3 review-cached-logons.py
```

| 가상 사례 | 기대 결과 |
| --- | --- |
| 관련 변경 없음, 이름만 같은 다른 SID, 더 늦은 비활성화, 확인되지 않은 변경 기록 출처 | 제공된 기록에서 앞선 관련 계정 변경을 찾지 못한 캐시 로그온입니다. |
| 일치하는 SID의 앞선 비활성화 | **관측된 비활성화** 이후 캐시 로그온입니다. |
| 비활성화 후 로그온 전에 활성화 | **관측된 활성화** 이후 캐시 로그온입니다. |
| 이벤트의 대상 SID 누락 | 캐시 로그온은 확인되지만 SID로 연결할 수 없습니다. |
| 유형 13 | 유형 11 조사 범위 밖입니다. |
| 서로 다른 변경이 같은 시각으로 기록됨 | 계정 변경의 순서를 추가 확인합니다. |

`9 checks passed`를 기대합니다. 파일이 열리지 않으면 다운로드한 이름과 현재 디렉터리를 확인하세요. 가상 데이터를 바꾼 뒤 결과가 예상과 다르면 XML 네임스페이스, 대상 SID, 지정된 DC 목록, 로그온보다 앞선 기록인지 차례대로 점검합니다. 아홉 검사는 Python 3.12.16에서 실행했습니다. 실제 Windows 명령, 로그 발생, 도메인 동작은 공개 문서로 검토했으며 실행 검증 범위에는 포함하지 않았습니다. 실무에서는 시간 범위, 출처, 시계 오차와 로그 수집 범위까지 확인합니다.

## 6. 확인 문제와 완료 기준

1. **유형 11이면 노트북이 모든 네트워크와 끊겨 있었나요?** 해당 로그온에서 DC 검증 없이 로컬 검증을 사용했다는 뜻입니다. 다른 네트워크 통신은 별도 관측 자료에서 확인하세요.
2. **비활성화 이벤트의 이름이 같으면 같은 계정인가요?** 대상 SID가 일치하는지, DC와 단말의 출처가 맞는지 확인하세요. 다시 활성화된 기록과 복제·수집 누락도 살펴봅니다.
3. **45058에 적힌 계정이 성공적으로 로그인했다는 뜻인가요?** 문서의 경우에는 그 계정의 캐시 항목을 제거했다는 뜻입니다. 성공 또는 실패한 로그온은 Security와 단말 기록에서 따로 찾습니다.
4. **캐시 로그온 뒤 특정 SMB 파일을 읽을 수 있었나요?** 로컬 로그온만으로는 답할 수 없습니다. 해당 감사가 켜져 있었다면 대상 서버의 세션·공유·파일 접근 기록을 대조하세요.

**완료 기준.** 아홉 분류를 재현합니다. 퇴직 처리 사례를 단말에서 확인한 사실, 도메인에서 관측한 사실, 아직 확인할 자원 접근 질문으로 나눠 세 줄로 정리하세요. 영향 범위를 확정하기 전에 풀어야 할 출처 또는 시각의 불확실성도 하나 적습니다.

## 공식 참고자료

검토일 2026-12-05. 온프레미스 Active Directory의 Windows 도메인 로그온을 대상으로 하며, 이전 버전 문서의 이벤트 구조와 현재 문제 해결 문서를 함께 검토했습니다.

- Microsoft 이벤트 정의와 감사 수집 조건. [4624와 로그온 유형](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624) · [고급 감사 정책](https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration) · [4725](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4725) · [4722](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4722)
- 2026-02-12 갱신된 Windows Client·Server 문제 해결 자료와 Windows 10·11 정책 문서. [LsaSrv 45058](https://learn.microsoft.com/en-us/troubleshoot/windows-client/user-profiles-and-logon/cached-user-logon-fails-lsasrv-event-45058) · [캐시된 도메인 로그온](https://learn.microsoft.com/en-us/troubleshoot/windows-server/user-profiles-and-logon/cached-domain-logon-information) · [로그온 캐시 용량 정책](https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/interactive-logon-number-of-previous-logons-to-cache-in-case-domain-controller-is-not-available)
- DC와 자격 증명 검증 주체의 이벤트. 2025년 1월 보안 업데이트를 적용한 Windows Server 대상의 변경된 4768 구조를 포함합니다. [4768](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4768) · [4776](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4776)
- PowerShell 7.5의 Windows 이벤트 조회 및 XPath 필터. [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5)
