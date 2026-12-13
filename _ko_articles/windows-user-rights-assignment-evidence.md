---
title: "Windows 사용자 권한 할당 · 이벤트 4704와 4705 읽기"
description: "할당 정책, 로그온 토큰의 권한 상태, 실제 권한 사용을 Windows 감사 기록과 가상 XML 실습으로 구분합니다."
category: blue-team
tags: [Windows Security, User Rights Assignment, Group Policy, Audit Logs, Blue Team, DFIR]
level: Beginner
updated: "2026-12-14"
translation_url: /wiki/windows-user-rights-assignment-evidence/
---

Windows 서버에서 `SeBackupPrivilege`가 할당된 기록을 발견했습니다. 이 계정은 이미 다른 그룹을 통해 권한을 갖고 있었을까요? 새 토큰에 권한이 들어왔나요? 실제 자원 접근에 사용했나요? 세 질문에 답하려면 서로 다른 증거가 필요합니다.

먼저 [Windows 보안 이벤트 조사 입문]({{ '/ko/wiki/windows-logs/' | relative_url }})을 참고하세요. 정책 출처는 [그룹 정책 적용 증거]({{ '/ko/wiki/gpo-application-evidence/' | relative_url }})에서, 기존 토큰의 변경은 [Windows 토큰 권한 조정]({{ '/ko/wiki/windows-token-adjustment-evidence/' | relative_url }})에서 이어서 확인할 수 있습니다.

## 1. 할당 정책, 토큰, 실제 동작 구분하기

Windows **사용자 권한 할당**에는 특정 시스템 작업을 위한 권한(privilege)과 로그인 방법을 제한하는 로그온 권한(logon right)이 들어 있습니다. **SID**는 Windows 계정이나 그룹을 식별합니다. 정책은 둘 중 어느 쪽에도 권한을 할당할 수 있습니다. **액세스 토큰**에는 해당 보안 컨텍스트의 계정 SID, 그룹 SID, 권한 목록이 담깁니다. 응용 프로그램의 프로세스나 스레드가 권한 또는 접근 검사를 받는 동작을 요청할 때 토큰이 사용됩니다.

백업 그룹에 권한을 주면 먼저 정책이 바뀝니다. 이후에 만들어지는 보안 컨텍스트에는 그룹 소속과 로그온 방식도 영향을 줍니다. 토큰에 들어 있는 권한이 아직 활성화되지 않았을 수도 있습니다. 토큰을 조사할 때는 어느 프로세스와 세션의 것인지 확인하세요. 같은 이름의 계정을 사용하더라도 서비스의 토큰은 조사자 터미널의 토큰과 다를 수 있습니다.

| 증거 | 기록하는 내용 | 다음 확인 |
| --- | --- | --- |
| Audit Authorization Policy Change 성공 감사의 Security `4704`·`4705` | `TargetSid`에 대한 할당 또는 제거입니다. 원본 `PrivilegeList`에는 여러 이름이 들어갈 수 있습니다. | 호스트와 시각, 행위 주체와 대상, 실제 적용 정책을 확인합니다. |
| Audit Authentication Policy Change의 Security `4717`·`4718` | 시스템 접근 권한의 부여 또는 제거입니다. 어떤 로그온 권한이 바뀌었는지 실제 정책과 대조합니다. | 해당 로그인 방법을 확인합니다. Microsoft의 4704·4705 정의에는 로그온 권한이 포함되지 않습니다. |
| 해당 성공 감사를 설정했을 때 Security `4624`·`4672` | 로그온 성공과 새 로그온에 부여된 일부 민감한 권한을 기록합니다. | 같은 호스트·부팅 구간에서 SID와 로그온 ID를 맞춥니다. 4672는 일부 권한만 기록합니다. |
| `whoami /priv` 또는 수집한 Security `4703` | 호출자의 현재 권한 목록 또는 토큰 권한 조정을 보여 줍니다. | 정책과 비교하기 전에 어떤 프로세스와 컨텍스트를 관측했는지 확인합니다. |
| 해당 권한 사용 감사를 적용한 Security `4673`·`4674` | 특권 서비스 호출 또는 특권 객체에 대한 작업 시도를 기록합니다. | 동작 범위와 결과를 응용·객체 감사 기록과 대조합니다. 이 이벤트로 접근한 파일 전체를 알 수는 없습니다. |

<figure>
  <img src="{{ '/assets/diagrams/windows-user-rights-assignment-evidence-ko.svg' | relative_url }}" alt="감사 이벤트는 대상 SID에 대한 권한 할당 또는 제거를 기록합니다. 별도의 로그온·토큰 증거로 보안 컨텍스트를 확인하고, 자원에 대한 동작과 결과는 이후의 증거로 판단합니다." width="640" height="396">
  <figcaption>정책 할당, 보안 컨텍스트, 실제 동작은 각각 관측해야 할 단계입니다.</figcaption>
</figure>

## 2. 정상적인 할당과 제거 따라가기

다음 이름과 시각, SID는 가상입니다. 09:00 UTC에 `fs-lab`에서 승인된 정책 갱신이 진행된 뒤 Security 4704가 기록됩니다. `TargetSid=S-1-5-21-100-200-300-1200`, `PrivilegeList=SeBackupPrivilege`입니다. 대상 SID는 지정된 백업 그룹입니다. Subject는 해당 호스트에서 변경을 실행한 컨텍스트입니다. SYSTEM이면 자동 정책 적용일 수 있습니다. 사람이 정책을 편집했는지 확인하려면 GPO 버전과 관리 변경 이력, 관련 감사 증거를 대조하세요.

09:05 UTC에 승인된 서비스 재시작으로 서비스 계정에 새 로그온이 생깁니다. 해당 워크로드의 토큰을 별도로 확인한 결과 백업 그룹과 권한이 포함돼 있습니다. 12:00 UTC에는 그룹에 대한 할당 제거가 4705로 기록됩니다. 이후 병합 정책을 내보내 해당 권한 항목에서 이 SID가 빠진 것을 확인했습니다. Microsoft는 `SeBackupPrivilege` 할당 변경이 다음 로그온에서 적용된다고 설명합니다. 새 컨텍스트와 이미 실행 중이던 컨텍스트를 따로 점검하고, 다른 그룹을 통한 할당 가능성도 살피세요.

| 관측 | 판단할 수 있는 범위 |
| --- | --- |
| 호스트의 4704와 디렉터리의 GPO 편집 이력 | GPO 편집은 의도한 값을 보여 줍니다. 어느 버전이 호스트에 적용됐는지 확인하고 실제 권한 설정과 대조합니다. |
| 4705 뒤에도 이전 프로세스에 권한이 보임 | 정책의 직접 할당 한 건이 제거됐습니다. 토큰이 생성된 시점과 다른 유효한 할당 경로를 확인합니다. |
| 그룹 구성원이 바뀌었지만 4704가 없음 | 이미 그룹에 할당된 권한은 정책 항목을 바꾸지 않고도 그룹 소속을 통해 이후 토큰에 영향을 줄 수 있습니다. |
| 4704와 예상하지 않은 자원 접근 경보 | 행위 주체, 권한을 받은 대상, 호스트, 컨텍스트, 실제 동작을 대조합니다. 할당 기록만으로 권한 사용을 입증할 수 없습니다. |

4704·4705 원본 XML의 `SubjectUserSid`는 동작을 수행한 컨텍스트, `SubjectLogonId`는 그 컨텍스트의 로그온 ID, `TargetSid`는 정책 변경의 대상, `PrivilegeList`는 권한 이름입니다. 행위 주체를 4624의 대상 로그온 ID와 연결할 때는 같은 호스트와 부팅 구간으로 제한하세요. 권한을 받은 SID는 따로 보존하고 이름으로 변환되지 않아도 원본 값을 남깁니다.

## 3. 블루팀 수집·탐지·대응

1. **원본 감사 범위를 확인합니다.** 이벤트를 기록할 호스트에서 Authorization Policy Change 성공 감사가 실제로 적용됐는지 확인합니다. 호스트 식별자, 부팅 구간, Security 채널 수집 범위, 전달 지연, 원본 XML을 보존하세요. 수집기가 `PrivilegeList`의 여러 값을 보존하고 Subject와 Target을 분리하는지도 확인합니다.
2. **호스트에 적용된 정책을 확인합니다.** 정상 기준선, 로컬 할당, 적용된 GPO와 버전을 비교합니다. 지원되는 Windows에서 `secedit /export`에 `/mergedpolicy`와 `/areas user_rights`를 사용하면 로컬·도메인 사용자 권한 설정을 내보낼 수 있습니다. 출력 파일을 쓰므로 승인된 위치를 사용하세요. 이 출력은 현시점의 정책 스냅샷입니다. 과거 설정이나 이미 생성된 프로세스 토큰을 확인하려면 각각의 증거가 필요합니다.
3. **예상 밖의 변경을 조사합니다.** 낯선 SID에 대한 미승인 할당, 민감한 서버의 변경, 기준선 이탈을 먼저 확인하세요. 일부 작업에서 백업 권한이 접근 범위를 넓힐 수 있으므로 워크로드 목적과 실제 활동을 대조합니다. 승인된 백업 작업이나 정책 갱신, 그룹 소속 변경도 가능한 설명입니다. 변경 이력을 보존하고, 오용이 의심되면 프로세스와 자원 접근 기록으로 확인합니다.
4. **복구를 올바른 컨텍스트에서 검증합니다.** 승인된 복구 조치 전에 감사 기록과 정책을 보존하세요. 실제 적용 상태와 다른 그룹을 통한 권한, 필요한 경우 새 워크로드 토큰을 확인합니다. 이미 실행 중인 컨텍스트는 별도로 평가합니다. 확인한 항목과 처음으로 복구를 확인한 시각을 기록합니다.

다음 Windows PowerShell 예시는 두 시간 동안의 로컬 Security 이벤트를 읽어 원본 XML을 반환합니다. Security 채널 읽기 권한과 해당 감사 설정이 필요합니다. 증거 수집 시 조사 기간에 맞춰 범위를 지정하세요. 함께 제시한 명령은 호출자 자신의 현재 컨텍스트에 속한 권한만 표시합니다.

~~~powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4704, 4705
    StartTime = (Get-Date).AddHours(-2)
} | ForEach-Object { $_.ToXml() }

whoami /priv
~~~

## 4. 오프라인 방어 검증 실습

[Python 실습 파일]({{ '/assets/downloads/windows-user-rights-assignment-lab.py' | relative_url }})을 내려받아 본인이 관리하는 디렉터리에서 Python 3.10 이상으로 실행합니다. 가상 Windows XML을 읽고 행위 주체와 대상 SID를 나눠 정책·토큰 증거를 분류합니다. Windows 설치는 필요 없으며 정책이나 계정을 변경하지 않습니다.

~~~sh
python3 windows-user-rights-assignment-lab.py
~~~

마지막 줄은 `10/10 cases passed`입니다. 여러 권한의 동시 할당, 제거, 다른 권한, 대상 SID 누락, 행위 주체와 대상 혼동, 다른 호스트, 별도 감사의 로그온 권한, 새 로그온 권한 기록, 실행 중 토큰 조정, 다른 공급자에 대한 사례를 포함합니다. 수정한 자료가 실패하면 XML 네임스페이스와 공급자, 호스트, 정확한 필드 이름을 확인하고 `PrivilegeList`의 각 항목을 잘라내지 않은 값으로 대조하세요. 실습에는 가상 호스트와 조사 대상이 명시돼 있습니다. 그룹 상속, GPO 우선순위나 실제 토큰을 평가하지 않습니다.

**검증 범위.** Python은 가상 XML에서 실행했습니다. Windows 명령과 이벤트 동작은 Microsoft 공식 문서로 확인했습니다. 실제 환경에서 정책 변경, Windows 감사 조회, 워크로드 토큰 검사는 실행하지 않았습니다.

## 5. 확인 문제와 완료 기준

1. **어느 SID에 권한이 할당됐나요?** `TargetSid`를 확인합니다. Subject SID는 작업을 수행한 컨텍스트입니다.
2. **로그온 권한이 바뀌었는데 4704가 없습니다. 어디를 봐야 하나요?** Authentication Policy Change 감사와 적용 정책을 확인합니다. 4704의 정의에는 로그온 권한이 들어가지 않습니다.
3. **4705가 나온 뒤 조사를 끝내도 될까요?** 해당 호스트의 실제 정책, 다른 그룹을 통한 권한 경로, 관련 새 토큰과 계속 남아 있는 토큰을 확인합니다. 이전 작업은 독립된 자원 접근 증거로 조사합니다.
4. **같은 계정인데 서비스와 조사자 터미널의 권한 목록이 왜 다를까요?** 같은 이름의 계정도 각기 다른 로그온과 토큰으로 동작할 수 있습니다. 조사하려는 프로세스의 컨텍스트를 확인해야 합니다.

가상 사례 10개를 재현한 뒤 행위 SID, 대상 SID, 권한 이름, 정책 출처, 독립 증거로 확인한 마지막 동작 단계를 담은 조사 기록을 작성하면 이 장을 마친 것입니다.

## 공식 참고자료

검토일은 2026-12-14입니다. Microsoft는 4704와 4705를 이벤트 버전 0으로 문서화합니다. 실제 감사 범위와 수집 스키마는 배포 환경에서 확인하세요. `secedit`과 `whoami` 명령의 지원 대상에는 Windows Server 2025도 포함됩니다.

- 이벤트 필드와 감사 하위 범주. [이벤트 4704](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4704) · [이벤트 4705](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4705) · [고급 감사 정책 설정](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration)
- 토큰과 이후 로그온. [액세스 토큰](https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens) · [이벤트 4672](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4672) · [파일 및 디렉터리 백업 권한](https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/back-up-files-and-directories)
- 조회 명령. [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5) · [whoami](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/whoami) · [secedit export](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/secedit-export)

다음은 [Windows 토큰 권한 조정]({{ '/ko/wiki/windows-token-adjustment-evidence/' | relative_url }})에서 토큰 안의 권한이 활성화되거나 비활성화되는 상태를 살펴보세요.
