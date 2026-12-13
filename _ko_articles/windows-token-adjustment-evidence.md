---
title: "Windows 4703 · 토큰 특권 활성화와 비활성화 조사"
description: "특권 할당·활성화·실제 사용을 구분하고 가상 4703 XML을 프로세스 실행 구간과 대조합니다."
category: blue-team
tags: [Windows Security, Windows Event Log, Access Tokens, Blue Team, DFIR]
level: Intermediate
updated: "2026-12-12"
translation_url: /wiki/windows-token-adjustment-evidence/
---

**학습 순서** · [Windows 특권 로그온 증거]({{ '/ko/wiki/windows-privileged-logon-evidence/' | relative_url }}) → 토큰 특권 조정 → [프로세스 생성]({{ '/ko/wiki/windows-process-creation-evidence/' | relative_url }})과 [프로세스 종료]({{ '/ko/wiki/windows-process-termination-evidence/' | relative_url }}).

수집기에 `SeBackupPrivilege`가 활성화됐다는 기록이 들어왔습니다. 누군가 보호된 파일을 복사했을까요? 먼저 누가 어떤 토큰의 상태를 조정했는지 확인하고, 그 뒤 실제 작업과 결과를 보여 주는 기록을 찾습니다.

## 1. 실행 중에 무엇이 바뀌나요?

**액세스 토큰**에는 사용자 SID, 그룹 소속, 특권 등 Windows가 인가 판단에 쓰는 보안 정보가 담깁니다. **특권(privilege)**은 Windows가 적용하는 조건에 따라 특정 종류의 시스템 작업을 할 수 있게 합니다. 토큰에 들어 있는 특권이 평소에는 비활성화돼 있다가 필요할 때 활성화될 수 있습니다. 이때 바뀌는 것은 토큰 상태입니다. 계정에 적용되는 사용자 권한 정책 변경은 별도 작업입니다.

Microsoft의 `AdjustTokenPrivileges` API는 토큰에 없던 특권을 추가할 수 없습니다. 반환값이 0이 아니어도 `ERROR_NOT_ALL_ASSIGNED`가 함께 나올 수 있으며, 요청한 특권이 하나도 조정되지 않았을 수도 있습니다. 감사 로그에서는 기록된 상태 변경을 읽고, API 호출 전체의 결과가 필요하다면 애플리케이션의 반환값과 오류 기록을 확인하세요.

| 질문 | 해당 작업이 발생한 호스트에서 확보할 증거 | 확인할 수 있는 사실 |
| --- | --- | --- |
| 사용자 권한 정책에서 권한을 부여하거나 제거했나요? | 해당 Authorization Policy Change 감사가 남긴 Security 4704 또는 4705 | 사용자 권한 정책 변경 |
| 새 로그온에 민감한 특권이 부여됐나요? | Audit Special Logon 성공 감사가 켜진 범위의 Security 4672 | 해당 로그온 세션에 나열된 특권 할당 |
| 토큰의 특권이 활성화되거나 비활성화됐나요? | 적용된 감사 정책과 수집을 확인한 뒤 원본 호스트의 Security 4703 성공 이벤트 | 대상 토큰 맥락의 상태 변경 |
| 특권이 필요한 작업을 시도했나요? | 해당 Privilege Use 감사 설정에서 4673 또는 4674와 결과 확인 | 감사 대상인 시스템 서비스 호출이나 특권 객체 작업 시도 |
| 특정 자원을 실제로 읽거나 수정했나요? | 해당 객체 감사나 엔드포인트·서비스 로그. 적용 정책, 필요한 경우 SACL, 결과 필드 확인 | 그 자원을 관측한 기록에 남은 사실 |

## 2. 정상 기록에서 필드 읽기

승인된 백업 프로그램이 일정에 맞춰 실행됐다고 가정합니다. 배포 기록에는 호스트와 서비스 계정이 있습니다. Security 4703에는 `SeBackupPrivilege`를 활성화한 기록과 나중에 비활성화한 기록이 남습니다. 작업 로그는 백업 성공을 보고하고 예정된 저장소에 결과물이 도착합니다. 실제 작업을 뒷받침하는 건 이 워크로드 기록이며, 4703의 두 이벤트는 토큰 상태가 바뀐 시점을 보여 줍니다.

<figure>
  <img src="{{ '/assets/diagrams/windows-token-adjustment-ko.svg' | relative_url }}" width="344" height="326" alt="사용자 권한 정책과 로그온 기록으로 배경을 파악합니다. 4703에서 요청 주체, 대상 맥락, 프로세스와 특권 상태 변경을 읽습니다. 실제 작업은 별도의 작업·자원 기록으로 확인합니다.">
  <figcaption>사용자 권한 정책, 토큰 조정, 실제 작업은 서로 다른 기록으로 확인합니다. <a href="{{ '/assets/diagrams/windows-token-adjustment-ko.svg' | relative_url }}">원본 크기로 그림 열기</a>.</figcaption>
</figure>

| 4703 XML 필드 | 읽는 방법 |
| --- | --- |
| `System/Computer`, 공급자, 채널, 버전, 레코드 ID, UTC 시각 | 원본 호스트와 출처, 레코드 범위를 보존합니다. 전달 수집기의 이름 대신 이벤트가 발생한 컴퓨터를 사용합니다 |
| `SubjectUserSid`, `SubjectLogonId` | 조정을 요청한 계정과 로그온 맥락을 확인합니다 |
| `TargetUserSid`, `TargetLogonId` | 토큰 상태가 바뀐 대상 계정을 확인합니다. 둘이 다르면 요청자와 대상을 각각 기록합니다 |
| `EventData/ProcessId`, `ProcessName` | 조정한 프로세스를 식별합니다. `System/Execution` 헤더의 PID는 별도 필드입니다 |
| `EnabledPrivilegeList`, `DisabledPrivilegeList` | 두 목록을 따로 읽습니다. Microsoft의 버전 0 예제에서 `-`는 목록에 항목이 없음을 뜻합니다. 필드 자체가 없으면 원본 확인 전까지 미확인으로 둡니다 |

예를 들어 `ProcessId=0x450`은 십진수 PID 1104입니다. 같은 원본 호스트와 부팅 구간에서 4688의 `NewProcessId`와 대조하세요. 4688을 시작으로 삼고, 확보할 수 있다면 4689 또는 이에 해당하는 EDR 기록으로 종료를 확인합니다. 별도 출처의 프로세스 GUID도 보강 증거가 됩니다. 이벤트 시점에 후보 실행 구간이 겹치거나 이미지 경로가 충돌하면 연결을 확정하지 않습니다.

대상과 요청자가 다르면 실제 서비스나 관리 워크플로를 확인하세요. 계정 필드만으로 토큰을 탈취했거나 가장했다고 단정하기는 어렵습니다. 반대로 요청자와 대상이 같아도 고유한 토큰 인스턴스까지 식별할 수는 없습니다.

## 3. 정책을 바꾸기 전에 수집하고 조사하기

1. **실효 정책과 수집 범위를 확인합니다.** Microsoft의 이전 Windows 10 이벤트 문서는 4703을 **Audit Authorization Policy Change**로 표기하고, 해당 이벤트 스키마의 최소 버전을 Windows 10과 Windows Server 2016으로 안내합니다. 현재 Windows Server 감사 정책 안내는 Server 2016부터 2025까지 **Audit Token Right Adjustment** 항목에서 4703을 설명합니다. 두 문서의 표기 차이만으로 변경된 버전의 경계를 확정하기는 어렵습니다. 대상 빌드에서 적용 가능한 두 항목을 확인하고 승인된 대조 시험으로 실제 생성과 전달을 확인하세요. 성공 감사, 원본 채널, 구독 필터, 보존 기간과 시간 범위를 점검합니다.
2. **식별자를 범위 안에서 대조합니다.** 원본 XML 또는 EVTX를 확보하고, 원본 호스트·부팅·UTC 시각·두 SID와 Logon ID·프로세스 경로·본문 PID를 보존합니다. 4624의 `TargetLogonId`는 비교 목적에 따라 4703의 요청자 또는 대상 세션에 연결합니다. 프로세스 실행 구간을 확인한 뒤 4673, 4674, 파일 활동, 서비스 로그를 대조하세요. PID 표기는 정규화하고 누락을 0으로 채우지 않습니다.
3. **승인된 작업과 달라진 부분을 찾습니다.** 예상 밖의 호출 이미지나 부모 프로세스, 평소와 다른 대상 맥락, 승인 일정 밖의 민감한 특권 조정을 검토합니다. 정상 관리 서비스도 토큰을 반복 조정합니다. Microsoft는 일부 Configuration Manager의 WMI 작업에서 4703이 많이 발생할 수 있다고 설명합니다. 확인된 서비스 신원, 이미지, 호스트 역할, 특권과 일정에 따라 탐지를 조정하고 수집 범위를 검증할 원본은 보존하세요. 익숙한 파일명만 보고 경보를 종결하지 않습니다.
4. **보안 영향을 별도 증거로 확인합니다.** 프로세스에 강한 특권이 있고 다른 접근 조건도 충족되면 민감한 작업을 수행할 수 있습니다. 실제 작업과 대상 객체, 결과를 확인하고 배포·관리자 기록과 비교하세요. 승인된 대응을 하기 전에 관련 원본을 보존합니다. 조정은 보이지만 객체 관측이 없다면 확인한 내용과 수집 공백을 적습니다.

**읽기 전용 점검.** 승인받은 Windows 단말에서 감사 정책과 로컬 Security 채널을 읽을 권한이 있는 세션으로 실행하세요. 실제 조사에서는 시간 범위를 조정합니다. 이 명령으로 현재 정책과 남아 있는 로컬 기록을 볼 수 있습니다. 과거에 적용된 정책을 판단하려면 당시 증거가 필요합니다.

```powershell
auditpol /get /category:* /r
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'; Id = 4703
    StartTime = (Get-Date).AddHours(-1)
} -MaxEvents 20
```

결과가 없으면 중앙 수집기와 원본 로그를 비교하고 성공 감사, 보존 기간, 정확한 호스트와 워크로드 범위를 확인합니다. 권한 부족으로 로그를 읽지 못한 경우와 조건에 맞는 이벤트가 없는 경우를 구분하세요.

## 4. 승인된 오프라인 실습

[Python 실습 파일]({{ '/assets/labs/windows-token-adjustment-lab.py' | relative_url }}){: download="windows-token-adjustment-lab.py" }을 저장하고 소유하거나 사용 승인을 받은 환경에서 Python 3.10 이상으로 실행하세요. 가상 버전 0 XML을 만들어 가상 프로세스 구간과 대조합니다. Windows 로그를 읽거나 토큰을 조정하지 않으며 관리자 권한도 필요 없습니다.

```bash
python3 windows-token-adjustment-lab.py
```

| 사례 | 기대 해석 |
| --- | --- |
| 활성화, 비활성화, 두 방향 조정 | 두 목록을 읽고 헤더와 값이 다른 본문 PID로 연결 |
| 요청자와 대상이 다름, 목록 누락 | 두 맥락을 따로 해석. 원본에 없는 필드는 증거 불완전으로 처리 |
| 다른 호스트, 다른 부팅, 이미 끝난 PID | PID 숫자만 같으면 프로세스 연결을 보류 |
| 이미지 경로 충돌 또는 실행 구간 중첩 | 더 확실한 프로세스 증거가 필요 |

2026-12-12 Python 3.12.16에서 가상 사례 **10건 모두** 기대값과 일치했습니다. 부팅 표식과 프로세스 실행 구간은 실습용 메타데이터입니다. Security 4703 자체가 이 정보를 제공하지는 않습니다. 위 Windows 명령은 공식 문서로 검토했으며 실습 환경에서 Windows 감사를 실행하지 않았습니다. 음성 대조로 첫 사례의 호출만 `fictional_event(pid="0x999")`로 바꾸고 기대값을 그대로 두세요. 해당 사례가 `no-process-evidence`를 내고 종료 상태는 1이 됩니다.

## 5. 확인 문제와 완료 기준

1. **4672에 적힌 특권이 나중에 4703에서 활성화됐습니다. 보호 객체를 읽었나요?** 앞의 두 기록은 로그온의 특권 할당과 토큰 조정을 보여 줍니다. 객체에 대한 작업과 결과는 별도 기록에서 확인합니다.
2. **요청자와 대상이 다릅니다. 토큰 탈취라고 결론 내려도 되나요?** 두 신원을 보존하고 정상 서비스 동작, 부모 프로세스, 후속 자원 활동을 대조합니다.
3. **같은 PID를 쓴 4688이 두 건입니다. 어느 프로세스와 연결하나요?** 원본 호스트와 부팅 범위를 맞추고 조정 시각에 살아 있던 프로세스를 찾습니다. 이미지와 확보 가능한 프로세스 GUID로 보강합니다.
4. **SIEM에는 4703이 없습니다. 무엇이 미확인인가요?** 단말에 적용된 정책, 로컬 보존, 전달 상태와 검색 범위를 확인한 뒤 기록 부재를 해석해야 합니다.

**완료 기준.** 열 가지 결과를 재현하세요. 할당·조정·실제 작업을 구분하고 본문 PID를 골라냅니다. 어느 프로세스가 조정했는지 또는 보호 자원에 실제 접근했는지 판단하려면 각각 어떤 증거가 필요한지 설명하세요.

## 공식 참고자료

2026-12-12 검토. 4703의 이전 XML 예제는 2015년의 버전 0 기록입니다. 최신 Microsoft 감사 정책 안내의 대상은 Windows Server 2016·2019·2022·2025입니다. 대상 빌드에 맞춰 읽고 실효 수집 범위를 확인하세요.

- [Microsoft · 이벤트 4703 스키마](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4703) · [고급 감사 정책 구성](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration) · [auditpol get](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/auditpol-get)
- [Microsoft · AdjustTokenPrivileges](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-adjusttokenprivileges)
- [Microsoft · 이벤트 4672](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4672) · [이벤트 4673](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4673) · [이벤트 4704](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4704)
- [Microsoft · 이벤트 4674](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4674) · [이벤트 4705](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4705)

## 사용자 권한이 할당된 정책 추적하기

[Windows 사용자 권한 할당]({{ '/ko/wiki/windows-user-rights-assignment-evidence/' | relative_url }})에서 4704·4705의 대상 SID와 권한 목록을 읽고, 정책 변경과 토큰·실제 사용 증거를 구분합니다.
