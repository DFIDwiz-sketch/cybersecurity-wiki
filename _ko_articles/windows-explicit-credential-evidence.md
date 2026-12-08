---
title: "Windows 이벤트 4648 · 명시적 자격 증명 사용 시도 추적하기"
description: "출발지의 자격 증명 사용 시도, 로컬 NewCredentials 세션, 대상 로그인 결과를 가상 사례 9건으로 구분합니다."
category: dfir
tags: [Windows Security, Windows Event Logs, Authentication, Blue Team, DFIR]
level: Beginner
updated: "2026-12-08"
translation_url: /wiki/windows-explicit-credential-evidence/
---

**학습 순서** · [Windows 보안 로그]({{ '/ko/wiki/windows-logs/' | relative_url }}) → 명시적 자격 증명 증거 → [Windows 특권 로그온 조사]({{ '/ko/wiki/windows-privileged-logon-evidence/' | relative_url }}).

워크스테이션에 보고서 읽기 계정이 포함된 이벤트 4648이 남았습니다. 그 계정이 서버에 로그인했을까요? 실제로 보고서도 읽었을까요? 질문마다 확인할 시스템과 로그가 다릅니다.

## 1. 어느 주체가 어떤 계정을 제시했나요?

**명시적 자격 증명**은 호출자의 기존 로그인 컨텍스트만 사용하지 않고 작업에 별도로 제공한 자격 증명입니다. Windows Security 이벤트 **4648**은 프로세스가 이렇게 자격 증명을 사용해 로그온을 시도했을 때 기록됩니다. 정상적인 예약 작업, 서비스, 승인된 관리 업무에서도 발생합니다. **Audit Logon**의 성공 감사에 속하지만, 이 분류는 대상 서버가 로그인에 성공했다는 뜻이 아닙니다.

계정 항목 두 곳을 따로 읽으세요. **Subject**는 작업을 요청한 쪽의 계정 컨텍스트이고, `SubjectUserName`, `SubjectDomainName`, `SubjectLogonId` 등의 필드에 기록됩니다. **Account Whose Credentials Were Used**는 제시한 계정으로, `TargetUserName`과 `TargetDomainName`을 봅니다. 프로세스 이름과 16진수 `EventData/ProcessId`도 값이 채워져 있으면 활용할 수 있습니다. 이벤트 공급자의 실행을 나타내는 `System/Execution@ProcessID`와 구분하세요. 계정 메타데이터가 있다고 해서 그 시각에 사람이 직접 비밀번호를 입력했다고 판단할 수는 없습니다.

<figure style="margin-left:0;margin-right:0">
  <img src="{{ '/assets/diagrams/windows-explicit-credential-ko.svg' | relative_url }}" alt="출발지 4648은 자격 증명 사용 시도를, 로컬 4624 유형 9는 로컬 세션을 기록합니다. 대상 4624 또는 4625는 개별 로그온 결과를 보여 주며 실제 작업은 애플리케이션 기록으로 확인합니다." width="420" height="370">
  <figcaption>그림 1. 출발지, 대상, 애플리케이션의 증거를 각각 수집합니다. 출발지 기록만 확보했다면 원격 결과는 미확인입니다.</figcaption>
</figure>

| 기록과 위치 | 확인할 수 있는 사실 | 다음 확인 |
| --- | --- | --- |
| 시작 호스트의 4648 | 프로세스가 명시적 자격 증명을 사용해 로그온을 시도했습니다. | 요청 주체, 제시한 계정, 프로세스, 서버 힌트를 읽습니다. |
| 시작 호스트의 4624 유형 9 | 로컬 신원은 유지하고 외부 연결에 다른 자격 증명을 쓰는 NewCredentials 세션이 생성됐습니다. | 서비스 호스트에서 후속 이벤트를 찾습니다. 로컬 세션만으로 원격 검증 여부를 알 수 없습니다. |
| 대상 호스트의 4624 | 해당 호스트에 성공한 로그온 세션이 생겼습니다. 유형 3은 네트워크 로그온입니다. | 계정, 출발지, 서비스와 시각을 맞춥니다. 이 장의 직접 연결 예시는 유형 3을 사용하지만 다른 접근 방식은 유형이 다를 수 있습니다. |
| 실패가 기록된 시스템의 4625 | 로그온 실패가 기록됐습니다. | 상태·하위 상태, 계정과 출발지를 확인합니다. 요청이 도달하지 않았거나 감사가 빠졌다면 예상 위치에 기록이 없을 수 있습니다. |

## 2. 정상적인 보고서 요청 따라가기

가상 실습 환경에서 `ops-ws.example`의 `LAB\analyst`가 승인된 보고서 도구를 실행합니다. 10:00:00 UTC의 워크스테이션 4648에는 제시한 계정 `LAB\report-reader`와 대상 힌트 `report-srv.example`이 보입니다. 엔드포인트 프로세스 기록은 실행 파일과 PID가 보고서 도구의 것임을 뒷받침합니다. 10:00:04에 서버는 제시한 계정과 워크스테이션의 알려진 주소로 4624 유형 3을 기록합니다. 애플리케이션 감사 로그에는 요청 ID와 함께 보고서 읽기 완료가 남습니다.

원본 이벤트를 보존하고, 자산 목록의 대상 이름과 출발지 IP 할당, 시계 상태를 대조하세요. `TargetServerName`은 `localhost`이거나 정보가 불완전할 수 있습니다. 프록시나 주소 변환을 거치면 기록된 상대가 달라질 수 있습니다. `SubjectLogonId`는 같은 호스트와 부팅의 로컬 기록을 연결합니다. 16진수와 10진수 PID 표현을 맞춘 뒤 프로세스 수명을 대조해 PID 재사용과 구분하세요. 관련 필드와 인증 경로가 맞고 0이 아닌 로그온 GUID가 공통으로 관측되면 연결을 뒷받침할 수 있습니다. 전부 0인 값은 연결 키로 쓰지 않습니다.

## 3. 수집·탐지·대응

시작 호스트와 관련 대상 호스트를 함께 관측하세요. 이벤트가 발생할 수 있는 시스템에서 고급 감사 정책 **Logon/Logoff → Audit Logon**의 성공 감사(4648·4624)와 실패 감사(4625)를 확인합니다. 실제 적용 정책, Security 채널 읽기 권한, 이벤트 공급자, 보존과 전달 범위도 점검하세요. 아래 명령은 Windows의 PowerShell에서 Security 로그를 읽을 권한이 있을 때 식별한 호스트별로 실행하는 읽기 전용 예시입니다. 조사 시간에 맞게 바꾸세요. 200건 제한은 초동 확인용이므로 정식 수집에서는 범위를 넓히고 원본 XML을 보존합니다.

```powershell
$since = (Get-Date).AddMinutes(-30)
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4648, 4624, 4625
    StartTime = $since
} -MaxEvents 200
```

시작 호스트, 프로세스, 제시한 계정과 대상 역할로 기준선을 만듭니다. 평소와 다른 프로세스가 명시적 자격 증명을 쓰거나 승인 범위 밖 호스트에서 계정이 사용되면 노출이나 오용을 조사합니다. 변경 기록, 예약 작업과 엔드포인트의 상위 프로세스를 대조하고, 실제 접근으로 분류하기 전에 대상의 후속 동작을 확인하세요. 오용을 뒷받침하는 증거가 있다면 로그와 프로세스 증거를 보존하고, 영향을 받은 세션을 좁힌 뒤 담당자와 자격 증명 교체 및 차단을 조율합니다. 대상의 수집 범위가 충분하지 않으면 원격 결과를 미확인으로 남깁니다.

## 4. 오프라인 조사 실습

[windows-explicit-credential-lab.py 다운로드]({{ '/assets/labs/windows-explicit-credential-lab.py' | relative_url }}){: download="windows-explicit-credential-lab.py"}. 본인 작업 공간에서 Python 3.9 이상을 사용하세요. 정규화한 가상 기록만 읽으며 실제 자격 증명, Windows 호스트나 네트워크가 필요 없습니다.

```bash
python3 windows-explicit-credential-lab.py
```

마지막 줄은 `PASS 9/9 synthetic Windows logon cases`입니다. 대상의 성공·실패 후보를 찾는 02·03번과 로컬 유형 9만 있는 04번을 비교하세요. 07번에는 가능성 있는 결과가 두 개 있고, 06번은 상대 주소가 없어 추측하지 않습니다. 실습은 알려진 직접 연결과 상대 주소, 유형 3, 5초 범위를 가정합니다. 실제 조사에서는 시계 오차, 프록시, 반복 요청, 누락 필드를 고려해야 합니다. 파일을 실행할 수 없으면 이름, 폴더, Python 버전을 먼저 확인하세요. 자료 수정 후 결과가 다르면 호스트, 시간, 계정, 상대 주소를 하나씩 대조합니다.

**검증 범위.** Python 3.12.16에서 가상 사례 9건을 실행했습니다. 이벤트 필드, 감사 정책, PowerShell 구문은 Microsoft 문서로 확인했습니다. 실제 Windows 로그인이나 PowerShell 조회는 실행하지 않았습니다.

## 5. 확인 문제와 완료 기준

1. **4648 한 건으로 원격 로그인이 성립했다고 할 수 있나요?** 시작 호스트의 시도입니다. 계정과 서비스가 일치하는 대상 기록을 찾아야 합니다.
2. **유형 9에서 원격 자격 증명 검증도 끝났나요?** 로컬 세션이 생성된 것입니다. 서비스 호스트의 결과를 별도로 확인하세요.
3. **가까운 시각에 4624와 4625가 있습니다. 어느 쪽이 해당 요청인가요?** 후보가 여러 개입니다. 요청이나 연결 증거, 사건의 순서를 확인하고 어느 쪽을 연결할지 결정합니다.

사례 9건을 재현하고 요청 주체, 대상 로그인, 애플리케이션 동작을 각각 검증하려면 어떤 필드를 보존해야 하는지 설명하면 완료입니다.

## 공식 참고자료

검토일은 2026-12-08입니다. 이벤트 문서는 Microsoft의 이전 버전 컬렉션에 있는 Windows Security 이벤트 스키마입니다. 현장에서는 실제 호스트의 이벤트 버전과 적용된 정책을 확인하세요. 읽기 전용 예시는 PowerShell 7.5 문서를 참고했습니다.

- [Microsoft · 이벤트 4648 필드](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4648)
- [Microsoft · 이벤트 4624와 로그온 유형](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [Microsoft · 이벤트 4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [Microsoft · Audit Logon](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-logon)
- [Microsoft · Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5)
