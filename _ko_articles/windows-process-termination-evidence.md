---
title: "Windows 프로세스 종료 조사 · 4689 종료 상태 해석하기"
description: "원본 종료 값을 읽고, 충돌을 뒷받침하는 기록과 실제 업무 처리 결과를 확인합니다."
category: blue-team
tags: [Windows, Windows Event Logs, Sysmon, Blue Team, DFIR]
level: Beginner
updated: "2026-12-09"
translation_url: /wiki/windows-process-termination-evidence/
---

**학습 순서** · [Windows 프로세스 생성 조사]({{ '/ko/wiki/windows-process-creation-evidence/' | relative_url }}) → 종료 상태 → [Windows 서비스 실행 증거]({{ '/ko/wiki/windows-service-runtime-evidence/' | relative_url }}). 기록이 늦거나 빠졌다면 [Windows 로그 공백 조사]({{ '/ko/wiki/windows-log-continuity/' | relative_url }})를 참고하세요.

야간 보고서 프로그램이 `0x0`으로 종료됐지만 수신 시스템은 보고서를 거부했습니다. 나중에 비슷한 프로세스가 `0xc0000005`로 종료됐습니다. 두 값은 프로세스의 종료 상태에 관한 기록입니다. 업무 결과나 충돌 여부, 종료에 관여한 사람이나 프로그램은 다른 증거로 확인해야 합니다.

## 1. 증거별로 답할 수 있는 질문

**프로세스 인스턴스**는 프로그램을 한 번 실행한 단위입니다. **PID**는 컴퓨터에서 실행 중인 프로세스를 식별하는 번호이며 재사용될 수 있습니다. **종료 상태**는 프로세스가 종료될 때 보고되는 값입니다. Windows에서는 프로그램이 반환한 값, 종료 작업에 전달된 값, 처리되지 않은 예외 값 등이 종료 상태가 될 수 있습니다. 프로그램이 자체 코드 규칙을 정할 수도 있습니다. **업무 결과**는 작업에서 실제로 일어난 일입니다. 예를 들어 수신 시스템이 산출물을 받아들였는지가 여기에 해당합니다.

| 출처 | 확인할 수 있는 내용 | 해석할 때 주의할 점 |
| --- | --- | --- |
| 보안 로그 **4689** | 감사된 프로세스 종료입니다. 원본 XML의 `ProcessId`, `ProcessName`, 존재하는 경우 `Status`를 읽습니다. | 성공 감사는 이벤트 분류입니다. 앱의 성공이나 종료 방식까지 알려 주지는 않습니다. |
| 보안 로그 **4688** 또는 Sysmon **1·5** | 수집 범위 안에서 생성·종료 시점을 연결합니다. 같은 단말의 Sysmon 1과 5는 `ProcessGuid`로 연결할 수 있습니다. | 문서화된 Sysmon 5 필드는 수명 연결에 도움이 됩니다. 종료 값은 4689 또는 적절한 앱·감독 프로그램 기록에서 확인합니다. |
| Application 로그의 **Application Error 1000** | 충돌 기록에서 오류 프로세스 ID와 시작 시각, 앱 경로, 예외 코드, 보고서 ID를 찾을 수 있습니다. | 같은 실행인지 대조하세요. 오류 모듈은 문제가 드러난 위치일 수 있으며 근본 원인과 일치하지 않을 수 있습니다. |
| 앱 또는 수신 시스템 결과 | 기대한 산출물을 만들고 전달했는지 판단합니다. | 스케줄러나 래퍼가 다른 프로세스나 단계의 결과를 요약했을 수 있습니다. 보고 범위를 확인합니다. |

4689에서 종료된 프로세스의 PID는 `EventData/ProcessId`를 읽습니다. `System/Execution/@ProcessID`는 이벤트를 게시한 쪽의 실행 정보입니다. 공급자, 채널, 이벤트 버전, 원본 UTC 시각, 발생 컴퓨터와 레코드 ID를 보존하세요. 4689의 `Subject*`는 계정·로그온 맥락을 제공하며 Microsoft 문서는 요청 계정으로 설명합니다. 이 필드만으로 사람의 의도나 강제 종료를 시작한 실행 파일을 알아낼 수는 없습니다.

<figure style="margin-left:0;margin-right:0">
  <img src="{{ '/assets/diagrams/windows-process-termination-ko.svg' | relative_url }}" alt="먼저 같은 프로세스 실행인지 확인합니다. 종료 감사에서 종료 값을, Application 로그에서 충돌 근거를, 수신 기록에서 업무 결과를 확인해 결론을 내립니다." width="440" height="340">
  <figcaption>그림 1. 프로세스 종료, 충돌 근거, 업무 결과를 구분해 판단합니다.</figcaption>
</figure>

## 2. 정상 실행과 실패 비교하기

가상의 `ExportWorker.exe`가 01:00 UTC에 `lab.example`에서 `report-17` 작업을 시작합니다. 생성 기록에는 PID `0x1174`가 남고, 같은 컴퓨터·부팅·실행 파일·수명에 해당하는 4689에는 `Status=0x0`이 기록됩니다. 수신 시스템은 같은 실행 ID의 산출물을 받았다고 기록합니다. 수신 기록이 있어야 업무 결과를 확인할 수 있습니다. 수신 시스템이 산출물을 거부했다면 프로세스 종료 값과 수신 거부 기록은 모두 맞을 수 있습니다.

다른 가상 실행의 4689에는 `0xc0000005`가 남습니다. 예외 문맥에서 이 비트 패턴은 접근 위반의 NTSTATUS 값입니다. 다른 구성 요소도 같은 정수를 종료 값으로 보고할 수 있습니다. 같은 프로세스 수명, 오류 발생 경로와 예외 값이 일치하는 Application Error 1000이 있으면 충돌 판단을 뒷받침합니다. 시각만 가까운 다른 실행의 1000은 근거가 되지 않습니다. WER 보고서 ID가 있다면 관련 기록을 묶을 때 사용하세요.

같은 32비트가 `0xc0000005`, 부호 없는 10진수 `3221225477`, 부호 있는 10진수 `-1073741819`로 표시될 수 있습니다. 원본 문자열을 보존하고 문서화된 필드 형식과 비트 수를 확인해서 변환하세요. 값이 없으면 미확인으로 남깁니다. 실행 중 `GetExitCodeProcess`를 조회해 받은 `STILL_ACTIVE`(259)는 API의 표시 규칙입니다. 실제 종료 이벤트가 있는데 같은 숫자만 보고 아직 실행 중이라고 판단할 수 없습니다.

## 3. 블루팀 수집·탐지·대응

1. **수집 범위를 확인합니다.** 승인된 Windows 호스트에서 4689를 얻으려면 **프로세스 종료 감사 / 성공**이 실제 적용되고 보안 로그가 보존돼 있어야 합니다. 4688까지 연결하려면 **프로세스 생성 감사 / 성공**도 확인합니다. Sysmon은 배포 상태, 적용 필터, Operational 채널 수집을 확인합니다. Application Error와 WER의 수집 범위는 별도로 확인하세요. 로컬에만 기록이 있으면 전달, 보존, 파서 적용 여부를 점검합니다.
2. **실행 수명을 연결합니다.** 원래 발생 컴퓨터와 부팅 구간을 기준으로 삼습니다. 4688의 `NewProcessId`와 4689의 `ProcessId`를 맞추고 실행 파일과 사건 순서를 확인합니다. 뒤에 같은 PID가 재사용됐는지 살핍니다. Sysmon 내부에서는 GUID를 사용하고 보안 로그에 연결할 때는 원래 컴퓨터, 실행 수명, 이미지 경로를 대조합니다. 불확실한 연결은 잠정으로 남깁니다.
3. **가설을 검증합니다.** 보안 에이전트 프로세스가 연달아 종료되면 관측 범위가 줄어들 수 있습니다. 유지보수, 서비스 복구, 업데이트 오류에서도 비슷한 기록이 나옵니다. 실행 파일·장치 역할·서비스 또는 작업 기준으로 평소 패턴을 잡고 승인된 업그레이드, 서비스 상태와 복구 이벤트, 에이전트 상태 신호, 충돌 기록을 대조하세요. 서비스가 예상과 달리 복구되지 않으면 단말과 중앙 기록을 보존하고 독립적인 관측 수단을 확인한 뒤 복구를 조율합니다. 종료 값만으로 누가 왜 중지했는지 알 수 없습니다.

아래는 로컬 보안 로그를 읽을 권한이 있는 Windows에서 최근 구간의 원본 이벤트 XML을 읽는 예입니다. EVTX 내보내기와는 다릅니다. 실제 사고에서는 조사 시간 범위와 승인된 증거 보존 절차를 사용하세요.

```powershell
$filter = @{
    LogName = 'Security'
    ProviderName = 'Microsoft-Windows-Security-Auditing'
    Id = 4689
    StartTime = (Get-Date).AddMinutes(-15)
}
Get-WinEvent -FilterHashtable $filter -MaxEvents 50 |
    ForEach-Object { $_.ToXml() }
```

권한 오류, 조회 결과 0건, `Status`가 빠진 이벤트는 의미가 다릅니다. 실제 조회 결과와 적용된 감사 정책을 적어 두세요. 현재의 대조 시험으로 과거 수집 범위를 입증할 수는 없습니다.

## 4. 승인 범위 내 오프라인 실습

[windows-process-termination-lab.py 다운로드]({{ '/assets/labs/windows-process-termination-lab.py' | relative_url }}){: download="windows-process-termination-lab.py"} 후 본인 작업 공간에서 Python 3.8 이상으로 실행합니다.

```bash
python3 windows-process-termination-lab.py
```

XML은 가상 자료입니다. 충돌 대조 표시는 조사자가 이미 같은 실행임을 확인했다고 가정합니다. 사례 01과 02는 종료 값이 같고 수신 결과가 다릅니다. 04와 05는 충돌을 뒷받침하는 증거가 있는지만 다릅니다. 32비트 값 변환 확인 후 `PASS 7/7 synthetic termination cases`가 나옵니다. 실패 판별을 확인하려면 복사본에서 사례 02의 기대 수신 결과를 `rejected`에서 `accepted`로 바꿔 보세요. 사례 02에서 실패해야 합니다. 편집한 자료를 읽지 못하면 공급자, 채널, XML 네임스페이스, 필드 이름을 확인하세요. 스크립트는 EVTX를 읽거나 예외처럼 보이는 값만으로 충돌을 판단하지 않습니다.

**검증 범위.** Python 3.12.16에서 가상 사례 7건과 실패 대조군을 실행했습니다. Windows 이벤트 구조와 PowerShell 조회는 Microsoft 문서에서 확인했습니다. 실제 Windows 감사, Sysmon 수집, WER 생성은 실행하지 않았습니다.

## 5. 확인 문제와 해설

1. **성공 감사라면 보고서가 받아들여졌나요?** 종료가 감사됐다는 뜻입니다. 작업 기록과 수신 기록을 확인합니다.
2. **`0xc0000005`는 충돌이나 공격을 입증하나요?** 접근 위반과 일치할 수 있습니다. 같은 프로세스의 충돌 기록을 찾고 원인은 독립 증거로 판단합니다.
3. **중앙 로그에서 4688은 보이지만 4689가 없습니다. 아직 실행 중일까요?** 그 근거만으로는 미확정입니다. 수집·보존 범위를 확인하고 승인 범위 안에서 현재 상태나 다른 출처도 대조합니다.

일곱 사례를 통과하고, 예제에서 프로세스 식별 정보, 원본 종료 값, 충돌 근거, 업무 결과를 각각 설명할 수 있으면 완료입니다.

## 공식 참고자료

검토일은 2026-12-09입니다. 4689와 감사 정책 문서는 Windows 10 보관 문서입니다. 배포된 빌드에서 실제 적용 정책과 이벤트 필드를 확인하세요. Sysmon 참고 문서는 2026년 9월에 공개됐습니다.

- Microsoft Learn · [보안 이벤트 4689](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4689), [프로세스 종료 감사](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-process-termination)
- Microsoft Learn · [GetExitCodeProcess](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getexitcodeprocess), [애플리케이션 충돌 조사](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-application-service-crashing-behavior), [NTSTATUS 값](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55)
- Microsoft Learn · [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon), [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent)

[Windows 오류 보고(WER) 조사]({{ '/ko/wiki/windows-wer-crash-evidence/' | relative_url }})에서 충돌 이벤트를 보고서와 연결하고 로컬 덤프와 전송 여부를 확인하는 방법을 이어서 학습합니다.
