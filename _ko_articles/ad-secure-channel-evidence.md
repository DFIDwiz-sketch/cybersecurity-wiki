---
title: "Active Directory 보안 채널 · Netlogon 신뢰 오류 조사하기"
description: "가상 사례 아홉 건으로 DC 탐색, 장치 신뢰, 컴퓨터 계정 변경을 구분합니다."
category: active-directory
tags: [Active Directory, Netlogon, Domain Controller, Windows Logs, Blue Team, DFIR]
level: Beginner
updated: "2026-12-04"
translation_url: /wiki/ad-secure-channel-evidence/
---

도메인에 가입한 워크스테이션에 신뢰 관계 오류가 표시됩니다. 재가입하기 전에 단말이 어느 도메인 컨트롤러에 접속하려 했는지 찾고, 탐색·네트워크 연결·장치 인증 중 어디서 실패했는지 확인하세요. 이 글은 [컴퓨터 계정과 도메인 가입 증거]({{ '/ko/wiki/ad-computer-domain-join-evidence/' | relative_url }})에서 이어져 가입 이후의 동작을 다룹니다.

## 1. 보안 채널이 확인하는 신뢰

**도메인 멤버**는 도메인에 가입한 컴퓨터입니다. **도메인 컨트롤러(DC)**는 도메인 서비스를 제공합니다. 멤버에는 AD **컴퓨터 계정**이 있으며 계정 이름 끝에 보통 달러 기호가 붙습니다. 멤버와 AD는 컴퓨터 계정의 암호를 유지합니다. Netlogon은 이 암호를 통해 인증된 **보안 채널**을 맺어 도메인 작업을 지원합니다. 장치 인증, 사용자의 로그인, 그 사용자의 앱이나 공유 폴더 접근 권한은 각각 확인해야 합니다.

단말은 AD DNS에 의존하는 도메인 컨트롤러 탐색 절차를 사용합니다. 사이트와 가용성 등에 따라 DC가 선택됩니다. 이어서 DC에 접속해 Netlogon 인증을 시도합니다. 탐색이나 연결에서 실패하면 인증 단계에 도달하지 못할 수 있습니다. AD에 객체가 있거나 과거 가입이 성공했다는 사실은 그 당시의 증거입니다. 현재 보안 채널 시험은 해당 단말과 경로가 시험 시점에 정상인지 확인합니다.

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/ad-secure-channel-ko.svg' | relative_url }}" width="360" height="336" alt="도메인 멤버가 컨트롤러를 찾고 연결해 Netlogon 장치 인증을 시도한 뒤 보안 채널 검사 결과를 기록합니다.">
  <figcaption>그림 1. 오류를 해석할 때는 어느 단말이 어느 DC를 선택했고 어디까지 진행했는지 확인합니다.</figcaption>
</figure>

## 2. Windows에서 확인할 증거

| 관측 | 위치 | 해석과 추가 확인 |
| --- | --- | --- |
| Netlogon 5719 | 영향을 받은 멤버의 System 로그 | 도메인 세션을 수립하지 못한 시도. 이벤트 문구, DC 탐색, 네트워크 준비 상태와 이후 결과를 확인 |
| Netlogon 5722 | 이벤트를 보고한 DC의 System 로그 | 그 DC에서 특정 컴퓨터의 세션 설정에 실패했다는 보고. 계정 상태와 오류, 실제 접근 실패와 정상 계정 관리의 시점을 대조 |
| Security 4742 | 컴퓨터 계정 관리 성공 감사를 수집하는 DC의 Security 로그 | 감사된 컴퓨터 계정 변경. 대상, 변경 주체, 속성을 기록. 암호를 마지막으로 설정한 시각은 변경 시점의 단서 |
| `Test-ComputerSecureChannel` | 승인된 도메인 멤버 장비 | 현재 검사 결과. 시각과 사용한 DC를 기록. Microsoft는 이 명령을 DC 자체에서 실행하면 잘못된 오류가 나올 수 있다고 설명 |

Netlogon 메시지와 보안 감사는 서로 다른 채널에 기록됩니다. 수집기가 한쪽만 구독하면 나머지는 보이지 않을 수 있습니다. 이벤트 ID에서 확인할 수 없는 상태와 상황을 살펴보려면 원본 XML과 표시 메시지를 함께 보존하세요.

## 3. 정상 흐름과 의심 사례

**가상 정상 사례.** 노트북이 네트워크 준비를 마치기 전에 부팅해 5719를 기록합니다. 네트워크가 연결된 뒤 같은 멤버에서 DC-01을 대상으로 한 채널 검사가 성공합니다. 두 시각을 모두 기록하세요. 이후 결과는 검사 시점에 정상임을 보여 주고, 앞선 경고는 부팅 시 네트워크 준비와 관련이 있었을 수 있습니다. Windows 멤버는 설정된 주기에 따라 컴퓨터 계정 암호 변경을 요청합니다. Microsoft가 문서화한 Windows 클라이언트의 기본 주기는 30일입니다. 이런 암호 변경은 정상 관리에도 해당합니다.

**가상 조사 사례.** 닿을 수 있는 여러 DC를 대상으로 같은 워크스테이션의 채널 검사가 반복 실패하고, 한 DC에는 해당 컴퓨터 계정을 예상 밖 시점에 변경한 기록이 남습니다. 변경 주체와 승인 작업을 확인하세요. 오래된 VM 복구, 잘못된 계정 초기화, 중복 장치 신원이나 DC 사이의 상태 차이도 같은 증상을 설명할 수 있습니다. 승인되지 않은 계정 변경은 장치 신뢰를 끊을 수 있으므로 조사 우선순위를 높입니다. 이벤트 하나, 비슷한 시각의 변경, 검사 실패만으로는 의도나 실제 행위자를 단정할 수 없습니다.

## 4. 수집하고 검증하기

1. 문제가 발생한 멤버에서 시작합니다. 호스트, 도메인, 시각, 부팅 범위, DNS 리졸버, 사이트나 VPN 연결과 원본 이벤트를 남기세요. 공급자, 채널, 이벤트 ID, 레코드 번호, 표시 메시지를 보존합니다. 해당 장비에서 DC 탐색 및 필요한 서비스 경로가 동작하는지 확인하세요.
2. 승인된 도메인 **멤버**에서 진단 권한이 있는 Windows PowerShell로 아래 검사를 실행합니다. 예시 이름은 승인된 DC로 바꾸세요. 표준 출력과 오류, 시각을 기록합니다. 아래에서는 채널 검사만 수행합니다.

```powershell
Test-ComputerSecureChannel -Server 'dc01.example.test' -Verbose
```

3. 실제 사용한 DC를 확인합니다. 결과가 다르면 관련 DC에서 같은 멤버와 시간 범위의 System 및 Security 원본 기록을 찾아 비교하세요. 컴퓨터 계정, 시각, 경로를 대조하고 객체 식별자와 변경 출처를 확인할 수 있다면 [AD 복제 증거]({{ '/ko/wiki/ad-replication-change-evidence/' | relative_url }})도 활용합니다. 한 DC에서 성공해도 모든 DC가 같은 상태라고 볼 수는 없습니다.
4. 변경 전에 자료를 보존하고 승인된 컴퓨터 계정 관리, 복구 및 배포 기록을 대조합니다. 연결 문제는 네트워크·AD DNS 담당자에게 전달하세요. 예상 밖의 계정 변경은 근거를 확인할 때까지 잠재 사고로 다룹니다. 승인된 복구 절차 이후 채널 검사와 최초 업무 증상이 각각 해결됐는지 확인하세요.

## 5. 오프라인 실습

승인된 장비에서 Python 3.10 이상을 사용합니다. [ad_secure_channel_lab.py]({{ '/assets/labs/ad_secure_channel_lab.py' | relative_url }})를 내려받아 실행하세요.

```bash
python3 ad_secure_channel_lab.py
```

입력은 미리 정리한 가상 기록입니다. 실습의 ‘접근 가능’은 해당 DC 경로를 확인했다고 가정한 값입니다. 운영 환경에서는 탐색과 실제 서비스 경로를 각각 점검해야 합니다.

| 사례 | 기대 해석 |
| --- | --- |
| 정상 멤버 또는 이전 경고 뒤 성공 | 검사 시점에 채널 정상 |
| DC에 연결할 수 없음 | 탐색과 연결부터 확인 |
| DC에 닿았지만 채널 검사 실패 | 복구 전 계정과 신뢰 증거 확인. 연관 변경이 있으면 함께 조사 |
| DC별 결과가 다르거나 한쪽만 연결 가능 | 각 DC 상태와 경로를 비교 |
| 경고만 있거나 검사 결과 누락 | 채널 상태 판단에 증거 부족 |

Python 3.12.16에서 `9 fictional cases passed`를 확인했습니다. 실행되지 않으면 파일명과 Python 버전을 확인하세요. 기대값과 다르면 예외에 사례 이름과 실제 결과가 표시됩니다. Windows 명령, 이벤트 수집, 여러 DC가 있는 환경의 동작은 Microsoft 문서로 검토했습니다.

## 6. 확인 문제

1. **5719만으로 컴퓨터 암호가 불일치한다고 볼 수 있나요?** 도메인 세션을 맺지 못했다는 관측입니다. 탐색, 연결 시점과 후속 인증을 확인하세요.
2. **한 DC에서는 성공하고 다른 DC에서는 실패했습니다. 종결해도 되나요?** 성공은 한 경로만 설명합니다. 두 컨트롤러의 경로와 계정 상태를 비교하세요.
3. **4742가 있으면 계정 공격을 확인한 건가요?** 감사된 변경을 확인한 것입니다. 변경을 시작한 주체, 승인 작업과 이후 영향을 확인하세요.

**완료 기준.** 가상 사례 아홉 건을 판정합니다. 새로운 조사에서 DC 탐색, 장치 인증 결과, 이후 리소스 접근을 분리하고, 어떤 이벤트나 검사가 결론을 바꿀지 설명하세요.

## 공식 참고자료

2026-12-04 검토. Microsoft의 현재 문제 해결 안내는 지원되는 Windows Server 버전에 적용됩니다. 이전 5722 기술 문서와 Windows 이벤트 참조는 로그의 배경을 설명합니다. 명령은 Windows PowerShell 5.1 참조를 기준으로 했습니다.

- [Microsoft Learn · 보안 채널 문제](https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/secure-channel-problems-detected), [Netlogon 5722의 배경](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/event-id-5722-logged-on-domain-controller).
- [Microsoft Learn · Test-ComputerSecureChannel](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/test-computersecurechannel?view=powershell-5.1), [컴퓨터 계정 암호 변경 주기](https://learn.microsoft.com/en-us/windows/security/threat-protection/security-policy-settings/domain-member-maximum-machine-account-password-age).
- [Microsoft Learn · Security 4742](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4742).
- [Microsoft Learn · DC 탐색용 DNS SRV 레코드 확인](https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/verify-srv-dns-records-have-been-created).
