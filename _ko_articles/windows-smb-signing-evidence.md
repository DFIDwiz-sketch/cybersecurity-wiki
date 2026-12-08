---
title: "Windows SMB 서명 · 실제 연결에서 적용된 보호 확인하기"
description: "SMB 서명 정책, 현재 연결에서 보고한 값, 패킷과 상대 장비 지원 감사 로그를 가상 사례 13개로 구분합니다."
category: network
tags: [SMB, Windows, Network Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-08"
translation_url: /wiki/windows-smb-signing-evidence/
---

**학습 순서** · [SMB 보안 기초]({{ '/ko/wiki/smb-security/' | relative_url }}) → Windows SMB 서명 증거 → [SMB 3 암호화 증거]({{ '/ko/wiki/smb3-encryption-evidence/' | relative_url }}).

## 1. 정책, 연결, 패킷은 서로 다른 질문에 답합니다

**SMB 서명**은 Server Message Block에서 주고받는 메시지의 무결성을 보호합니다. 인증 후 Windows SMB는 세션 키 재료를 이용해 메시지에 키가 필요한 무결성 값을 만듭니다. 상대방은 서명이 필요한 메시지에서 그 값을 검증합니다. **다이얼렉트(dialect)**는 양쪽이 협상한 SMB 프로토콜 버전입니다. 서명 방식은 다이얼렉트와 알고리즘 협상에 따라 달라집니다. SMB 2.02와 2.1은 HMAC-SHA-256, 3.0과 3.0.2는 AES-CMAC을 사용하고, 3.1.1은 서명 알고리즘을 협상할 수 있습니다. 서명만 적용된 평문은 해당 네트워크 구간에서 여전히 읽을 수 있습니다. SMB 3의 인증된 암호화는 암호화된 레코드의 기밀성과 무결성을 함께 보호합니다.

SMB 2.x와 3.x에서 `RequireSecuritySignature`는 해당 장비가 특정 역할로 동작할 때 서명을 요구하는지 나타냅니다. SMB **클라이언트** 설정은 나가는 연결에, SMB **서버** 설정은 들어오는 연결에 적용됩니다. 한 Windows 장비가 두 역할을 맡을 수 있습니다. 두 끝점 중 한쪽만 서명을 요구하더라도 이를 지원하는 연결에는 서명이 적용됩니다. 값이 False라면 해당 장비가 그 역할에서 서명을 요구하지 않는다는 의미입니다. 과거의 `EnableSecuritySignature` 레지스트리 값으로 현대 SMB의 서명 요구 여부를 판단할 수는 없습니다.

<figure>
  <img src="{{ '/assets/diagrams/windows-smb-signing-evidence-ko.svg' | relative_url }}" alt="클라이언트와 서버 역할별 정책을 실제 연결에 대조합니다. 인증 뒤 패킷과 상대 장비의 서명 지원 감사 로그는 같은 호스트와 시각 정보로 확인합니다.">
  <figcaption>패킷의 플래그나 감사 이벤트를 해석하기 전에 역할과 연결 범위를 확인하세요.</figcaption>
</figure>

## 2. 어떤 증거인지 먼저 구분하세요

| 관측 | 무엇을 뒷받침하나요? | 한계 |
|---|---|---|
| 클라이언트 또는 서버의 `RequireSecuritySignature=True` | 확인한 장비가 해당 역할에서 서명을 요구하도록 설정돼 있습니다. | 현재 정책으로 과거 연결의 보호 상태를 증명할 수 없습니다. |
| `Get-SmbConnection`에서 `Signed=True`, `Encrypted=False` | 클라이언트가 이 공유 연결에 서명이 적용됐다고 보고합니다. | 서버·공유·사용자 또는 자격 증명·수집 시각을 대조합니다. |
| `Encrypted=True`, `Signed=False` | 클라이언트가 SMB의 인증된 암호화를 보고합니다. Microsoft 공급자 스키마에 문서화된 조합입니다. | 이 행을 서명과 무결성 보호가 모두 없는 연결로 분류하면 안 됩니다. |
| 복호화가 필요 없는 인증 후 메시지에서 `SMB2_FLAGS_SIGNED` 관측 | 송신자가 그 메시지에 서명 플래그를 표시했습니다. | 플래그만으로 수신 측의 암호 검증 성공이나 모든 공유의 정책을 알 수 없습니다. |
| SMB 암호화 트랜스폼 프레임 | 관측한 프레임이 암호화 형식을 사용합니다. | 복호화할 수 없다면 내부 작업과 SMB2 헤더가 보이지 않을 수 있습니다. |
| SMBClient/Audit **31998** 또는 SMBServer/Audit **3021** | 각각 클라이언트가 본 상대 서버, 서버가 본 상대 클라이언트의 서명 미지원 보고입니다. | 기능 지원에 대한 기록입니다. 연결의 성공·실패는 별도로 확인하세요. |

**가상 사례.** 관리자가 `desk-07`에서 `files.example.test`의 인증된 `Reports` 공유로 연결한 상황을 조사합니다. 클라이언트 정책은 서명을 요구하고, 연결 행에는 다이얼렉트 3.1.1과 `Signed=True`, `Encrypted=False`가 표시됩니다. 같은 연결의 캡처에서는 세션 설정 이후 보이는 SMB2 READ 요청에 서명 플래그가 있습니다. 연결 행과 메시지는 서명이 적용된 연결에서 서명 표시가 있는 요청이 나갔음을 뒷받침합니다. 실제 읽기가 성공했는지는 SMB 응답이나 끝점 감사를 따로 확인합니다. 반면 암호화된 다른 공유의 캡처에서는 평문 READ가 보이던 자리에 트랜스폼 헤더가 나오며, 클라이언트에는 `Encrypted=True`와 `Signed=False`가 함께 표시될 수 있습니다.

**서명을 요구하는 이유.** SMB 대상이 서명 없는 트래픽을 허용하면, 세션 키를 가진 상대가 보호된 메시지를 보냈는지 확인하는 수준이 낮아집니다. 서명을 강제하면 전송 중 변조 및 중간자가 서명 키를 갖지 못한 일반적인 SMB 릴레이를 방어하는 데 도움이 됩니다. 다른 프로토콜의 연결까지 보호하거나 인증된 계정의 사용이 정상이라는 사실을 보장하지는 않습니다. 이상 행동은 인증, 접근, 실행 이력과 업무 맥락을 함께 확인하세요.

## 3. Windows 에디션, 역할과 감사 범위를 확인하세요

Microsoft의 에디션별 설정 문서에는 Windows 11 24H2 Enterprise·Pro·Education의 기본값이 인바운드와 아웃바운드 모두 서명 요구, 24H2 Home은 양쪽 모두 요구하지 않음, Windows Server 2025는 아웃바운드만 요구로 나와 있습니다. 도메인 컨트롤러 역할이나 별도로 적용한 정책에 따라 달라질 수 있습니다. 제품 개요에는 여러 출시 버전이 묶여 설명되기도 하므로, 출시 이름만으로 인바운드 정책을 추정하지 말고 실제 에디션·빌드·역할별 설정을 읽으세요.

아래는 **읽기 전용** 명령입니다. 승인된 Windows 장비에서 SmbShare PowerShell 모듈과 관련 로그온 범위 및 이벤트 채널 조회 권한이 필요합니다. 클라이언트 명령은 연결을 건 장비에서, 서버 명령은 실제 공유를 제공한 장비에서 실행합니다. 사건에 맞는 시간 범위를 쓰세요. 예시는 해당 장비에서 현재 시각 기준 직전 한 시간을 조회합니다.

```powershell
# SMB 클라이언트에서
Get-SmbClientConfiguration | Select-Object RequireSecuritySignature, AuditServerDoesNotSupportSigning
Get-SmbConnection | Select-Object ServerName, ShareName, UserName, Credential, Dialect, Signed, Encrypted
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-SMBClient/Audit'
    Id = 31998
    StartTime = (Get-Date).AddHours(-1)
}

# SMB 서버에서
Get-SmbServerConfiguration | Select-Object RequireSecuritySignature, AuditClientDoesNotSupportSigning
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-SMBServer/Audit'
    Id = 3021
    StartTime = (Get-Date).AddHours(-1)
}
```

1. **감사 수집 조건을 확인합니다.** Windows 11 24H2 및 Windows Server 2025처럼 상대 장비 기능 감사를 지원하는 빌드에서 역할별 감사 정책, 채널 활성 상태, 수집·전달 및 보존 범위를 확인합니다. 필드 누락, 채널 부재, 결과 0건은 서로 다른 관측입니다. 전달된 로그를 쓸 때에는 원본 공급자, 채널, 이벤트 ID, 상대 장비 필드를 확인하세요. 채널 없이 번호만으로는 이벤트를 특정하기 어렵습니다.
2. **같은 범위에 속하는 증거를 대조합니다.** 조회 장비, 역할, UTC 시각을 기록하고 서버·공유·로그온 범위·자격 증명 식별자가 맞는 연결 행을 찾으세요. 연결 행은 수집 시점에 보인 연결을 설명합니다. 정확한 TCP 구간을 재조립해 인증 후 암호화되지 않은 SMB2 메시지를 확인합니다. 이런 메시지에서 Wireshark의 `smb2.flags.signature == 1` 표시 필터로 서명 플래그가 설정된 헤더를 찾습니다. 검색 결과가 없다는 사실만으로 상대가 서명 없이 보냈다고 판단할 수는 없습니다. 예를 들어 NEGOTIATE 요청에는 이 서명이 들어가지 않습니다.
3. **차이의 원인을 조사하고 대응합니다.** 의도와 다른 증거는 승인된 SMB 정책 및 장비 목록과 대조합니다. 기능 지원 실패나 `STATUS_INVALID_SIGNATURE`가 보이면 해당 장비, 작업, 결과를 좁힌 뒤 원인을 판단하세요. 상대 기능 미지원, 서명 검증 실패, 별개의 공유 접근 거부는 다른 상황입니다. 지원하지 않는 서버는 승인된 설정 변경, 업그레이드 또는 교체로 해결합니다. 조치 뒤 승인된 새 세션으로 다시 검증하고 이전 증거는 보존합니다.

## 4. 오프라인 실습 · 가상 관측 13건

[review-smb-signing.py]({{ '/assets/labs/windows-smb-signing-evidence/review-smb-signing.py' | relative_url }}){: download="review-smb-signing.py"}를 승인된 실습 폴더에 저장하세요. Python 3.10 이상이 필요합니다. 파일 안에 정리된 가상 관측값만 읽으며 SMB 연결을 열거나 Windows 설정을 바꾸지 않습니다.

```sh
python3 review-smb-signing.py
python3 review-smb-signing.py --negative-control
```

| 사례 | 기대하는 판단 |
|---|---|
| `policy-only`, `negotiate-only`, `missing-provider-property` | 주어진 증거만으로 보호 상태를 확인할 수 없습니다. |
| `signed-share`, `encrypted-share`, `transform-only` | 서명된 평문, 끝점에서 보고한 인증된 암호화, 개별 트랜스폼 프레임을 구분합니다. |
| `midstream-unsigned-request`, `unsigned-connection-row` | 인증 후 서명 플래그가 없는 평문 요청은 별도 검토가 필요합니다. 끝점의 연결 행은 별도의 현재 상태 증거입니다. |
| `support-audit-on-client`, `support-audit-on-server`, `wrong-event-channel` | 상대 장비의 역할을 파악하고 무관한 채널의 이벤트는 근거에서 제외합니다. |
| `different-share`, `same-request-conflict` | 조사 범위가 서로 다른 경우와 같은 요청으로 수집했는데 관측이 충돌하는 경우를 구별합니다. |

첫 명령은 결과 13줄을 출력하고 종료 상태 0을 반환합니다. 두 번째 명령은 `policy-only`의 기대 값을 일부러 바꿔 불일치 메시지와 종료 상태 1을 반환합니다. 실행이 시작되지 않으면 Python 버전, 현재 디렉터리, 파일명을 확인하세요. 두 명령은 클라우드 Linux의 Python 3.12에서 실행했습니다. PowerShell 명령, 감사 이벤트와 Wireshark 필드는 공식 문서로 검토했습니다. 실제 Windows SMB 연결과 패킷 캡처는 이 실습의 범위에 포함되지 않습니다.

## 5. 확인 문제와 완료 기준

1. **클라이언트 정책이 False이면 서명 없고 암호화되지 않은 연결인가요?** 서버가 서명을 요구하거나 공유에 암호화가 적용될 수 있습니다. 해당 연결 행을 확인하세요.
2. **3021 이벤트를 보면 SMB 파일이 열렸다고 볼 수 있나요?** 서버가 관측한 상대 장비 기능에 관한 기록입니다. 파일 작업이나 접근 감사 증거가 따로 필요합니다.
3. **같은 연결 행에서 암호화가 True이고 서명이 False라면 어떻게 기록하나요?** 공급자가 보고한 암호화와 스키마의 보고 방식을 함께 설명합니다. 서명 열만 보고 무결성 저하로 판단하지 않습니다.

역할, 공유 이름, 증거 출처와 수집 시각을 적고 정책 요구와 관측한 보호 상태를 구분하세요. 어떤 작업이나 결과에 추가 증거가 필요한지 짧게 설명하면 실습을 마친 것입니다.

## 공식 참고자료

**2026-12-08 검토.** 기본 정책 예시는 Windows 11 24H2와 Windows Server 2025를 기준으로 합니다. 아래에는 더 오래된 공급자 스키마와 2024년에 도입된 감사 기능의 예시도 포함돼 있습니다.

- Microsoft Learn. [에디션·역할별 서명 동작](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing) · [서명 및 기능 지원 감사](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing-overview)
- Microsoft 프로토콜 Open Specifications. [SMB2 서명 검증](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/5b570c0b-0854-4324-8fb5-d410692dde3e) · [SMB 인증 암호화](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/24d74c0c-3de1-40d9-a949-d169ad84361d)
- Microsoft, Windows Server 2025 명령 및 클라이언트 공급자 스키마. [Get-SmbConnection](https://learn.microsoft.com/en-us/powershell/module/smbshare/get-smbconnection?view=windowsserver2025-ps) · [MSFT_SmbConnection](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/smb/msft-smbconnection)
- Microsoft 기술 분석과 Wireshark 필드 참고자료. [서명 감사 예시](https://techcommunity.microsoft.com/blog/coreinfrastructureandsecurityblog/active-directory-hardening-series---part-6-%E2%80%93-enforcing-smb-signing/4272168) · [SMB2 표시 필드](https://www.wireshark.org/docs/dfref/s/smb2.html)
