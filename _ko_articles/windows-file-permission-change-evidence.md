---
title: "Windows 파일 권한 변경 조사 · 보안 이벤트 4670"
description: "변경 전후의 DACL을 읽고, 권한 변경과 실제 접근을 구분하며, 가상 기록 아홉 건을 오프라인에서 검토합니다."
category: blue-team
tags: [Windows, NTFS, Audit Logs, Access Control, Blue Team, DFIR]
level: Beginner
updated: "2026-12-07"
translation_url: /wiki/windows-file-permission-change-evidence/
---

**학습 경로** · [Windows 이벤트 로그]({{ '/ko/wiki/windows-logs/' | relative_url }}) → 파일 권한 변경 → [SMB 접근과 파일 감사 증거]({{ '/ko/wiki/smb-file-audit-evidence/' | relative_url }}).

`D:\Shares\Finance\Q4.csv`의 권한이 변경됐다는 경보가 떴습니다. 조사에서는 세 가지를 따로 확인합니다. 파일의 규칙에서 무엇이 바뀌었나요? 어느 계정과 프로세스가 변경했나요? 영향을 받은 계정이 그 권한을 실제로 사용했나요? 필요한 감사가 설정돼 있었다면 Windows 보안 이벤트 **4670**으로 처음 두 질문을 조사할 수 있습니다. 이후 접근 여부는 별도의 관측 기록에서 확인합니다.

## Windows가 파일 권한을 기록하는 방식

**보안 설명자(security descriptor)**는 객체의 소유자, 기본 그룹과 접근 제어 목록을 담습니다. 이 정보를 텍스트로 표현한 형식이 **SDDL**입니다. 접근 제어 **항목(ACE)**에는 적용 대상과 권한, 적용 방식에 영향을 주는 플래그가 들어갑니다. 적용 대상은 보안 식별자(**SID**)나 SDDL에서 정한 별칭으로 표시합니다. **접근 토큰**에는 접근을 요청한 스레드나 프로세스의 사용자·그룹과 기타 보안 속성이 담깁니다.

| SDDL 부분 | 역할 | 확인할 내용 |
|---|---|---|
| `O:`, `G:` | 소유자와 기본 그룹 | 소유권을 비교하고 정확한 SID를 기록합니다. 표시 이름은 바뀔 수 있습니다. |
| `D:` | 접근을 제어하는 임의 접근 제어 목록(DACL) | 허용·거부 항목, 저장 순서, 적용 권한과 상속을 비교합니다. |
| `S:` | 일치하는 접근을 감사하는 규칙 등을 담는 시스템 접근 제어 목록(SACL) | 성공·실패 감사 설정과 적용 범위를 비교합니다. 감사 규칙 변경은 DACL 변경과 별도 이벤트로 기록됩니다. |

기본 ACE 예시 `(A;;FR;;;AU)`에서 `A`는 허용, `FR`은 파일 일반 읽기 권한, `AU`는 인증된 사용자(Authenticated Users)를 뜻합니다. `BA`는 기본 제공 Administrators 그룹입니다. ACE 종류의 `D`는 거부를 뜻하며 목록의 시작을 표시하는 `D:`와 구분합니다. `ID`는 상속된 항목의 플래그입니다. `OI`와 `CI`는 각각 객체와 컨테이너 상속을 나타냅니다. `D:` 바로 뒤의 `P`는 부모에서 상속되지 않도록 DACL이 보호됐다는 뜻입니다. 상속, 소유자, 플래그, 순서가 함께 달라질 수 있으므로 전체 설명자를 보존하세요. 비어 있는 DACL과 null DACL의 동작은 다릅니다. 내보낸 필드에 값이 없을 때는 두 상태 중 하나라고 단정할 수 없습니다.

<figure>
  <img src="{{ '/assets/diagrams/windows-file-permission-change-ko.svg' | relative_url }}" alt="4670에서 작업 주체, 프로세스, 파일과 변경 전후 규칙을 확인합니다. 감사 정책과 SACL로 수집 범위를 점검합니다. 별도의 4663은 대상 권한 사용을 보여 줍니다.">
  <figcaption>권한 변경, 감사 가시성, 이후 사용 여부는 각각 대조합니다. 규칙 변경만으로 이후 읽기나 쓰기를 확인할 수는 없습니다.</figcaption>
</figure>

## 정상 변경 기록 읽기

가상 파일 서버에서 예정된 유지보수 뒤 4670이 기록됐습니다. `OldSd`에는 애플리케이션 팀의 읽기 항목이 있었고, `NewSd`에는 보고서 작성 그룹을 대상으로 하는 읽기 항목이 추가됐습니다. 주체 SID는 유지보수 계정과 일치하고 프로세스와 파일 경로는 승인된 작업과 맞습니다. 변경 티켓에서도 추가한 그룹과 범위를 확인했습니다. 이를 근거로 승인된 권한 변경으로 볼 수 있습니다. 이후 보고서 작성 사용자의 로그온 세션에서 일치하는 4663의 파일 데이터 읽기 권한을 확인했다면, 그 세션에서 읽기 권한을 사용했다는 근거가 됩니다. 이 기록에는 파일이 전송된 목적지나 바이트 수가 들어 있지 않습니다.

민감한 파일에서 허용 항목이 추가되거나 거부 항목이 제거되거나, 소유권이나 기존 제한의 상속이 달라지면 노출 범위가 넓어질 수 있습니다. 마이그레이션이나 승인된 관리 작업에서도 비슷하게 보일 수 있습니다. 실제 접근 토큰, 요청한 권한, ACE 순서를 확인하세요. 그룹 멤버십으로 여러 항목이 한 사용자에게 적용될 수 있습니다. SMB를 통해 접근했다면 공유 권한과 파일 시스템 권한이 모두 적용됩니다. 허용 항목 하나가 늘었다고 해서 요청한 작업이 모두 가능해지지는 않습니다. 설명자만으로 실제 데이터 접근을 추정하지 마세요.

## 수집·상관 분석·대응

| 기록 | 수집 조건과 해석 |
|---|---|
| 보안 4670 | NTFS 객체를 호스팅하는 컴퓨터에서 **Audit File System** 성공 감사와 일치하는 SACL의 권한 변경 또는 소유권 가져오기 조건을 확인합니다. 이 조사에서는 `ObjectType=File`을 대상으로 `OldSd`, `NewSd`, 주체 SID·로그온 ID, 경로·프로세스·핸들·시각을 수집합니다. |
| 보안 4663 | 해당 성공 감사 정책과 접근 권한·주체에 일치하는 SACL이 필요합니다. 감사 대상 권한이 실제로 사용됐음을 보여 줍니다. `WRITE_DAC`는 `0x40000`, `WRITE_OWNER`는 `0x80000`입니다. 여러 권한이 합쳐진 마스크는 해당 비트가 설정됐는지 봅니다. 데이터 읽기와 권한 변경은 서로 다른 증거입니다. |
| 보안 4907 | Microsoft 문서상 파일·레지스트리 키 등의 SACL 변경에 관한 감사 정책 변경 이벤트입니다. 별도 수집 요건이 있으므로 적용 정책을 확인합니다. 어떤 행위가 관측될 수 있었는지 판단하는 증거입니다. |
| 현재 ACL 내보내기와 변경 티켓 | 스냅샷은 현재 상태를, 티켓은 승인 범위를 보여 줍니다. 변경 과정 전체를 복원하려면 다른 기록이 필요합니다. 부모 상속과 작업 계정의 로그온 기록도 확인합니다. |

공급자, 이벤트 버전, 원본 컴퓨터, UTC 시각과 레코드 ID가 포함된 보안 로그 또는 XML을 우선 보존합니다. 대상과 부모의 보안 설명자, 승인 내역, 필요한 로컬·디렉터리 그룹 멤버십, 적용 감사 정책도 확보합니다. 가능하면 같은 서버의 4624 로그온과 4688 프로세스 생성 기록을 수집합니다. 각각 Audit Logon과 Audit Process Creation의 성공 감사가 필요합니다. 로그온 ID는 같은 호스트에서 부팅·시각 범위를 제한해 대조합니다. PID와 핸들은 재사용될 수 있습니다. 4670의 0이 아닌 핸들은 같은 호스트·프로세스·객체의 가까운 시각에 기록된 4663을 대조하는 데 도움이 됩니다. `0x0`이나 경로 하나만으로 연결하지 마세요. 이후 읽기는 다른 주체와 핸들에서 이뤄질 수 있으므로 파일 식별 정보와 접근 타임라인을 함께 확인합니다. 수집 누락, 로그 덮어쓰기, SACL 적용 공백도 기록 부재의 원인이 될 수 있습니다.

탐지는 정의된 민감 경로부터 시작합니다. 적용 대상이 넓은 허용 항목의 추가, 보호 항목의 제거, 예상 밖의 소유권·상속 변경을 검토 대상으로 삼고 독립적인 기준선과 승인 주체, 변경 시간대를 대조합니다. 접근이 관측되지 않았더라도 무단 노출이 확인되면 담당 팀에 알립니다. 권한을 복구하기 전에 증거를 보존하고 소유자와 복구 범위를 맞춘 뒤 실제 유효 권한과 감사 범위를 다시 확인합니다. 실제 접근과 전송 가능성은 각각의 증거로 조사합니다.

다음은 승인된 Windows 환경의 읽기 전용 수집 예시입니다. 보안 로그 읽기 및 예시 파일의 보안 설명자를 읽을 권한이 필요합니다. 서버에 이벤트가 생성됐고 최근 24시간 기록이 보존돼 있어야 합니다. `Get-Acl`은 현재 설명자를 보여 주므로 과거 상태나 SACL 가시성의 증거로 그대로 쓰지 않습니다.

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'; Id = 4670, 4663, 4907
    StartTime = (Get-Date).AddHours(-24)
}
(Get-Acl -LiteralPath 'D:\Shares\Finance\Q4.csv').Sddl
```

## 오프라인 실습 · 제한된 설명자 쌍 대조하기

[compare-dacl.py]({{ '/assets/labs/windows-file-permission-change-evidence/compare-dacl.py' | relative_url }}){: download="compare-dacl.py"}와 [training-4670.json]({{ '/assets/labs/windows-file-permission-change-evidence/training-4670.json' | relative_url }}){: download="training-4670.json"}을 승인된 학습 디렉터리의 같은 폴더에 받습니다. JSON은 실제 이벤트 XML의 `OldSd`, `NewSd`를 본떠 만든 가상 자료입니다. Python 3.8 이상을 사용합니다. 도구는 단순한 `D:` 형식만 받아 기본 ACE 추가·제거, 순서, DACL 플래그의 차이를 표시합니다. 유효 권한을 계산하거나 Windows 로그를 읽지 않습니다.

```sh
python3 compare-dacl.py training-4670.json
```

| 사례 | 기대 결과 | 확인할 내용 |
|---|---|---|
| allow-added / deny-removed | `ace-delta` | 허용이 추가된 경우와 거부가 제거된 경우를 각각 구분합니다. |
| inherited-entry / duplicate-count | `ace-delta` | `ID` 플래그와 동일한 항목의 개수 감소를 확인합니다. 집합 비교만으로는 중복을 놓칩니다. |
| protected-and-added | `dacl-flags-changed+ace-delta` | 상속 차단 플래그와 목록이 모두 바뀌었습니다. |
| order-only | `order-changed` | 항목은 같고 순서가 다릅니다. 접근 검사 결과에 영향을 줄 수 있습니다. |
| missing-old / unsupported-owner-segment | `missing-descriptor` / `unsupported-descriptor` | 기록 누락과 도구의 해석 범위를 벗어난 기록을 구분합니다. |
| empty-unchanged | `no-delta-in-subset` | 양쪽 모두 존재하는 빈 DACL입니다. null DACL의 근거는 아닙니다. |

오류가 나면 두 파일의 이름, Python 버전, JSON 형식을 확인하세요. 실무에서는 실습 도구로 억지로 판정하려고 소유자·SACL·조건부 ACE를 잘라내지 않습니다. 원본을 보존하고 Windows 설명자 형식을 지원하는 도구를 사용합니다.

**검증 범위** · 클라우드 Linux의 Python 3.12에서 가상 기록 아홉 건을 실행했습니다. Windows 명령, 이벤트 생성, 유효 권한 판정은 Microsoft 공식 문서로 검토했으며 실습에서 실행하지 않았습니다.

## 확인 문제와 완료 기준

1. **4670은 보고서 작성 그룹이 파일을 읽었다는 증거인가요?** 권한이 변경됐다는 기록입니다. 해당 파일과 읽기를 수행한 사용자에 맞는 별도 접근 증거를 찾습니다.
2. **예전에 기록되던 변경이 더 이상 나타나지 않는 이유는 무엇일까요?** 적용 정책, SACL, 적용 주체 또는 수집 경로가 달라졌을 수 있습니다. 승인된 테스트 객체에서 통제한 작업으로 수집 경로를 확인합니다.
3. **ACE 구성이 같아도 왜 순서를 남겨야 하나요?** 접근 검사는 적용되는 항목을 순서대로 읽습니다. 동일한 결과를 가정하기 전에 관련 토큰과 요청 권한으로 확인합니다.

아홉 판정을 설명하고 이벤트별 감사 요건을 찾으세요. 실제 파일 사용을 뒷받침할 독립 기록을 설명할 수 있으면 실습을 마친 것입니다.

## 공식 참고자료

2026년 12월 7일 검토. 아래 이벤트 페이지는 Windows 10 시기의 스키마와 감사 조건을 설명하는 Microsoft 원문입니다. 배포된 Windows 버전에서 공급자와 실제 필드를 확인합니다. PowerShell 예시는 아래 공식 명령 설명을 참고했습니다.

- 이벤트 스키마와 감사 설정. [4670](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4670) · [4663](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4663) · [4907](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4907) · [Audit File System](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-file-system)
- 설명자와 ACE 구조, 순서와 실제 접근 검사. [SDDL](https://learn.microsoft.com/en-us/windows/win32/secauthz/security-descriptor-string-format) · [ACE 형식](https://learn.microsoft.com/en-us/windows/win32/secauthz/ace-strings) · [AccessCheck](https://learn.microsoft.com/en-us/windows/win32/secauthz/how-dacls-control-access-to-an-object) · [null DACL과 빈 DACL](https://learn.microsoft.com/en-us/windows/win32/secauthz/null-dacls-and-empty-dacls)
- 읽기 전용 PowerShell 명령. [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5) · [Get-Acl](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/get-acl?view=powershell-7.5)

## 변경 뒤 파일 감사 범위 확인하기

[Windows 이벤트 4907 조사]({{ '/ko/wiki/windows-4907-sacl-evidence/' | relative_url }})에서 객체 SACL 변경을 쓰기 시험 및 수집기 전달과 대조합니다.
