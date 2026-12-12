---
title: "AD 사용자 계정 수명 주기 · SID로 변경 이력 추적하기"
description: "Windows 보안 이벤트와 SID를 대조해 AD 사용자의 생성, 이름 변경, 활성화, 비활성화, 삭제를 조사합니다."
category: active-directory
tags: [Active Directory, Windows Security Events, SID, Account Management, Blue Team, DFIR]
level: Beginner
updated: "2026-12-02"
translation_url: /wiki/ad-user-account-lifecycle-evidence/
---

09:08에 `eva.ops` 계정이 삭제됐고 1분 뒤 같은 이름의 계정이 생겼습니다. 원래 계정이 돌아온 걸까요? 먼저 보안 식별자(SID)를 비교하고, 어느 시스템에서 변경을 기록했으며 어떤 자원에 실제로 접근했는지 확인하세요.

## 1. 이름, 보안 주체, 세션 구분하기

**보안 주체**는 Windows가 인증하거나 권한을 부여할 수 있는 신원입니다. **SID**는 Windows가 권한 판단에 쓰는 식별자입니다. 같은 도메인에서 계정 이름을 바꿔도 SID는 유지됩니다. 기존 이름을 재사용해 새 계정을 만들면 일반적인 생성 과정에서는 새 SID를 받습니다. **도메인 컨트롤러(DC)**는 Active Directory Domain Services(AD DS)의 데이터를 저장하고 제공합니다. 로컬 계정의 권한은 해당 컴퓨터의 계정 관리 범위에 있으므로 로그를 따로 해석합니다. 도메인 간 이동, SID 이력, 삭제된 객체의 복원은 별도 증거가 필요한 경우입니다. 확인할 수 있다면 디렉터리 객체 GUID도 함께 남깁니다.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/ad-user-account-lifecycle-evidence-ko.svg' | relative_url }}" width="360" height="350" alt="이름을 변경해도 SID는 유지됩니다. 첫 계정을 삭제하고 같은 이름으로 새로 만들면 새 SID의 이력이 시작됩니다. 디렉터리 상태와 실제 접근은 별도 기록으로 확인합니다." />
  <figcaption>대상 SID를 기준으로 이력을 잇습니다. 같은 이름을 다시 쓰면 이름은 같고 SID 이력은 둘입니다.</figcaption>
</figure>

계정 이벤트는 시스템이 관측한 관리 작업을 기록합니다. **디렉터리 상태**는 지정한 DC가 조회 시점에 반환한 값입니다. **세션**은 호스트나 서비스에 실제로 설정된 연결의 상태입니다. 조사에서는 이 세 가지가 각각 어떤 질문에 답하는지 구분합니다.

## 2. 이벤트의 주체와 대상을 구분하기

| 이벤트 | 기록하는 작업 | 함께 확인할 근거 |
| --- | --- | --- |
| 4720 | 사용자 계정 생성 | `TargetSid`, 초기 계정 플래그, 생성 승인 기록을 확인합니다. 플래그나 후속 이벤트를 보기 전에는 활성화 여부를 열어 둡니다. |
| 4722 / 4725 | 계정 활성화 / 비활성화 | 대상 SID와 객체 종류를 확인합니다. 도메인 컴퓨터 객체에도 나타날 수 있습니다. 관련 DC에서 현재 상태를 확인합니다. |
| 4781 | 계정 이름 변경 | `OldTargetUserName`, `NewTargetUserName`, `TargetSid`를 대조합니다. 표시 이름이나 UPN 변경 전체를 추적하려면 다른 근거가 필요합니다. |
| 4738 | 사용자 계정 변경 | 값이 들어 있는 필드를 읽습니다. 변경 속성이 모두 대시로 나오거나 4738이 생성되지 않는 변경도 있습니다. 해당 SACL과 디렉터리 서비스 변경 감사가 설정돼 있었다면 5136으로 특정 속성을 확인할 수 있습니다. |
| 4740 | 계정 잠금 | 로그인 실패와 잠금 경로를 조사합니다. 관리자가 비활성화한 경우와 구분합니다. |
| 4726 | 사용자 계정 삭제 | 정확한 SID와 삭제 승인, 이후 생성 기록을 대조합니다. |

계정 관리 이벤트의 **Subject**는 작업을 실행한 계정, **Target**은 영향을 받은 계정입니다. 두 SID를 함께 보존합니다. 사람이 승인해도 실행 주체는 자동화 계정일 수 있습니다. 주체의 세션을 찾으려면 **같은 원본 컴퓨터와 부팅 구간**에서 계정 변경의 `SubjectLogonId`와 4624의 `TargetLogonId`를 맞추고 SID와 시각도 비교합니다. 대상 계정의 자원 호스트에 있는 4624는 그 계정의 접근을 조사할 때 확인합니다. 세션을 연결할 수 없으면 미확인으로 기록합니다.

## 3. 정상 흐름과 비슷해 보이는 이상 징후

가상의 입사 처리에서 DC1이 SID 끝자리 **1501**에 대해 4720과 4722를 기록했습니다. DC2는 같은 SID에서 `eva`가 `eva.ops`로 바뀐 4781을 남겼습니다. 09:04 잠금과 별개로 09:06에 승인된 비활성화가 DC1에, 09:08 삭제가 DC2에 기록됐습니다. 09:09의 4720은 SID 끝자리가 **1920**이므로 같은 이름 아래 새 이력이 시작됩니다. 워크스테이션의 로컬 `eva.ops`에 찍힌 4725는 그 컴퓨터 범위의 기록입니다. 각 변경의 승인 티켓, 작업 역할, 디렉터리 객체를 대조합니다.

예상치 못한 재활성화는 다시 인증할 기회를 열 수 있고, 익숙한 이름으로 생긴 새 계정은 승인된 기존 신원으로 오인되기 쉽습니다. **같은 SID**에서 4725 뒤 이유를 알 수 없는 4722가 나타나거나, 민감한 이름에 새 SID가 발급되거나, 승인과 맞지 않는 이름 변경이 보이면 조사합니다. 재입사, 자동화 작업, 로그 누락 같은 설명부터 확인합니다. 4738 한 건으로 바뀐 보안 속성을 특정할 수는 없습니다. 4725 역시 원본 호스트에서 비활성화가 처리됐다는 근거입니다. 서비스와 정책에 따라 이미 발급된 티켓이나 열린 세션이 이어질 수 있으므로 자원 쪽에서 차단 결과를 확인합니다.

## 4. 블루팀 수집·탐지·대응

1. 관련 DC에서 **고급 감사 정책 → 계정 관리 → 사용자 계정 관리 감사 → 성공**이 실제로 적용됐는지 확인합니다. 로컬 계정까지 조사한다면 대상 단말도 확인합니다. 해당 시간대 Security 로그 보관과 전달 범위를 점검합니다. 작업을 처리한 시스템이 이벤트를 남기며, AD 복제로 상태가 퍼져도 모든 DC에 같은 관리 이벤트가 생기는 것은 아닙니다.
2. 공급자, 채널, 원본 `Computer`, UTC 시각, 레코드 ID, 주체·대상 필드가 들어 있는 Security 원본 XML을 보존합니다. 전달 로그에서는 수집기와 원본을 구분합니다. 연속된 로그 구간에서 원본·채널·레코드 식별자가 같은 내보내기 사본은 중복으로 다룹니다. 다른 호스트나 로그 초기화 전후에는 레코드 번호가 같을 수 있습니다. 여러 DC를 비교할 때는 시계 편차와 수집 지연을 확인한 뒤 세부 순서를 판단합니다.
3. 이벤트 타임라인을 승인 기록과 현재 디렉터리 조회 결과와 대조합니다. 아래 읽기 전용 예제는 승인된 Windows 호스트의 로컬 Security 채널에서 최근 4시간을 읽습니다. 승인된 내보내기 파일을 읽으려면 경로 필터에 맞게 바꿉니다. Security 읽기 권한이 필요합니다. `$dc`와 `$targetSid`는 승인된 DC와 정확한 SID로 설정합니다. AD 조회에는 ActiveDirectory 모듈과 읽기 권한이 필요합니다. 오류가 발생해도 조회 시각, DC, 결과를 남기고 과거 기록이나 삭제 객체 증거와 대조합니다.

```powershell
$filter = @{
    LogName = 'Security'
    ProviderName = 'Microsoft-Windows-Security-Auditing'
    Id = 4720, 4722, 4725, 4726, 4738, 4740, 4781
    StartTime = (Get-Date).AddHours(-4)
}
Get-WinEvent -FilterHashtable $filter
Get-ADUser -Identity $targetSid -Server $dc |
    Select-Object SID, SamAccountName, Enabled, DistinguishedName
```

4. 승인으로 설명할 수 없는 변경은 원본 자료를 보존하고 주체의 역할과 세션을 확인합니다. 정확한 SID에 해당하는 DC 상태, 후속 로그인, 그룹 및 자원 이벤트를 비교합니다. 계정이나 세션의 차단은 담당자와 승인 범위를 조율하고 각 자원에서 효과를 확인합니다. 이벤트가 없다면 수집과 보관 범위도 조사합니다.

## 5. 오프라인 실습 · 가상 기록 13건 재생하기

본인 소유 또는 사용 승인을 받은 폴더에서 Python 3을 사용합니다. <a href="{{ '/assets/labs/ad-user-account-lifecycle-evidence/ad-lifecycle-cases.csv' | relative_url }}" download="ad-lifecycle-cases.csv">ad-lifecycle-cases.csv</a>를 내려받고 아래 코드를 같은 폴더의 `review_ad_lifecycle.py`로 저장합니다. `python3 review_ad_lifecycle.py`를 실행하세요. 가상 CSV는 도메인 하나와 원본마다 연속된 Security 로그 구간 하나를 가정합니다. 실습은 미리 지정한 범위를 사용하고, 실제 조사에서는 원본 시스템과 SID 발급 범위, 디렉터리 증거로 판단합니다. 코드는 UTC 순서로 정렬하고 대상 SID별로 마지막 **명시적** 상태 전환만 추적합니다. 검증 범위는 이 재생 모델입니다.

```python
import csv
from datetime import datetime
from pathlib import Path
import sys

TRANSITIONS = {
    "4720": ("created", "unknown"),
    "4722": ("enabled", "enabled"),
    "4725": ("disabled", "disabled"),
    "4726": ("deleted", "deleted"),
}


def replay(rows):
    known = {}
    seen = set()
    for row in sorted(rows, key=lambda event: datetime.fromisoformat(
        event["time_utc"].replace("Z", "+00:00")
    )):
        record = (row["source"], row["record_id"])
        sid = row["target_sid"]
        event_id = row["event_id"]
        if record in seen:
            yield row, "duplicate", "-"
            continue
        seen.add(record)

        if row["scope"] != "domain":
            yield row, "local-scope", "-"
            continue
        if not sid:
            yield row, "missing-sid", "-"
            continue

        name, state = known.get(sid, ("", "unknown"))
        if event_id in TRANSITIONS:
            kind, state = TRANSITIONS[event_id]
        elif event_id == "4781":
            kind = "rename" if name and name == row["old_name"] else "rename-gap"
        elif event_id == "4740":
            kind = "lockout"
        elif event_id == "4738":
            kind = "attribute-change"
        else:
            raise ValueError(f"Unexpected event ID: {event_id}")
        known[sid] = (row["target_name"] or name, state)
        yield row, kind, state


def main(path):
    with path.open(encoding="utf-8", newline="") as fixture:
        rows = list(csv.DictReader(fixture))
    failures = 0
    for row, kind, state in replay(rows):
        match = (kind, state) == (row["expected_kind"], row["expected_state"])
        failures += int(not match)
        label = "OK" if match else "MISMATCH"
        print(f"{label} {row['source']} #{row['record_id']}: {kind}, last={state}")
    return int(failures > 0)


if __name__ == "__main__":
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("ad-lifecycle-cases.csv")
    raise SystemExit(main(path))
```

| 사례 | 기대 해석 |
| --- | --- |
| 이름 변경과 중복 | 4781 뒤에도 같은 SID 이력이 이어집니다. 같은 원본과 번호의 사본은 제외하고, 다른 호스트의 같은 번호는 유지합니다. |
| 잠금과 일반 변경 | 두 행 모두 마지막 명시적 활성화·비활성화 기록을 바꾸지 않습니다. |
| 삭제와 같은 이름의 생성 | 기존 SID의 삭제 이력은 유지합니다. 새 SID는 4722 전에 활성 상태를 미확인으로 둡니다. |
| 로컬 범위, SID 누락, 설명되지 않은 이름 변경 | 앞의 두 행은 도메인 이력을 바꾸지 않습니다. 마지막 행은 로그의 이전 이름과 수집 이력 사이에 공백이 있음을 표시합니다. |

`OK`가 13줄 나와야 합니다. 파일을 찾지 못하면 내려받은 폴더에서 실행하거나 CSV 경로를 인수로 전달하세요. CSV 사본에서 09:13 행의 `expected_kind`를 `rename-gap`에서 `rename`으로 바꾸고 `python3 review_ad_lifecycle.py altered.csv`를 실행하면 불일치와 종료 코드 1이 나옵니다. Python 재생은 실행했습니다. Windows 수집 예제와 이벤트 스키마는 Microsoft 공식 문서로 확인했습니다.

## 6. 확인 문제와 완료 기준

1. **이름이 같고 SID가 다른 두 기록은 어떻게 정리하나요?** 먼저 이력을 나누고 이름 재사용이 승인됐는지 확인합니다.
2. **두 DC의 레코드 번호가 같으면 중복인가요?** 번호만으로 판정할 수 없습니다. 원본과 채널, 레코드 식별자를 함께 대조합니다.
3. **4725로 기존 세션이 모두 끝났다고 볼 수 있나요?** 4725는 비활성화 기록입니다. 서비스 티켓과 자원 쪽 세션 근거를 따로 확인합니다.

SID를 기준으로 이름 변경을 따라가고, 로컬과 도메인 범위를 구분하고, 관리 작업·현재 디렉터리 상태·자원 접근을 각각 어떤 증거로 설명하는지 말할 수 있다면 학습을 마쳤습니다.

## 공식 참고자료

검토일은 **2026-12-02**입니다. 범위는 온프레미스 AD DS와 Windows 보안 감사입니다. 현재 Windows Server 지침과 Windows Server 2025 모듈 문서를 확인했습니다. 이전 Windows 10 이벤트 문서의 2015년 예제 XML은 필드 구조를 설명하는 자료로 사용했습니다. 실제 적용 감사 정책과 이벤트 버전은 배포 시스템에서 확인합니다.

- [Windows Server · 고급 감사 정책](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration)
- [Windows Server · 보안 식별자](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-identifiers)
- [Windows Server 2025 · Get-ADUser](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-aduser?view=windowsserver2025-ps)
- [Windows PowerShell · Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-5.1)
- [Microsoft · 4720](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4720)
- [Microsoft · 4722](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4722)
- [Microsoft · 4725](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4725)
- [Microsoft · 4726](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4726)
- [Microsoft · 4738](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4738)
- [Microsoft · 4740](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4740)
- [Microsoft · 4781](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4781)
- [Microsoft · 5136](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5136)
- [Microsoft · 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [Microsoft · Kerberos 티켓 수명](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/maximum-lifetime-for-user-ticket)

[이전 · Active Directory 기초]({{ '/ko/wiki/active-directory-fundamentals/' | relative_url }}) · [다음 · 계정 잠금 조사]({{ '/ko/wiki/ad-account-lockout-evidence/' | relative_url }}) · [Windows 보안 로그 안내]({{ '/ko/wiki/windows-logs/' | relative_url }})

[캐시된 도메인 로그온과 계정 상태 대조하기]({{ '/ko/wiki/windows-cached-domain-logon-evidence/' | relative_url }})

## 명시적 링크와 함께 기본 그룹 확인하기

[Active Directory 기본 그룹]({{ '/ko/wiki/ad-primary-group-evidence/' | relative_url }})
