---
title: "Active Directory 기본 그룹 · memberOf에 없는 멤버십 확인하기"
description: "primaryGroupID를 도메인 그룹 SID로 해석하고, Windows 변경 이벤트와 실제 접근 증거의 차이를 살펴봅니다."
category: active-directory
tags: [Active Directory, Windows Security Events, SID, IAM, Blue Team, DFIR]
level: Beginner
updated: "2026-12-13"
translation_url: /wiki/ad-primary-group-evidence/
---

접근 권한 검토에서 어떤 사용자의 그룹 목록이 비어 있습니다. 다른 보고서에는 그 사용자가 그룹에 속한다고 나옵니다. 두 보고서가 서로 다른 필드를 읽었다면 둘 다 맞을 수 있습니다. 이 장에서는 AD DS가 **기본 그룹 멤버십**을 어디에 저장하는지, 전체 그룹 식별자를 어떻게 확인하는지, 실제 세션과 자원 접근을 주장하려면 어떤 증거가 더 필요한지 알아봅니다. 일반적인 멤버 링크의 추가·삭제는 [Windows 보안 그룹 변경]({{ '/ko/wiki/ad-group-membership-evidence/' | relative_url }})에서 먼저 살펴보세요.

## 1. 그룹 멤버십을 기록하는 두 가지 경로

**SID**는 사용자나 그룹 같은 보안 주체를 식별하는 값입니다. 일반적인 AD 도메인 계정 SID의 마지막 숫자는 **상대 식별자(RID)**입니다. 그 앞부분은 계정이 속한 도메인을 식별합니다. 디렉터리는 단일 값 속성인 `primaryGroupID`에 계정의 기본 그룹 RID를 저장합니다. 기본 그룹의 SID를 구하려면 계정 도메인 부분은 그대로 두고 마지막 RID만 기본 그룹의 값으로 바꿉니다.

명시적 그룹 멤버십은 그룹의 `member` 속성에 링크로 저장되며, 사용자의 `memberOf`에서 이에 대응하는 직접 그룹을 볼 수 있습니다. 기본 그룹은 별도로 기록됩니다. 사용자 `memberOf`에는 기본 그룹이 표시되지 않고, 그룹의 명시적 `member` 목록에는 해당 그룹을 기본 그룹으로 사용하는 사용자가 표시되지 않습니다. 일반 AD 도메인 사용자의 기본값은 RID 513인 Domain Users입니다. 기본값과 다른 사용자를 분류하려면 전체 SID와 계정에 적용되는 내부 정책을 확인하세요. `memberOf`가 비어 있어도 기본 그룹에는 속할 수 있습니다.

| 증거 | 무엇을 보여 주나요? | 판단할 때 주의할 점 |
| --- | --- | --- |
| 그룹의 `member`, 사용자의 `memberOf` | 현재 디렉터리에서 보이는 명시적 링크 | 기본 그룹을 담지 않으며 중첩 그룹을 재귀적으로 펼치지 않습니다. |
| 사용자의 `objectSid`, `primaryGroupID` | 계정 도메인에서 기본 그룹을 가리키는 SID | 조회 범위 안에 해당 그룹이 실제로 있는지, 사건 시점의 자료인지 확인합니다. |
| 그룹의 `objectSid`, 그룹 유형, 이름 | 조회한 그룹 객체의 신원과 유형 | 이름은 바뀔 수 있고 서로 다른 도메인에서 같은 RID를 사용할 수 있습니다. |
| 토큰, Kerberos PAC, 자원 감사 기록 | 관측한 세션의 권한 부여 정보 또는 자원 작업의 증거 | 디렉터리 사본만으로는 프로세스가 사용한 토큰이나 성공한 작업을 확인하기 어렵습니다. |

## 2. 정상 권한 검토 따라가기

<figure>
  <img src="{{ '/assets/diagrams/ad-primary-group-evidence-ko.svg' | relative_url }}" alt="명시적인 memberOf 링크를 읽고 계정 도메인 SID와 primaryGroupID로 기본 그룹을 따로 확인합니다. 변경 기록과 세션, 자원 증거를 대조합니다." width="460" height="385">
  <figcaption>그림 1. 명시적 링크와 기본 그룹을 함께 검토하고 권한을 확인한 시점을 대조합니다.</figcaption>
</figure>

가상 사용자의 SID가 `S-1-5-21-111-222-333-1104`이고 `memberOf`는 비어 있으며 `primaryGroupID=513`이라고 가정합니다. 사용자의 RID `1104`를 빼고 `513`을 붙입니다. 같은 도메인에서 `S-1-5-21-111-222-333-513`을 찾으면 Domain Users가 나옵니다. 명시적 링크가 비어 있는 것은 이 결과와 일치합니다. 다른 도메인의 `…-513`은 별개의 그룹입니다.

승인된 이전 작업에서 이 계정의 기본 그룹을 가상의 Operations Review 그룹으로 바꿨다고 가정합시다. 새 그룹의 RID는 2107입니다. 전체 그룹 SID, 대상 사용자 SID, 변경을 수행한 주체, 승인된 변경 시각을 대조하세요. 역할 변경이 권한에 영향을 줬다면 실제 적용은 세션과 자원에서 따로 확인합니다. Microsoft의 Kerberos PAC 검증 구조에는 `PrimaryGroupId`와 `LogonDomainId`가 따로 있으며, 두 값으로 그룹 SID를 구성할 수 있습니다. 이전에 발급된 티켓이나 토큰은 이전 상태를 반영할 수 있습니다. 현재 디렉터리만으로 기존 애플리케이션 세션이 어떤 값을 사용했는지 알기 어렵습니다.

## 3. 올바른 DC에서 증거 수집하기

| 증거 | 수집 지점 또는 요건 | 해석 |
| --- | --- | --- |
| 보안 이벤트 4738 | **사용자 계정 관리 감사(Audit User Account Management)** 성공 감사. 도메인 사용자 변경을 처리한 DC에서 확보 | 문서화된 도메인 사용자 스키마에서 `TargetSid`는 대상 계정입니다. 해당 속성이 바뀌면 `PrimaryGroupId`에 새 RID가 기록됩니다. 변경 주체도 보존하세요. 하이픈만으로는 기본 그룹 변경을 입증할 수 없습니다. |
| 보안 이벤트 5136 | DC의 **디렉터리 서비스 변경 감사(Audit Directory Service Changes)** 성공 감사와 해당 속성 쓰기를 감사하는 SACL | `AttributeLDAPDisplayName=primaryGroupID`, `ObjectGUID`, `AttributeValue`와 작업 유형을 봅니다. 교체 시 보통 이전 값 삭제와 새 값 추가가 남습니다. 객체, 속성, 원본 DC와 제공된 작업 상관관계 ID로 연결하고 한쪽만 남은 경우를 기록합니다. |
| 디렉터리 조회 | 승인된 DC에서 사용자와 그룹 객체를 읽을 권한 | 조회 시점의 해당 DC 관측입니다. 복제 시차나 불완전한 내보내기로 차이가 날 수 있습니다. |
| 자원 접근·세션 증거 | 관련 서비스와 목적지의 권한·활동 기록이 수집돼야 함 | 세션이 실제로 무엇을 사용했는지, 자원 작업이 있었는지 확인하는 근거입니다. |

명시적 링크만 세는 보고서는 일부 멤버십을 빠뜨릴 수 있습니다. 이 때문에 권한 검토에서 오류가 나거나 승인되지 않은 변경을 놓칠 수 있습니다. 도메인과 계정 유형별 기준을 만들고 전체 SID로 변화를 비교하세요. 변경 주체, 원본 DC, 변경 승인 기록과 복제 시각을 대조합니다. 익숙한 그룹 이름, 같은 RID 또는 범위가 확인되지 않은 이벤트 하나로 접근 여부나 의도를 판단하기는 어렵습니다.

승인된 조사에서 원본 보안 이벤트 XML, 기록한 DC와 UTC 시각, 확보 가능한 변경 전후 디렉터리 사본을 보존하세요. 그 구간에 감사와 전달이 실제로 적용됐는지도 확인합니다. 값이 다르면 복제 메타데이터를 비교하고 동일한 DC에서 사용자와 그룹을 조회합니다. 의심스러운 변경은 계정 담당자의 대응 절차로 넘기고 활성 세션과 자원 활동을 별도로 조사합니다. SACL이 없거나 수집 범위가 불완전하면 5136이 보이지 않을 수 있으므로 이벤트 부재만으로 변경을 부정할 수 없습니다.

### 승인된 계정 한 건 읽기

ActiveDirectory PowerShell 모듈이 있는 Windows 환경(RSAT 또는 해당 서버 역할)에서 승인된 DC에 접근할 수 있고 관련 객체의 읽기 권한이 있어야 합니다. 예시의 가상 서버와 계정을 실제 승인된 대상으로 바꾸세요. 아래 명령은 두 객체를 읽습니다. SID를 확인할 수 없다면 도메인 SID, RID, 질의한 DC와 정확한 오류를 기록한 뒤 판단하세요.

```powershell
$dc = 'dc-a.lab.example'
$user = Get-ADUser -Server $dc -Identity 'analyst-lab' -Properties primaryGroupID,memberOf
$primarySid = '{0}-{1}' -f $user.SID.AccountDomainSid.Value, $user.primaryGroupID
$user | Select-Object SID, primaryGroupID, memberOf
Get-ADGroup -Server $dc -Identity $primarySid |
    Select-Object Name, SID, GroupCategory
```

계산한 SID와 조회한 그룹의 SID가 일치해야 합니다. 이 결과는 선택한 조회 범위에서 두 가지 멤버십 경로를 보여 줍니다. 과거 기록과 비교할 때는 현재 질의 시각을 남기세요. PowerShell과 이벤트 필드는 Microsoft 공식 문서로 검토했습니다. 실행 검증은 아래 가상 자료 실습에서 수행했습니다.

## 4. 오프라인 실습 · 증거 일곱 건 확인하기

자가 소유 또는 사용을 승인받은 환경에 Python 3.9 이상이 필요합니다. <a href="{{ '/assets/labs/ad-primary-group-evidence.py' | relative_url }}" download>Python 실습 파일</a>을 내려받고 해당 폴더에서 실행하세요.

```sh
python3 ad-primary-group-evidence.py
```

| 사례 | 기대 결과 |
| --- | --- |
| 기본값, 예상 밖의 비기본값, 승인된 비기본값 | 세 사례 모두 명시적 링크는 비어 있습니다. 기준 비교 결과는 각각 `expected`, `review`, `expected`입니다. |
| 두 도메인에서 같은 RID | 사용자 자신의 계정 도메인 부분으로 그룹 SID를 구성합니다. |
| 내보낸 자료에 그룹이 없음 | 그룹을 확인하지 못했습니다. 실제 부재를 판단하기 전에 내보내기 범위를 점검합니다. |
| 4738에 숫자 또는 하이픈 | 숫자는 대상의 SID로 그룹을 확인합니다. 하이픈은 기본 그룹 변경값을 제공하지 않습니다. |

마지막에 `7 synthetic checks matched`가 나와야 합니다. 대조 실험으로 복사본의 `domain, _ = account_sid.rsplit("-", 1)`을 `domain = DOMAIN_A`로 바꾸세요. 다른 도메인과 RID가 같은 사례에서 틀린 도메인 SID를 만들어 실패해야 합니다. 원본이 실패하면 Python 버전을 확인하고 첫 번째 기대 SID와 관측 SID를 비교하세요. 원본과 대조 실험은 Python 3.12.16에서 실행했습니다. 실습은 축약한 가상 이벤트 XML만 읽으며 실제 계정, 네트워크 연결, 디렉터리 변경을 사용하지 않습니다.

## 5. 확인 문제와 완료 기준

1. **왜 `memberOf`와 `member` 양쪽에서 같은 관계가 빠질 수 있나요?** 기본 그룹은 계정 속성에 RID로 저장됩니다. 링크 목록은 명시적으로 저장된 관계를 보여 줍니다.
2. **RID 2107을 담은 4738은 무엇을 뒷받침하나요?** 대상 도메인 계정의 새 RID를 보고합니다. 대상의 도메인에서 그룹을 찾고 승인 내역을 확인하세요. 이전 RID와 실제 자원 접근은 다른 자료로 확인해야 합니다.
3. **두 DC의 값이 다르면 어떻게 하나요?** 관측 시각과 복제 상태를 기록하세요. 사건 시점의 자료를 고르려면 변경 이벤트와 해당 DC의 디렉터리 메타데이터를 대조합니다.

전체 그룹 SID를 직접 계산하고, 명시적 링크가 비어 있어도 멤버십을 확인하는 방법을 설명해 보세요. 실습 일곱 건과 대조 실험을 재현하고, 실제 접근을 주장하려면 어떤 증거가 필요한지 적을 수 있으면 이 장을 마친 것입니다. 계정 신원과 이름 변경은 [AD 사용자 계정 수명 주기]({{ '/ko/wiki/ad-user-account-lifecycle-evidence/' | relative_url }})에서 이어집니다.

## 공식 참고자료

검토일은 2026년 12월 13일입니다. 보관된 Windows 이벤트 자료는 4738 버전 0 등 스키마 동작을 설명하며, Windows Server PowerShell 자료는 읽기 명령을 다룹니다. 실제 환경에서는 적용 중인 감사 정책과 수집된 XML을 확인하세요.

- Microsoft AD 프로토콜 스키마와 사용자 보안 속성. [MS-ADA3 §2.120](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada3/e12954a4-6865-4432-94e6-00c310ca87c0) · [사용자 보안 속성](https://learn.microsoft.com/en-us/windows/win32/ad/security-properties)
- Windows 보안 이벤트 스키마와 Windows Server 감사 지침. [이벤트 4738](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4738) · [이벤트 5136](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5136) · [고급 감사 정책](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration)
- Microsoft 프로토콜 필드와 Server 2025 명령 참조. [MS-PAC KERB_VALIDATION_INFO](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-pac/69e86ccc-85e3-41b9-b514-7d969cd0ed73) · [Get-ADUser](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-aduser?view=windowsserver2025-ps) · [Get-ADGroup](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-adgroup?view=windowsserver2025-ps)
