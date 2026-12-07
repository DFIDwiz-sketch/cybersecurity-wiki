---
title: "Active Directory 세분화 암호 정책 · 실제 적용된 PSO 찾기"
description: "AD DS 사용자의 암호·계정 잠금 정책이 선택되는 순서를 이해하고 디렉터리와 감사 기록으로 변경을 조사합니다."
category: active-directory
tags: [Active Directory, Windows, Authentication, Password Policy, Blue Team, DFIR]
level: Beginner
updated: "2026-12-08"
translation_url: /wiki/ad-fine-grained-password-policy-evidence/
---

**학습 순서** · [AD 보안 그룹 변경]({{ '/ko/wiki/ad-group-membership-evidence/' | relative_url }}) → 실제 적용된 암호 정책 → [AD 계정 잠금]({{ '/ko/wiki/ad-account-lockout-evidence/' | relative_url }}).

## 1. 먼저 계정과 정책 출처를 확인하세요

같은 AD 도메인에 속한 두 직원에게 다른 잠금 설정이 적용될 수 있습니다. 한 명은 암호 정책이 지정된 그룹에 속하고, 다른 한 명에게는 임시 정책이 직접 할당된 상황을 생각해 보세요. 원인을 알려면 **도메인 컨트롤러(DC)**가 각 계정에 대해 계산한 결과와 그 결과를 결정한 입력을 확인합니다.

Active Directory Domain Services(AD DS)에서 적용할 세분화 정책이 없는 일반 도메인 사용자는 **기본 도메인 암호 정책**의 암호·계정 잠금 설정을 따릅니다. **세분화 암호 정책**은 도메인의 Password Settings Container 안에 **암호 설정 개체(Password Settings Object, PSO)**로 저장됩니다. 사용자 개체에 직접 연결하거나 요건을 충족하는 전역 보안 그룹을 통해 적용할 수 있습니다. **조직 구성 단위(OU)**는 디렉터리 개체를 정리하고 그룹 정책 적용 범위를 구성하는 데 쓰입니다. 사용자를 OU로 옮기는 작업 자체로 PSO가 할당되지는 않습니다. 이동과 함께 그룹 멤버십이 바뀌었는지 별도로 확인하세요.

PSO에는 최소 암호 길이, 암호 기록, 잠금 임계값과 잠금 시간 같은 값이 들어 있습니다. AD는 적용할 PSO 하나를 선택하며 여러 PSO의 항목을 섞어 쓰지 않습니다. 일반 도메인 사용자에 적용할 PSO가 있으면 DC는 그 개체를 가리키는 `msDS-ResultantPSO` 값을 계산합니다. 이 장은 일반 AD DS 사용자 계정의 조회를 다룹니다. 로컬 SAM 계정, Microsoft Entra ID의 클라우드 전용 계정, AD의 특수 계정에는 다른 조건이 적용됩니다.

<figure>
  <img src="{{ '/assets/diagrams/ad-fine-grained-password-policy-evidence-ko.svg' | relative_url }}" alt="일반 AD 사용자에 직접 할당된 PSO를 먼저 확인합니다. 없으면 적용 가능한 전역 보안 그룹 PSO를 확인합니다. 같은 후보 집합에서는 우선순위 숫자가 가장 낮은 정책을 선택하며 동률이면 GUID로 결정합니다. 두 후보 집합이 모두 비면 도메인 기본 정책을 확인합니다.">
  <figcaption>우선순위 숫자를 비교하기 전에 후보 집합부터 정합니다. 정책 조회가 실패하면 적용 결과는 확인되지 않은 상태입니다.</figcaption>
</figure>

## 2. 후보를 어떤 순서로 비교하나요?

| 확인한 증거 | 해석 | 이어서 볼 항목 |
|---|---|---|
| 사용자에게 직접 할당된 PSO가 하나 이상 있음 | 직접 할당 후보가 그룹 후보보다 먼저입니다. | 직접 할당된 후보끼리만 우선순위를 비교합니다. |
| 직접 할당은 없고 그룹을 통한 후보가 있음 | 전역 보안 그룹에 연결된 PSO가 후보입니다. | 적용되는 멤버십을 확인합니다. 필요하면 중첩 그룹 경로도 따라갑니다. |
| 선택된 집합에 후보가 여러 개 있음 | `msDS-PasswordSettingsPrecedence` 값이 가장 작은 후보가 선택됩니다. 동률이면 AD의 정렬 기준에 따라 작은 `objectGUID`가 앞섭니다. | 동률은 DC가 계산한 결과로 확인하고 같은 값이 의도된 것인지 살핍니다. |
| 일반 사용자에게 적용되는 PSO가 없음을 확인함 | 도메인 기본 정책을 적용합니다. | 사용자 소속 도메인의 기본 정책과 이를 읽은 DC·시각을 기록합니다. |
| 조회 실패, DC 간 결과 차이, 멤버십 이력 누락 | 증거가 없거나 서로 맞지 않습니다. | 응답 DC와 시각을 적고, 적용 정책을 확정하기 전에 추가 증거를 확보합니다. |

**동작 예시.** 가상의 헬프데스크 전역 보안 그룹에는 우선순위 20, 잠금 임계값 8인 `HelpDesk` PSO가 연결돼 있습니다. 한 직원에게는 승인된 시험 운영을 위해 우선순위 300, 임계값 5인 `Pilot` PSO를 직접 할당했습니다. DC-A에서 `msDS-ResultantPSO`를 읽으면 `Pilot`이 나옵니다. 300이 20보다 크더라도 직접 할당이 먼저입니다. 이 숫자는 가상 예시입니다. 승인된 원복으로 직접 할당을 제거하고 변경이 DC-A에 반영됐으며 다른 후보가 없다면, 다시 조회했을 때 `HelpDesk`가 나옵니다. 복제가 끝나기 전에는 DC-B가 여전히 `Pilot`을 반환할 수 있습니다. 두 결과를 합치지 말고 DC와 조회 시각을 함께 보존하세요.

**오용과 비슷해 보이는 정상 상황.** 승인 없는 정책 변경은 보호 수준을 낮추거나 여러 계정을 잠글 수 있습니다. PSO 값이 그대로여도 직접 할당이나 적용 그룹의 멤버십이 바뀌면 사용자에게 적용될 정책이 달라질 수 있습니다. 승인된 정책 이관이나 복제가 덜 된 DC에서도 비슷한 관측이 나옵니다. 정책 변경 기록만으로 암호 유출이나 계정 사용을 확정할 수는 없습니다.

## 3. 현재 상태를 확보하고 변경 이력 복원하기

아래 PowerShell 명령은 **읽기 전용**입니다. RSAT의 Active Directory 모듈이 설치된 Windows 관리 호스트, 관련 개체와 특성을 읽을 권한이 있는 계정, 사용자 소속 도메인 DC에 대한 연결이 필요합니다. 예시의 DC 호스트명, 도메인 이름, 사용자 SID를 승인된 값으로 바꾸세요. 기본 정책을 조회하기 전에 사용자와 DC가 의도한 도메인에 속하는지 확인합니다. 오류가 났거나 특성을 읽을 권한이 확실하지 않으면 조회 공백으로 기록하세요. 성공한 조회는 DC, UTC 수집 시각, 도메인, 사용자 SID, 정책 이름 또는 DN(디렉터리 내 전체 이름)과 함께 저장합니다.

```powershell
$dc = 'dc01.example.test'
$domain = 'example.test'
# 실행 전에 $userSid에 조회 승인을 받은 도메인 사용자의 SID를 지정합니다.
$user = Get-ADUser -Identity $userSid -Server $dc -ErrorAction Stop -Properties 'msDS-ResultantPSO'
$pso = $user.'msDS-ResultantPSO'
if ($pso) {
    Get-ADFineGrainedPasswordPolicy -Identity $pso -Server $dc -ErrorAction Stop
} else {
    # 조회 권한과 사용자 소속 도메인을 확인한 뒤 사용합니다.
    Get-ADDefaultDomainPasswordPolicy -Identity $domain -Server $dc -ErrorAction Stop
}
```

1. **정책 선택에 사용된 정보를 보존합니다.** 선택된 PSO의 DN과 개체 GUID, 직접 할당 링크, 관련 그룹의 멤버십 경로를 기록합니다. 우선순위와 적용 값, 승인된 기준선을 보존하세요. 정책 이름이 그대로여도 각 설정값은 달라질 수 있습니다. 현재 조회는 한 시점의 상태입니다. 과거 사건은 저장한 스냅샷, DC 로그, 복제 메타데이터와 대조합니다. 복제 메타데이터는 변경의 시작 시점을 찾는 데, 감사 이벤트는 기록된 행위자를 찾는 데 씁니다.
2. **감사 범위를 확인합니다.** DC의 Security 로그에서 **5136**을 수집하려면 ‘디렉터리 서비스 변경 감사’의 성공 감사와 해당 특성 쓰기를 감사하는 SACL이 필요합니다. 실제 환경의 수집 범위를 확인하세요. `msDS-PasswordSettings` 개체에서 `msDS-PSOAppliesTo`, `msDS-PasswordSettingsPrecedence`, `msDS-MinimumPasswordLength`, `msDS-LockoutThreshold` 변경을 조사합니다. `ObjectGUID`, DN, 행위자 SID, 시각, `AttributeLDAPDisplayName`, 작업 유형, 값, `OpCorrelationID`를 보존하세요. 같은 DC의 개체와 특성을 기준으로 이벤트를 묶습니다. 값 교체는 이전 값 삭제와 새 값 추가가 함께 남는 경우가 많고, 링크 변경에는 추가나 제거만 남을 수 있습니다.
3. **그룹 변경을 별도로 추적합니다.** ‘보안 그룹 관리 감사’의 성공 감사가 설정된 관련 DC에서는 전역 보안 그룹의 멤버 추가와 제거를 **4728**, **4729**로 관측할 수 있습니다. 그룹과 멤버의 식별자를 실제 멤버십 경로와 PSO 할당에 대조하세요. 그룹 변경 한 건으로 모든 구성원의 적용 정책이 바뀌었다고 판단할 수는 없습니다. 이벤트가 없으면 감사 정책, SACL, 보존 기간, 전달 누락도 확인합니다.
4. **실제로 바뀐 설정과 영향에 대응합니다.** 관측한 변경을 승인 내역과 대조하고, 해당 작업을 처리한 DC에서 영향을 받은 계정을 확인합니다. 검토를 거쳐 수정하기 전에 원본을 보존하세요. 복제 이후 같은 DC와 관련된 다른 DC에서 적용 정책을 확인하고, 잠금이나 인증 이벤트는 별도 증거로 대조합니다. 정책 선택만 확인할 때에는 암호를 재설정하거나 로그인 실패를 일으킬 필요가 없습니다.

## 4. 오프라인 실습 · 가상 증거 10건

[review-pso.py]({{ '/assets/labs/ad-fine-grained-password-policy-evidence/review-pso.py' | relative_url }}){: download="review-pso.py"}를 사용이 승인된 실습 디렉터리에 저장하세요. Python 3.8 이상이 필요하며 디렉터리나 네트워크에 요청을 보내지 않습니다. 각 예제는 한 DC를 가정한 스냅샷에서 이미 확인한 후보와, 정리된 DC 조회 결과를 입력으로 받습니다. 우선순위가 같을 때 스크립트는 관측된 정책이 최종 후보에 포함되는지 확인합니다. AD의 GUID 순서 계산은 DC에 맡깁니다.

```sh
python3 review-pso.py
python3 review-pso.py --negative-control
```

| 사례 | 기대하는 해석 |
|---|---|
| `default`, `lowest-group` | 적용 PSO가 없음을 확인하면 도메인 기본값으로 진행합니다. 그룹 후보만 있다면 가장 낮은 숫자를 찾습니다. |
| `direct-before-group`, `lowest-direct` | 직접 할당이 그룹 할당보다 먼저입니다. 직접 후보끼리는 가장 낮은 숫자가 우선입니다. |
| `tie-observed`, `tie-unobserved` | 관측된 결과가 최종 후보인지 확인합니다. DC 결과가 없으면 예제에서 선택된 정책을 식별할 수 없습니다. |
| `read-error` | 조회가 실패해 판단 근거가 부족합니다. |
| `empty-with-candidates`, `unexpected-result`, `unexpected-policy-without-candidates` | 조회 결과가 후보 스냅샷과 맞지 않습니다. 수집 범위·시점·누락을 확인합니다. |

첫 명령은 결과 10줄을 출력하고 종료 상태 0을 반환합니다. 두 번째 명령은 `default`의 기대 결과를 일부러 틀리게 설정합니다. 불일치 메시지와 종료 상태 1을 확인하세요. 실행이 안 되면 다운로드 파일 이름, Python 버전, 현재 디렉터리를 확인합니다. 두 명령은 클라우드 Linux의 Python 3.12에서 실행했습니다. PowerShell과 이벤트 수집 절차는 Microsoft 문서로 검토했으며, 실제 AD DS 도메인이나 Windows 이벤트 파이프라인에서 실행하지는 않았습니다.

## 5. 확인 문제와 완료 기준

1. **직접 할당 PSO가 300이고 그룹 PSO가 20이면 무엇이 적용되나요?** 직접 할당 PSO입니다. 후보 집합을 고른 뒤 숫자를 비교합니다.
2. **PSO 이름이 같으면 잠금 설정도 같은가요?** 같은 개체의 특성만 바뀌었을 수 있습니다. 설정값을 비교하고 해당 감사 이벤트를 대조합니다.
3. **DC 조회가 타임아웃됐고 도메인 기본 정책만 확보했다면 무엇을 보고할 수 있나요?** 도메인의 기본 설정과 조회 실패를 별도로 기록합니다. 해당 사용자에게 적용된 정책을 확인하려면 추가 증거가 필요합니다.

열 가지 사례를 설명하고, 짧은 조사 메모에 사용자 SID, 조회한 DC와 시각, 조회 결과, 할당 경로 또는 기본 정책, 남은 증거 공백을 기록하면 실습을 마친 것입니다.

## 공식 참고자료

**2026-12-08 검토.** Microsoft Open Specifications에는 해당 특성 계산에 필요한 과거 Windows Server 2008 기능 수준 조건이 나옵니다. 현재 Windows Server 2016~2025용 설정 문서는 도메인 기능 수준 Windows Server 2012 이상을 사전 요건으로 명시합니다. 읽기 명령은 Windows Server 2025 문서에서 확인했습니다.

- Microsoft Open Specifications. [실제 적용 PSO 선택, 2025년 4월](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/ad735d45-ba6a-42fc-a41c-e91ced8e72d9) · [PSO 스키마](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adsc/1faec8c4-2d58-4b88-8af2-0022a0afe0a3)
- Microsoft Learn, Windows Server 2016~2025. [세분화 암호 정책](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/adac/fine-grained-password-policies)
- Microsoft Learn, ActiveDirectory 모듈. [Get-ADUserResultantPasswordPolicy](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-aduserresultantpasswordpolicy?view=windowsserver2025-ps) · [Get-ADDefaultDomainPasswordPolicy](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-addefaultdomainpasswordpolicy?view=windowsserver2025-ps) · [Get-ADReplicationAttributeMetadata](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-adreplicationattributemetadata?view=windowsserver2025-ps)
- Microsoft Learn, Windows 10 감사 시리즈의 이벤트 참고 문서. [이벤트 5136](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5136) · [보안 그룹 관리 감사](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-security-group-management)
