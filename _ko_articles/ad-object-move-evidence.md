---
title: "Active Directory 객체 이동 조사 · 5139와 그룹 정책 증거"
description: "컴퓨터 객체의 OU 이동을 추적하고, 기록된 작업 주체와 그룹 정책 적용 결과를 구분합니다. 가상 XML 사례 10개를 제공합니다."
category: active-directory
tags: [Active Directory, Windows Security, Group Policy, Audit Logs, Blue Team, DFIR]
level: Beginner
updated: "2026-12-12"
translation_url: /wiki/ad-object-move-evidence/
---

Active Directory에서 워크스테이션의 컴퓨터 객체를 다른 조직 구성 단위로 옮기면 이름과 신원이 유지되더라도 그룹 정책의 적용 범위가 달라질 수 있습니다. 이 장에서는 같은 AD DS 도메인 안에서 컴퓨터 객체 하나를 따라가며 기록된 이동, 이동 후 디렉터리 상태, 워크스테이션이 실제로 적용한 정책을 구분합니다.

[이전 · Active Directory 입문]({{ '/ko/wiki/active-directory-fundamentals/' | relative_url }}) · [관련 · AD 계정 수명 주기]({{ '/ko/wiki/ad-user-account-lifecycle-evidence/' | relative_url }}) · [다음 · AD 복제 조사]({{ '/ko/wiki/ad-replication-change-evidence/' | relative_url }})

## 1. 객체의 신원과 위치를 따로 읽기

- **조직 구성 단위(OU)**는 디렉터리 객체를 묶는 단위입니다. 관리자는 OU 내 관리 권한을 위임하거나 컴퓨터·사용자 설정이 담긴 **그룹 정책 개체(GPO)**를 연결할 수 있습니다. OU와 보안 그룹은 서로 다른 종류의 객체입니다.
- **DN(고유 이름, distinguished name)**은 객체의 위치를 나타냅니다. `CN=WS-014,OU=Managed,DC=lab,DC=example`에서 첫 부분은 객체 이름이고 나머지는 상위 경로입니다. 객체가 이동하거나 이름이 바뀌면 DN도 바뀔 수 있습니다.
- **객체 GUID**(`objectGUID`)는 이동하거나 이름을 바꿔도 같은 객체에 유지되는 식별자입니다. 여러 시점의 자료를 대조할 때는 신뢰할 수 있는 디렉터리 범위 안에서 GUID를 따라갑니다. 새로 만든 객체는 이전 이름을 다시 쓰더라도 별도의 GUID를 받습니다.

| 증거 | 답할 수 있는 질문 | 추가로 확인할 내용 |
| --- | --- | --- |
| DC 보안 이벤트 5139 | 어느 객체가 어디에서 어디로 이동했으며 어떤 신원으로 처리됐나요? | 다른 DC의 현재 상태, 정책 적용 결과 |
| GUID를 대조한 디렉터리 조회 | 수집 시점에 해당 DC가 어떤 위치를 보고했나요? | 작업의 출처와 승인 여부, 다른 DC 및 단말이 관측한 상태 |
| 영향받은 단말의 그룹 정책 결과 | 해당 처리 주기에 단말이 어떤 정책을 적용했다고 보고했나요? | 변경의 승인 여부와 후속 처리 주기의 결과 |

<figure>
  <img src="{{ '/assets/diagrams/ad-object-move-ko.svg' | relative_url }}" alt="5139에서 같은 객체 GUID와 이전·이후 DN을 확인합니다. 조회한 도메인 컨트롤러에서 현재 위치를 확인하고, 단말에서 특정 처리 주기에 적용된 그룹 정책을 확인합니다.">
  <figcaption>GUID로 객체 이동을 추적하고, 정책 적용 결과는 워크스테이션에서 확인합니다. <a href="{{ '/assets/diagrams/ad-object-move-ko.svg' | relative_url }}">다이어그램 원본 열기</a>.</figcaption>
</figure>

## 2. 정상 이동 따라가기

가상 작업표 CHG-5142에 따라 운영자가 UTC 08:00~08:15 사이에 `lab.example` 도메인의 컴퓨터 `WS-014`를 `OU=Migration`에서 `OU=Managed`로 옮긴다고 가정합니다.

1. **동작 기록.** 08:05에 `DC01.lab.example`의 보안 로그에 성공 이벤트 5139가 남습니다. 이 동작은 적용된 디렉터리 감사 정책과 대상 위치의 SACL 범위에 들어 있었습니다.
2. **디렉터리 상태.** 08:08에 DC01에서 GUID로 조회하면 새 DN이 나옵니다. 복제가 도착하기 전에는 다른 DC가 이전 DN을 반환할 수 있습니다. 두 조회에서 사용한 DC와 수집 시각을 각각 남깁니다.
3. **단말 결과.** 08:20에 워크스테이션이 컴퓨터 정책 처리 결과를 보고합니다. 결과 보고서에서 적용된 GPO와 필터에서 제외된 GPO를 확인합니다. 변경의 기대 설정과 비교하고, 특정 통제가 실제로 작동했는지 판단해야 한다면 단말의 설정 상태도 확보합니다.

아래는 가상 이벤트의 일부 XML 필드를 읽기 쉽게 표시한 것입니다. 감사 이벤트는 작업 주체와 이동 대상 객체를 별도 필드에 저장합니다.

```text
EventID       5139
Computer      DC01.lab.example
ObjectClass   computer
ObjectGUID    {459a772a-0040-4b81-86c8-43def3707ae8}
OldObjectDN   CN=WS-014,OU=Migration,DC=lab,DC=example
NewObjectDN   CN=WS-014,OU=Managed,DC=lab,DC=example
SubjectUserSid S-1-5-21-1111-2222-3333-1105
SubjectLogonId 0x2a51
```

## 3. 감사 수집 조건과 해석

이벤트 5139는 변경을 처리한 DC의 **Security** 로그에 Microsoft-Windows-Security-Auditing 공급자가 남깁니다. DC에 **Audit Directory Service Changes** 성공 감사가 적용되는지 확인하세요. **SACL(시스템 액세스 제어 목록)**은 어느 접근을 감사할지 정합니다. Microsoft 문서에 따르면 5139를 수집하려면 대상 위치 객체의 SACL에 해당 클래스에 적용되는 성공 **Create** 감사 항목이 필요합니다. 예를 들어 대상 OU의 **Create Computer objects** 감사가 해당합니다. 모니터링하는 대상 위치마다 상속을 포함해 실제 적용된 설정을 검토합니다. SACL은 동작에 대한 기록 범위를 정하며 이동 권한은 별도입니다.

원본 XML을 보존합니다. DC 식별자, UTC 시각, 레코드 ID, `ObjectClass`, `ObjectGUID`, `OldObjectDN`, `NewObjectDN`, `SubjectUserSid`, `SubjectLogonId`를 확보합니다. 수집된 4624에서 새 로그온의 식별자는 `TargetLogonId`입니다. 같은 DC의 관련 시간대와 부팅 구간 안에서 두 값을 대조합니다. 다른 DC의 로그온 ID만으로 연결할 수는 없습니다. 워크스테이션이나 실제 작업자를 특정하기 전에 로그온 유형과 실제로 수집된 출발지 필드를 확인하세요. `OpCorrelationID`가 있으면 하나의 작업에 속한 Directory Service Changes 이벤트를 묶는 데 활용할 수 있습니다. 객체 GUID나 작업자 의도를 대신하는 값은 아닙니다.

새 위치는 보이는데 이동 이벤트가 없다면 변경을 처리했을 가능성이 있는 DC, 수집과 보존 범위, 감사 정책, 해당 클래스에 적용된 목적지 OU의 SACL을 확인합니다. 이동 후의 상태를 조회할 수 있어도 이동 시점의 감사 기록은 빠져 있을 수 있습니다.

## 4. 블루팀 탐지와 대응

이동 권한을 위임받은 신원이 컴퓨터 객체를 다른 OU로 옮기면 필수 통제가 연결된 경로를 벗어날 수 있습니다. 승인된 이관, 자산 정리, 운영 실수도 같은 경로를 남길 수 있습니다. 민감한 이동 경로나 승인 기록 부재는 조사 단서입니다. 실제로 통제가 꺼졌는지는 해당 정책을 확인해야 합니다.

1. 신뢰하는 Windows 공급자의 Security 로그에서 5139와 조사할 객체 클래스를 선택합니다. 관리·격리처럼 민감한 상위 OU 경로를 목록으로 관리합니다. 디렉터리 DN 규칙을 이해하는 도구로 파싱한 뒤 정확한 상위 경로나 지정한 하위 트리와 비교하세요. 객체 이름에 이스케이프된 쉼표가 들어갈 수 있으며, `Managed`라는 부분 문자열은 `Managed-Old`에도 일치합니다.
2. 포리스트와 객체 GUID, 작업 주체 SID, 기존·새 위치, 시각을 승인 기록과 대조합니다. 정책에 따라 민감한 OU로 **들어온** 이동과 **빠져나간** 이동을 모두 확인합니다. 모르는 경로는 자산 목록 검토 대상으로 보냅니다. 판단을 재현할 수 있도록 원본 기록과 작업표를 함께 남깁니다.
3. 컴퓨터 또는 사용자 정책의 적용 경로를 확인합니다. 사이트, 도메인, OU 계층, Enforced, 상속 차단, 보안·WMI 필터, 단말의 갱신 시점에 따라 적용 결과가 달라질 수 있습니다. 관련 정책 처리 이후에 영향을 받은 Windows 컴퓨터에서 `gpresult`를 수집할 수 있다면 결과 정책을 확인합니다. 컴퓨터·사용자 범위와 수집 권한을 맞추고, 실제 통제 상태가 중요하다면 기대 결과와 단말 설정도 비교합니다.
4. 변경 이력, DC별 조회, 정책 증거를 보존합니다. 디렉터리·워크스테이션 담당자와 작업 의도를 확인하세요. 무단 변경이면 담당자와 영향 범위를 제한하고 승인된 상태로 복구합니다. DN이 원래대로 보이는 시점과 복제·단말 정책 적용이 확인된 시점을 각각 남깁니다.

## 5. 오프라인 방어 검증 실습

본인이 관리하는 워크스테이션이나 실습 환경에서 [Python 실습 파일]({{ '/assets/labs/ad-object-move-lab.py' | relative_url }}){: download="ad-object-move-lab.py" }을 실행하세요. Python 3.10 이상과 표준 라이브러리만 필요합니다. 가상 XML 레코드를 만들어 분류하며, 디렉터리 접속이나 Windows·AD DS·그룹 정책 변경은 없습니다.

```bash
python3 ad-object-move-lab.py
```

클라우드의 Python 3.12.16에서 `10/10 fictional cases matched.`를 확인했습니다. 승인된 이동과 이름에 이스케이프된 쉼표가 있는 이동은 모두 승인 조건에 맞아야 합니다. 격리 OU 이탈과 예상 밖의 작업 주체는 검토 대상으로, 비슷한 이름의 OU는 목록 확인 대상으로 분류됩니다. GUID가 빠졌다면 증거가 부족합니다. 실습은 첫 번째 이스케이프되지 않은 구분자를 찾고 가상 자료의 상위 경로 문자열을 그대로 비교합니다. LDAP DN의 일반적인 동등성 판단이나 실제 작업표 조회는 범위 밖입니다. 가상 승인 목록은 포리스트와 검토 시간대로 미리 좁혀져 있습니다.

오류를 찾아내는지도 확인해 보세요. 복사한 파일에서 `approved = {(LAB_GUID, ACTOR, MIGRATION, MANAGED)}`를 `approved = set()`으로 바꾸면 기존 승인 사례가 실패하고 종료 코드 1이 나와야 합니다. 원본으로 실행하면 다시 열 건이 통과합니다. 실제 수집 자료에서 필드가 비어 있으면 원본 XML 네임스페이스와 이름이 붙은 이벤트 필드가 수집기에 어떻게 매핑됐는지 확인하세요. 필드 누락은 수집 과정에서 생길 수 있습니다. Windows 이벤트 생성과 단말 정책 처리는 공식 문서에서 검토했습니다.

## 6. 확인 문제와 해설

1. **같은 GUID가 서로 다른 DN에 보입니다. 무엇을 알 수 있나요?** 같은 디렉터리 범위에서 같은 객체의 위치나 이름을 서로 다른 상태로 관찰한 것입니다. 이동 이벤트와 DC별 수집 시각을 확인하면 차이를 설명할 수 있습니다.
2. **보안 GPO가 연결된 OU에 컴퓨터가 들어갔다는 5139가 있습니다. 설정이 적용됐나요?** 적용 범위와 필터를 확인하고 해당 컴퓨터의 정책 처리 주기와 결과 설정을 관찰해야 합니다.
3. **다른 DC의 4624에서 같은 16진수 로그온 ID가 보입니다. 작업 주체의 세션인가요?** 해당 5139를 남긴 DC에서 시각과 부팅 구간이 맞는 새 로그온 기록을 찾아 대조해야 합니다.
4. **민감한 OU와 이름이 비슷하면 같은 결과로 분류해도 될까요?** 디렉터리 규칙에 맞게 상위 경로나 하위 트리를 대조합니다. 목록에 없는 경로는 별도 검토가 필요합니다.

**완료 기준.** 가상 사례 열 건을 통과하고 승인 항목 제거 시 실패하는 것을 확인하세요. 가상 이동 이후 정책 적용을 확인하려면 어떤 증거가 더 필요한지 설명할 수 있어야 합니다.

## 공식 참고자료

검토일은 2026-12-12입니다. Microsoft가 문서화한 5139는 이벤트 버전 0이며 최소 OS는 Windows Server 2008입니다. 이 장에서는 해당 이벤트 스키마를 사용하고 그룹 정책은 검토일의 Windows Server 문서를 따릅니다. 이벤트 문서의 최소 버전은 현재 Windows 지원 범위를 뜻하지 않습니다.

- [Microsoft Learn · 이벤트 5139](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5139)
- [Microsoft Learn · Audit Directory Service Changes](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-directory-service-changes)
- [Microsoft Learn · 이벤트 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [Microsoft Learn · 그룹 정책 처리](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-processing)
- [Microsoft Learn · gpresult](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/gpresult)
- [IETF RFC 4514 · LDAP DN 및 이스케이프 규칙, 2006년 6월](https://www.rfc-editor.org/rfc/rfc4514)
