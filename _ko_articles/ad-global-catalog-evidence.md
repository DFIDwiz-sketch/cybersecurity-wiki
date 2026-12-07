---
title: "Active Directory 글로벌 카탈로그 · 조회 결과가 누락되는 이유"
description: "글로벌 카탈로그와 도메인 조회를 비교하고 가상 사례 9건으로 누락된 객체와 속성을 판독합니다."
category: active-directory
tags: [Active Directory, LDAP, Global Catalog, Blue Team, DFIR]
level: Beginner
updated: "2026-12-08"
translation_url: /wiki/ad-global-catalog-evidence/
---

**학습 순서** · [Active Directory 기초]({{ '/ko/wiki/active-directory-fundamentals/' | relative_url }}) → 글로벌 카탈로그 증거 → [AD 복제 증거]({{ '/ko/wiki/ad-replication-change-evidence/' | relative_url }}).

한 도메인에서 찾은 사용자에게 분류 값이 있는데 포리스트 전체를 정리한 보고서에는 값이 비어 있습니다. 다른 보고서에는 그 사용자 자체가 없습니다. 각 보고서가 어느 LDAP 접속 지점을 썼고, 검색 필터가 어떤 속성을 요구했으며, 해당 조회에서 그 속성을 볼 수 있었는지부터 확인하세요.

## 접속 지점마다 어떤 데이터가 보이나요?

Active Directory Domain Services(AD DS)의 **포리스트**는 스키마를 공유하는 도메인의 집합입니다. **이름 지정 컨텍스트(naming context)**는 조회와 복제 범위를 갖는 디렉터리 파티션입니다. **글로벌 카탈로그(GC)**는 포리스트의 도메인·스키마·구성 파티션을 검색하는 읽기 전용 LDAP 뷰입니다. GC 뷰에 포함되는 속성은 **부분 속성 집합(PAS)**으로 정합니다. GC 서버도 도메인 컨트롤러(DC)입니다. 같은 서버라도 일반 LDAP 접속 지점과 GC 접속 지점이 제공하는 조회 범위가 다릅니다.

<figure>
  <img src="{{ '/assets/diagrams/ad-global-catalog-evidence-ko.svg' | relative_url }}" alt="포리스트 범위의 글로벌 카탈로그에서 알려진 객체를 찾습니다. 빠진 속성의 스키마를 확인한 뒤, 객체가 속한 도메인의 DC에서 범위를 좁혀 값을 검증합니다.">
  <figcaption>GC로 객체의 위치를 찾고, 객체가 속한 도메인에서 값을 확인합니다. 두 결과를 연결할 때는 객체 식별자를 사용하세요.</figcaption>
</figure>

| 증거 | 쓰임새 | 판단 한계 |
|---|---|---|
| GC LDAP TCP 3268 또는 TLS를 쓰는 GC 3269 | 지정한 검색 기준과 범위에서 GC에 보이는 속성으로 포리스트의 객체를 찾음 | 다른 도메인의 객체는 부분 복제본으로 보일 수 있습니다. 객체가 반환돼도 요청한 속성이 빠질 수 있습니다. |
| 도메인 LDAP TCP 389 또는 TLS를 쓰는 LDAP 636 | 알려진 객체가 속한 도메인의 전체 복제본을 가진 DC에서 그 객체를 확인 | 호출자 권한, 속성의 특성, 복제본 상태에 영향을 받습니다. 포트 번호만으로 암호화나 bind 보호를 확인할 수 없습니다. |
| 스키마의 `attributeSchema` 항목 | 속성이 포리스트 PAS에 속하는지 확인 | 조사 대상 포리스트의 실제 스키마를 읽습니다. 복제나 조회에 다른 제약이 걸린 속성도 있습니다. |
| RootDSE | 응답 DC, 스키마·기본 이름 지정 컨텍스트, 제공되는 경우 GC 준비 여부 확인 | 준비됐다고 관련 변경을 모두 받았다는 뜻은 아닙니다. 사용한 접속 지점도 기록하세요. |

스키마에서 `isMemberOfPartialAttributeSet`이 TRUE이거나 `systemFlags`에 `FLAG_ATTR_REQ_PARTIAL_SET_MEMBER`(`0x2`)가 있으면 해당 속성은 PAS에 속합니다. GC의 부분 뷰에서 GC에 없는 속성을 조건으로 비교하면 일치하지 않을 수 있고, 반환 항목에 그 속성을 요청해도 결과에서 빠질 수 있습니다. **검색 필터**는 어떤 객체를 고를지, **반환 속성 목록**은 선택된 객체에서 어떤 값을 받을지 정합니다. 읽기 전용 도메인 컨트롤러(RODC)의 GC 뷰에는 필터링된 속성 집합에 따른 제약도 있습니다. 연결 속성과 계산 속성에는 별도 규칙이 있으므로 이 장에서는 다른 도메인에 있는 객체의 가상 단일 값 속성을 사용합니다.

## 정상적인 도메인 간 조회를 따라갑니다

승인된 인벤토리 작업이 `root.example`의 GC에서 `branch.root.example`의 알려진 시험 객체 한 건을 찾습니다. 해당 객체의 위치를 나타내는 DN(고유 이름)과 두 뷰에서 객체를 식별할 수 있는 `objectGUID`가 반환됩니다. 이때 가상 분류 속성 `labAuditTier`도 요청했지만 GC 결과에는 나오지 않습니다. 스키마에 따르면 이 속성은 PAS 밖에 있습니다. `branch.root.example`의 전체 도메인 복제본을 가진 DC에서 같은 객체를 조회하면 동일한 GUID와 `labAuditTier=standard`가 반환됩니다.

이제 같은 GC의 부분 뷰에서 검색 필터가 `labAuditTier`의 값을 *필수 조건*으로 삼는 상황을 생각해 보세요. 원래 도메인 DC에 값이 있어도 GC 검색 결과에서 객체 전체가 빠질 수 있습니다. 처음 사용한 필터와 반환 속성 목록을, 객체의 신원만 확인한 성공 조회와 대조합니다. 표시 이름은 같은데 GUID가 다르다면 값을 비교하기 전에 어느 객체가 조사 대상인지 확인하세요.

## 블루팀 수집·탐지·대응

1. **조회 조건을 보존합니다.** 애플리케이션이나 수집기, 확인 가능한 인증 주체, 응답 서버와 포트, UTC 시각, 검색 기준 DN과 범위, 필터와 요청 속성, 결과 코드와 건수, 마지막 페이지까지 받았는지를 기록합니다. GUID, DN, 소속 도메인도 보존합니다. 조회 원문과 결과에 개인정보가 포함될 수 있으므로 접근을 제한합니다.
2. **다른 가능성을 순서대로 확인합니다.** 검색이 정상적으로 끝났고 의도한 파티션이 범위에 있는지 확인합니다. 누락된 속성이 필터 조건에 쓰였는지, 반환 목록에만 있었는지 구분하고 스키마를 확인합니다. 가능하면 같은 승인된 신원으로 소속 도메인에서 알려진 객체 한 건을 기준 범위(base scope)로 조회합니다. PAS에 속하는데 값이 뜻밖에 없거나 다르면 접근 제어, 복제 상태, 해당 DC에서 보이는 스키마, 수집 시각을 대조합니다. 빈 결과만으로 삭제됐다고 판단하지 않습니다.
3. **예상하지 못한 읽기와 변경을 조사합니다.** 정찰성 조회가 승인된 인벤토리 작업과 비슷하게 보일 수 있습니다. 요청 주체, 출발지, 범위, 빈도, 결과 크기를 알려진 앱과 비교합니다. 디렉터리 서비스 진단 로깅과 관련 임계값이 설정돼 있었다면 응답 DC의 이벤트 **1644**에 조건을 충족한 검색이 남을 수 있습니다. 진단 로그는 일부 검색만 기록하므로 빈 로그로 활동이 없었다고 결론 내릴 수 없습니다. PAS 스키마가 예상 밖에 바뀌었다면 디렉터리 서비스 변경 감사와 해당 쓰기 SACL이 설정된 경우 보안 이벤트 **5136**에서 객체·속성 변경을 확인할 수 있습니다. 변경 승인과 복제 상태를 함께 대조하세요. PAS 확대는 데이터가 복제되는 범위를 바꾸므로 승인 전에 데이터 소유자, 민감도, 권한 및 의존 시스템을 확인합니다.
4. **어디까지 확인했는지 보고합니다.** 한 접속 지점에서만 빠졌는지, 해당 뷰에서 제외됐는지, 접근할 수 없었는지, 페이지나 수집 범위가 불완전해 검증하지 못했는지 구분합니다. 소속 도메인에서 재조회해 현재 상태를 확인할 수 있습니다. 과거 상태를 조사한다면 당시 시간대의 복제 증거와 설정·감사 타임라인을 함께 봅니다.

## 오프라인 실습 · 가상 비교 9건

[review-gc-evidence.py]({{ '/assets/labs/ad-global-catalog-evidence/review-gc-evidence.py' | relative_url }}){: download="review-gc-evidence.py"}를 학습 디렉터리에 저장하고 Python 3.8 이상에서 실행합니다. 다른 도메인의 객체, 일반 속성, 두 읽기 전용 조회 결과를 이미 추출했다고 가정한 가상 입력입니다. 실제 DN이나 GUID가 없으며, LDAP에 연결하거나 인증하거나 스키마를 변경하지 않습니다.

```sh
python3 review-gc-evidence.py
```

| 사례 | 기대하는 결론 |
|---|---|
| `matched`, `same-name-different-id` | 신원이 같은 객체끼리만 값의 일치를 확인합니다. |
| `outside-pas`, `filter-outside-pas` | 객체는 나오고 값만 빠질 수 있습니다. 그 값을 조건으로 요구하면 GC 부분 뷰에서 객체도 빠질 수 있습니다. |
| `incomplete-page`, `gc-object-missing` | 검색 미완료와 완료된 검색에서 객체가 빠져 추가 조사가 필요한 경우를 구분합니다. |
| `stale-or-context-mismatch`, `pas-member-missing`, `neither-returned-value` | 복제본과 조회 조건을 비교합니다. 가시성이나 다른 원인을 확인하기 전에는 값이 관측되지 않았다고 기록합니다. |

출력 9줄과 종료 코드 0을 확인하세요. 실패 대조군은 복사본에서 `matched`의 기대 결과를 `different-objects`로 바꿈으로써 불일치 메시지와 0이 아닌 종료 코드를 확인합니다. 실행이 시작되지 않으면 디렉터리와 Python 버전을 확인하세요. **실행 검증 범위** · 클라우드 Linux의 Python 3.12에서 가상 비교와 실패 대조군을 실행했습니다. Active Directory, 스키마와 이벤트 동작은 Microsoft 공식 문서로 검토했습니다.

## 확인 문제와 완료 기준

1. **GC에 DN과 GUID는 있지만 소속 도메인 DC에서 보이는 속성이 빠졌습니다. 무엇부터 확인하나요?** 조회 범위와 요청 속성을 확인한 뒤 실제 PAS, 응답 DC, 권한을 확인합니다.
2. **PAS 밖의 속성을 필터에 넣는 것과 반환 목록에 넣는 것은 어떻게 다른가요?** 필수 필터 조건이면 객체가 아예 빠질 수 있습니다. 반환 목록에만 있으면 객체는 보이고 해당 값만 빠질 수 있습니다.
3. **표시 이름은 같지만 GUID가 서로 다른 결과를 복제 지연으로 보면 되나요?** 우선 의도한 객체를 식별합니다. 이 경우 조회 결과는 서로 다른 두 신원을 가리킵니다.

가상 사례 9건을 설명하고, 두 접속 지점과 조회 범위·신원·누락 이유를 구분해 타임라인에 적으면 실습을 완료한 것입니다.

## 공식 참고자료

**2026-12-08**에 검토했습니다. 2025년 4월 MS-ADTS 글로벌 카탈로그 절은 AD DS의 조회 범위를 설명합니다. Windows Server 진단 문서는 관련 DC 로깅, 감사 정책, 임계값이 설정된 범위에 적용합니다.

- [Microsoft Open Specifications · GC 뷰](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/54fb1015-3590-44e2-b4a1-b6bf4abaf7ba)
- [Microsoft Open Specifications · 스키마 속성과 PAS](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/cf133d47-b358-4add-81d3-15ea1cff9cd9)
- [Microsoft Learn · 글로벌 카탈로그 검색](https://learn.microsoft.com/en-us/windows/win32/ad/searching-global-catalog-contents)
- [Microsoft Learn · LDAP와 GC 포트](https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/service-overview-and-network-port-requirements)
- [Microsoft Learn · RootDSE](https://learn.microsoft.com/en-us/windows/win32/adschema/rootdse)
- [Microsoft Learn · LDAP 진단 이벤트 1644](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/event1644reader-analyze-ldap-query-performance)
- [Microsoft Learn · 감사 이벤트 5136](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5136)
