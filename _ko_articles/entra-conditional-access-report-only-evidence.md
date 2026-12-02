---
title: "Entra 조건부 액세스 보고 전용 · 정책 평가와 로그인 결과 대조하기"
description: "보고 전용 결과 네 가지를 읽고, 누락된 정책 데이터를 구분하며, 로그인 증거로 배포 영향을 검토합니다."
category: cloud
tags: [Microsoft Entra ID, Conditional Access, Identity, Blue Team, DFIR]
level: Intermediate
updated: "2026-12-03"
translation_url: /wiki/entra-conditional-access-report-only-evidence/
---

로그인은 성공했지만 시험 정책에는 **보고 전용: 실패**가 표시됩니다. 두 관측은 동시에 성립할 수 있습니다. 로그인 결과는 당시 실제로 적용된 제어 아래 어떤 일이 있었는지 보여줍니다. 정책 결과는 정책 하나가 그 로그인을 어떻게 평가했는지 보여줍니다. 배포 영향을 검토할 때는 두 결과와 함께 대상 정책과 사용자 범위가 수집에 포함됐는지 확인합니다.

## 1. 정책의 범위와 제어, 상태 이해하기

**조건부 액세스(CA)**는 로그인 주체, 대상 리소스, 장치나 클라이언트 같은 상황 정보를 평가합니다. **할당과 조건**은 정책이 적용되는 범위를 정합니다. **허용 제어(grant controls)**는 접근을 차단하거나 조건을 요구할 수 있고, **세션 제어**는 허용된 세션의 기능을 제한할 수 있습니다. **켜기(On)** 상태에서는 제어가 시행될 수 있습니다. **보고 전용(Report-only)** 상태는 평가가 가능한 로그인에서 결과를 기록하며, **끄기(Off)** 상태는 정책을 비활성화합니다. 여러 정책이 한 로그인을 평가할 수 있습니다.

| 로그인 보고서의 결과 | Graph v1.0 정책 결과 | 이 정책에서 알 수 있는 사실 |
| --- | --- | --- |
| 보고 전용: 성공 | `reportOnlySuccess` | 조건이 일치했고 필요한 제어가 충족됐습니다. 이미 있는 MFA 클레임으로 충족할 수 있습니다 |
| 보고 전용: 실패 | `reportOnlyFailure` | 조건은 일치했지만 제어를 충족하지 못했거나 정책이 차단을 요구했습니다 |
| 보고 전용: 사용자 작업 필요 | `reportOnlyInterrupted` | 조건이 일치했으며 시행했다면 사용자 작업이 필요합니다 |
| 보고 전용: 적용되지 않음 | `reportOnlyNotApplied` | 정책의 범위나 조건에 해당하지 않았습니다. 구체적인 이유를 확인하세요 |
| 정책 배열 필드 생략 | 확인할 필드 없음 | 이 사본에서는 정책 데이터가 보이지 않습니다. API 권한, 요청한 필드와 내보내기 범위를 확인합니다 |

`success`, `failure`, `notApplied`는 보고 전용 값과 구분되는 정책별 기록입니다. Graph 스키마의 `notEnabled`는 비활성화 상태입니다. 알 수 없는 값은 별도로 확인합니다. 정책 결과를 정확히 읽었더라도 그 결과가 설명하는 대상은 개별 정책입니다.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/entra-conditional-access-report-only-ko.svg' | relative_url }}" alt="한 로그인 기록에서 실제 결과와 정책별 평가를 나누어 읽고 대상 정책 ID의 평가를 실제 결과와 대조합니다.">
  <figcaption>실제 로그인 상태 옆에 대상 정책의 평가를 놓고 비교하세요. 표시 이름이 같아도 정책 ID는 다를 수 있습니다.</figcaption>
</figure>

## 2. 정상 시험 로그인 따라가기

**가상 예시**에서 재무 부서 시험 사용자가 테스트 리소스에 로그인합니다. 사용자와 리소스는 MFA를 요구하는 보고 전용 정책의 범위에 있습니다. 기존 세션에 요구 조건을 충족하는 MFA 클레임이 없고, 제어를 충족하려면 사용자가 조작해야 합니다. 이때 정책 결과는 `reportOnlyInterrupted`입니다. 기존에 시행 중인 정책이 이 요청을 허용한다면 시험 정책으로 새 MFA 인증을 요청하지 않아도 로그인은 성공할 수 있습니다. 같은 시험에서 이미 유효한 MFA 클레임이 있는 다른 로그인은 새 인증 요청 없이 `reportOnlySuccess`로 평가될 수 있습니다. 새 인증이 있었다고 기록하기 전에 인증 세부 정보를 확인하세요.

장치 규정 준수 시험에서 장치가 요건을 충족하지 못했다면 `reportOnlyFailure`가 나올 수 있습니다. 기존 시행 정책이 로그인을 차단했다면 그 정책의 행과 실제 오류를 따로 확인합니다. 실제 로그인이 성공했다면 보고 전용 실패는 배포 시 영향을 받을 수 있다는 신호입니다. 여러 사용자가 같은 문제를 겪는다면 장치 준비 상태, 잘못된 할당, 수집 실패를 확인하세요. 예상치 못한 제외나 정책 변경도 적용 범위에 공백을 만들 수 있습니다. 로그인 성공 한 건만으로 사용자가 의도적으로 제어를 피했다고 판단하기 어렵습니다.

Microsoft 문서에는 두 가지 제약이 있습니다. **사용자 작업(User Actions)** 범위를 사용하는 정책은 보고 전용 평가 대상에서 제외됩니다. 또한 규정 준수 장치를 요구하는 보고 전용 정책은 macOS, iOS 및 Android에서 평가 과정에 장치 인증서 선택을 표시할 수 있습니다. 장치 규정 준수의 실제 시행과는 다른 동작입니다. 시험 계획에서 플랫폼 영향을 함께 고려하세요.

## 3. 블루팀의 수집·탐지·대응

1. **로그인 기록을 확보합니다.** 승인된 테넌트의 Entra 관리 센터에서 로그인 시각을 UTC로 기록하고, 로그인 또는 요청 ID, 상관관계 ID, 사용자 ID, 클라이언트 앱 ID, 리소스 ID와 로그인 유형을 보존합니다. 실제 로그인 결과와 오류, 조건부 액세스 요약, 각 정책 행은 따로 기록합니다. 클라이언트 앱과 액세스를 요청한 리소스는 다를 수 있습니다. 정책 범위가 불분명하면 대상 리소스 정보와 이벤트 세부 정보를 확인하세요.
2. **사건 시각의 정책을 확인합니다.** 정책 ID와 상태, 적용 대상과 제외 대상, 리소스, 플랫폼·클라이언트 조건과 제어를 기록합니다. 설정이 바뀌었다면 관리자 감사 로그와 승인된 변경 기록을 사건 시각에 맞춥니다. 현재 설정만으로 과거 로그인을 설명하기 어렵습니다. 승인된 조사자만 원본을 열 수 있게 하고 조사 메모에는 토큰이나 불필요한 사용자 정보를 적지 않습니다.
3. **내보내기 범위를 확인합니다.** Microsoft는 Graph v1.0의 `/auditLogs/signIns`에 로그인 목록 읽기용 `AuditLog.Read.All`과 별도의 조건부 액세스 읽기 권한을 명시합니다. 예를 들어 `Policy.Read.ConditionalAccess`는 정책 행을 볼 수 있는 문서화된 애플리케이션 권한 중 하나이며, 위임 호출자의 사용자 계정에도 Security Reader처럼 지원되는 역할이 필요합니다. 라이선스, 보존 기간, 응답에 요청한 필드와 페이지 누락 여부를 확인합니다. 정책 결과 열거값을 읽을 때는 `Prefer: include-unknown-enum-members` 헤더를 보냅니다. CA 읽기 권한이 없으면 `appliedConditionalAccessPolicies`가 생략될 수 있습니다. 누락을 해석하기 전에 포털이나 승인된 다른 수집 결과와 대조하세요. 배열에 대상 정책 ID가 없다면 이 응답에 일치하는 행이 없었다는 사실까지 확인됩니다.
4. **시험 결과를 집계합니다.** 조사 기간을 명시하고 해당 로그인들을 정책 ID, 대상 리소스, 로그인 유형, 시험 사용자 그룹으로 나눕니다. 보고 전용 결과와 확인할 수 없는 행, 알 수 없는 결과를 별도로 셉니다. 로그인 건수인지 고유 사용자 수인지 표시하세요. 정책이 적용돼야 할 경우와 적용되지 않아야 할 경우를 모두 확인합니다. 대상 그룹에서 `reportOnlyNotApplied`가 예상보다 자주 나타나면 같은 시기의 정책 변경과 범위 조건을 먼저 확인합니다.
5. **조치한 뒤 검증합니다.** 승인된 할당과 장치 준비 상태, 변경 이력에 결과를 대조하고 이유를 알 수 없는 제외나 수집 공백을 해결합니다. Microsoft는 기존 제어를 유지한 채 새 보고 전용 정책을 시험하는 방식을 권합니다. 기존 정책을 켜기에서 보고 전용으로 바꾸면 그 정책의 시행이 중단됩니다. 배포할 때는 승인된 시험·복구 절차를 따르고 실제 시행 결과를 확인합니다. 리소스 접근이 쟁점이라면 리소스 쪽 기록도 별도로 대조합니다.

**What If** 도구는 입력한 조건을 바탕으로 정책을 시뮬레이션합니다. 범위를 검토할 때 도움이 되지만 과거 로그인 기록이 아니며 서비스 종속성은 평가하지 않습니다. 실제 출처에서 확보한 보고 전용 행은 당시 로그인에서 관측한 평가입니다. 시행 뒤 사용자의 행동까지 달라졌을 때도 결과가 같을지는 실제 배포 자료로 확인해야 합니다.

## 4. 승인된 오프라인 실습 · 가상 로그인 9건

<a href="{{ '/assets/labs/review_conditional_access.py' | relative_url }}" download>review_conditional_access.py</a>를 내려받아 별도 작업 디렉터리에서 Python 3으로 실행합니다. 정책 ID로 가상의 Graph 형태 기록을 비교합니다. 자격 증명, 네트워크, 테넌트 설정 변경은 필요 없습니다.

~~~bash
python3 review_conditional_access.py
~~~

| 사례 | 예상 관측 |
| --- | --- |
| `satisfied`, `failed-preview`, `needs-action`, `not-applied` | 로그인은 모두 성공했고 보고 전용 평가가 네 가지로 나뉨 |
| `denied-elsewhere` | 대상 정책의 보고 전용 평가는 충족됐지만 실제 로그인에 오류가 있음 |
| `enforced-failure` | 실제 로그인 오류와 대상 정책의 실패가 함께 기록됨 |
| `omitted-array`, `same-name-other-id`, `future-enum` | 정책 필드 생략, 대상 ID의 행 부재, 알 수 없는 결과를 각각 표시 |

마지막에 `9 controls passed.`가 표시됩니다. 실패하면 출력값을 표와 대조하고 내려받은 파일을 확인하세요. `53003`은 실습에서 조건부 액세스 차단을 나타내는 가상 오류입니다. 오류 코드만으로 어느 정책이 차단했는지 결정할 수 없다는 점을 보여줍니다. 클라우드 Linux의 Python 3.12.16에서 가상 비교를 실행했습니다. 포털 접근과 Graph 호출, 실제 테넌트의 시행 동작은 공식 문서로 검토했습니다.

## 5. 확인 문제와 완료 기준

- **`reportOnlyFailure`인데 로그인은 성공했습니다. 그 정책이 막은 건가요?** 정책이 제어를 충족하지 못했다고 평가한 것입니다. 실제 접근 결정은 시행 정책 행과 로그인 결과로 확인합니다.
- **`reportOnlySuccess`는 새 MFA 인증을 입증하나요?** 이미 있던 MFA 클레임으로 조건을 충족할 수 있습니다. 로그인 인증 세부 정보와 수집 범위를 확인하세요.
- **필드 생략과 `reportOnlyNotApplied`는 같은가요?** 필드 생략은 정책 데이터가 보이지 않는 상태입니다. 후자는 수집된 정책 행에 기록된 평가입니다.
- **표시 이름이 같으면 같은 정책인가요?** 정책 ID로 연결하고 정책 변경이나 재생성 여부를 확인합니다. 실습에는 이름이 같은 다른 정책이 있습니다.

**완료 기준.** 9건을 실행합니다. 가상의 배포 보고에 실제 로그인 결과 하나, 개별 정책 평가 하나, 수집 제약 하나를 기록하고 어떤 추가 증거가 배포 판단을 바꿀지 설명합니다.

[이전 · Entra 로그인 증거]({{ '/ko/wiki/entra-signin-evidence/' | relative_url }}) · [다음 · Entra 세션 취소 증거]({{ '/ko/wiki/entra-session-revocation-evidence/' | relative_url }})

## 공식 참고자료

2026년 12월 3일 검토했습니다. Entra 문서는 검토 시점의 클라우드 서비스에 관한 자료이며 Graph는 v1.0을 기준으로 합니다.

- Microsoft Learn의 [보고 전용 정책 영향 분석](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-report-only)(2026년 6월)과 [조건부 액세스 문제 해결](https://learn.microsoft.com/en-us/entra/identity/conditional-access/troubleshoot-conditional-access).
- Microsoft Learn의 [Graph v1.0 로그인 목록](https://learn.microsoft.com/en-us/graph/api/signin-list?view=graph-rest-1.0)과 [appliedConditionalAccessPolicy](https://learn.microsoft.com/en-us/graph/api/resources/appliedconditionalaccesspolicy?view=graph-rest-1.0)(정책 리소스 문서 2025년 12월).
- Microsoft Learn의 [What If 도구](https://learn.microsoft.com/en-us/entra/identity/conditional-access/what-if-tool)와 [조건부 액세스 보고서 통합 문서](https://learn.microsoft.com/en-us/entra/identity/conditional-access/howto-conditional-access-insights-reporting).
