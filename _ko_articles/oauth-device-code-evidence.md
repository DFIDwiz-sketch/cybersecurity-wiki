---
title: "OAuth 디바이스 코드 조사 · 로그인, 세션 출처, 리소스 접근 추적"
description: "디바이스 인가의 기본 흐름을 익히고, Entra의 직접 로그인, 이어받은 세션 정보와 실제 리소스 작업을 구분합니다."
category: cloud
tags: [OAuth 2.0, Microsoft Entra, IAM, Conditional Access, Blue Team, DFIR]
level: Beginner
updated: "2026-12-16"
translation_url: /wiki/oauth-device-code-evidence/
---

로그인 화면이 실제 인증 서비스의 것이고 다단계 인증(MFA)에도 성공했는데, 사용자가 시작하지 않은 요청이 승인되는 경우가 있습니다. 이 장에서는 최초 요청에서 실제 API 작업까지 증거를 따라갑니다. 클라이언트와 인가 서버의 역할이 낯설다면 [OAuth와 OpenID Connect 입문]({{ '/ko/wiki/oauth-oidc-evidence/' | relative_url }})부터 읽어 보세요.

## 1. 화면은 두 곳, 인가 요청은 한 건

OAuth 2.0의 **디바이스 인가 방식(Device Authorization Grant)**은 브라우저가 없거나 입력이 불편한 클라이언트를 위해 마련됐습니다. 회의실 화면을 예로 들어 보죠. **요청 클라이언트**가 먼저 인가를 요청합니다. 사용자는 보통 다른 기기의 브라우저에서 로그인하고 요청을 승인하거나 거부합니다. **인가 서버**는 두 곳에서 이루어진 절차를 연결합니다. API 같은 **리소스 서버**는 이후 액세스 토큰을 받아 실제 접근을 판단합니다.

| 항목 | 어디서 쓰나요? | 무엇을 뜻하나요? |
| --- | --- | --- |
| 사용자 코드(`user_code`) | 사용자에게 표시되며 확인 사이트에서 검토할 때 사용 | 브라우저의 절차를 대기 중인 요청에 연결 |
| 디바이스 코드(`device_code`) | 요청 클라이언트가 보관하며 토큰 엔드포인트에서 결과를 확인할 때 사용 | 클라이언트 쪽에서 대기 중인 요청을 식별하는 값으로, 노출되지 않게 보호 |
| 확인 URI와 유효 시간 | 사용자가 인가 서버의 확인 사이트로 이동. `expires_in`은 대기 중인 코드에 적용 | 확인 장소와 요청이 유효한 시간을 지정 |
| 액세스 토큰과 갱신 토큰 | 발급에 성공하면 최초 요청 클라이언트가 수신. 갱신 토큰 발급은 선택 사항 | 액세스 토큰은 리소스에 제시. 갱신 토큰이 발급됐다면 서버 정책에 따라 새 토큰을 요청할 때 사용 |
| Entra의 최초 전송 방식 | 발급자가 후속 로그인 기록에도 최초 방식 정보를 유지할 수 있음 | 세션의 시작 경로를 나타냄. 현재 요청은 다른 프로토콜을 사용할 수 있음 |

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/oauth-device-code-evidence-ko.svg' | relative_url }}" width="360" height="536" alt="요청 클라이언트가 인가 서버에 대기 요청을 만듭니다. 사용자가 브라우저에서 요청을 확인합니다. 승인되면 인가 서버가 최초 요청 클라이언트에 토큰을 발급하고, 클라이언트는 리소스 API에 액세스 토큰을 제시할 수 있습니다.">
  <figcaption>그림 1. 사용자는 브라우저에서 요청을 확인합니다. 토큰을 받는 쪽은 최초 요청 클라이언트입니다.</figcaption>
</figure>

RFC 8628은 승인 대기, 조회 속도 제한, 거부, 만료를 구분합니다. `authorization_pending`이면 클라이언트는 서버가 알려 준 간격만큼 기다렸다가 다시 조회합니다. 값이 없으면 기본값은 5초입니다. `slow_down`이면 그다음 조회부터 해당 요청의 조회 간격을 5초 늘립니다. `access_denied`나 `expired_token`이면 해당 요청의 상태 조회를 끝냅니다. 이런 프로토콜 결과가 Entra 로그인 내보내기에 각각 기록된다고 단정할 수는 없습니다. 대기 코드와 이미 발급된 토큰의 만료 시간도 따로 계산합니다.

## 2. 정상 사례부터 따라가 봅니다

가상 회사의 회의실 화면이 08:00 UTC에 연결을 요청합니다. 회의실 담당자는 자신이 사용 중인 화면에서 시작한 요청임을 확인하고, 다른 신뢰할 수 있는 기기에서 앱과 계정을 확인합니다. Entra에는 로그인 성공이 기록됩니다. 회의실 화면은 액세스 토큰을 받고, 캘린더 서비스는 08:01 UTC에 해당 회의실의 예약 가능 시간을 읽은 작업을 남깁니다. 등록된 회의실 장비, 승인된 연결 작업 내역, 리소스 감사 기록을 함께 보면 흐름을 설명할 수 있습니다. 브라우저와 최초 요청 클라이언트의 외부 IP가 다를 수 있습니다. IP 차이만으로 정상 연결과 오용을 구별하기는 어렵습니다.

두 화면이 분리되는 특성 때문에 사용자가 다른 주체의 요청을 승인하도록 유도되는 위험도 있습니다. 인증 서비스는 실제 사용자 인증에 성공했더라도, 사용자가 의도한 클라이언트에 연결됐는지는 별개의 문제입니다. MFA 성공 기록을 볼 때도 정책과 세부 정보에 따라 지금 인증 단계를 마쳤는지, 이전에 충족된 인증이 인정됐는지 구분하세요. 이 기록만으로 최초 요청을 보낸 물리적 장비나 사용자의 의도까지 알 수는 없습니다. Microsoft는 2025년 2월 보고서에 이 유형의 오용을 기록했습니다. 해당 보고서는 과거 사례로 읽고, 앱 이름이나 IP, 프로토콜 하나가 일치한다는 이유로 공격 주체를 확정하지 마세요.

## 3. 세 단계에서 각각 증거를 확보합니다

| 확인할 질문 | 보존할 증거 | 판단의 범위 |
| --- | --- | --- |
| 지금 어떤 방식으로 인증됐나요? | 테넌트·사용자 ID, 앱과 리소스 식별자, `AuthenticationProtocol`, UTC 시각, 로그인 결과, 인증·정책 세부 정보 | `deviceCode`는 관측한 인가 방식을 보여 줌. 리소스 작업은 별도 확인 |
| 이 세션은 어떻게 시작됐나요? | `OriginalTransferMethod`, 로그인·세션 식별자, 보존돼 있다면 최초 로그인 기록 | 갱신 요청에도 표시가 이어질 수 있음. 사용자가 다시 코드를 입력했는지는 알 수 없음 |
| 리소스에서 어떤 일이 있었나요? | 서비스 감사의 출처, UTC 시각, 동작·대상·결과, 양쪽에서 같은 의미로 쓰이는 토큰 또는 요청 식별자 | 검증된 연결 키는 해당 경로의 작업을 뒷받침. 비슷한 시각이나 같은 계정은 조사 단서 |

Entra에서는 대화형과 비대화형 사용자 로그인 기록을 모두 확인하세요. 원본 기록과 작업 영역, 테넌트, 대상 기간, 수집 범위, 내보낸 시각을 보존합니다. 빠진 로그 종류나 필드도 적어 두세요. 리소스 감사와 대조할 때는 먼저 양쪽 식별자의 의미와 범위를 확인합니다. Entra의 `CorrelationId`와 리소스의 이름이 비슷한 필드가 서로 다른 요청을 가리킬 수 있습니다. 테넌트, 앱, 리소스, 계정, 작업과 시각으로 후보를 좁힌 뒤 연결 근거를 확인하세요. 코드나 토큰 원문은 티켓이나 실습 자료에 남기지 않습니다.

### Log Analytics에서 조사 후보를 찾기

다음 KQL은 Entra 로그인 두 종류가 작업 영역의 `SigninLogs`와 `AADNonInteractiveUserSignInLogs`로 들어오는 환경에서 사용합니다. 두 테이블에 대한 조회 권한, 필드 존재 여부와 실제 값, 보존 기간을 확인하세요. 테이블 하나가 없다면 남은 테이블을 조회하고 수집 공백을 기록합니다. 현재 인가 방식의 값 `deviceCode`는 Entra 테이블 문서에, 세션의 시작을 나타내는 값 `deviceCodeFlow`는 Microsoft Graph 베타 스키마에 나옵니다. 두 번째 값은 사용 중인 내보내기에서도 같은 형태인지 확인한 뒤 적용하세요. `TimeGenerated`로 작업 영역의 조회 범위를 제한하고 로그인 발생 시각은 `CreatedDateTime`에서 확인합니다. 수집 지연이 있으면 범위를 넓히세요. 아래 식은 조사 대상을 고르는 용도라 출처가 비었거나 알 수 없는 행은 별도 조회해야 합니다.

```kusto
union withsource=SourceTable SigninLogs, AADNonInteractiveUserSignInLogs
| where TimeGenerated >= ago(7d)
| extend Evidence = case(
    AuthenticationProtocol =~ "deviceCode", "direct-device-code",
    OriginalTransferMethod =~ "deviceCodeFlow", "carried-device-code",
    "other")
| where Evidence != "other"
| project CreatedDateTime, TimeGenerated, SourceTable, AADTenantId, UserId,
          AppId, ResourceDisplayName, IPAddress, AuthenticationProtocol,
          OriginalTransferMethod, Evidence, ResultType, ConditionalAccessStatus,
          CorrelationId, SessionId
| order by CreatedDateTime desc
```

성공 행은 **로그인 결과**로 기록합니다. 해당 이벤트의 조건부 액세스 탭을 열어 어떤 정책이 실제로 적용됐는지 확인하세요. 보고 전용 결과는 해당 정책을 적용했다면 어떻게 됐을지 보여 줍니다. 실제 결정은 다른 활성화된 정책의 영향을 받을 수 있습니다. Entra의 인증 흐름 정책은 초기 프로토콜을 추적하는 세션의 후속 요청에도 적용될 수 있습니다. 갱신 요청이 예상과 다르게 차단되면 새 디바이스 인가로 해석하기 전에 최초 전송 방식과 일치한 정책을 확인하세요. KQL은 Microsoft 공식 문서와 대조했으며 Entra 작업 영역에서 실행하지는 않았습니다.

## 4. 조사, 차단, 검증을 이어 갑니다

1. 신뢰할 수 있는 연락 경로로 사용자가 직접 요청했는지, 어떤 승인된 장비에서 언제 시작했는지 확인하세요. 앱과 리소스 ID를 승인된 절차와 대조하고, 사용자 제보는 따로 보존합니다.
2. 의심 세션에 연결되는 리소스 작업이 있는지 확인하세요. 작업, 대상, 결과와 문서로 확인한 연결 키를 대조합니다. 같은 계정의 나중 성공은 다른 세션에서 발생할 수도 있습니다. 근거가 확보된 미승인 작업을 우선 조사하고 수집하지 못한 로그를 표시하세요.
3. 차단이 필요한 근거가 있으면 신원 및 리소스 담당자와 조율합니다. 관련 기록을 먼저 보존하고, 앱 접근 권한과 실제 활동을 확인한 뒤 사고 대응 절차에 따라 세션 취소를 검토하세요. 영향받은 리소스별로 토큰 갱신과 접근 결과를 따로 확인합니다. [Entra 세션 취소 조사]({{ '/ko/wiki/entra-session-revocation-evidence/' | relative_url }})에서 절차를 이어 갈 수 있습니다.
4. 현재 정책과 업무상 예외를 대조합니다. Microsoft는 불필요한 디바이스 코드 흐름 차단을 안내합니다. 허용된 사용처를 파악하고 보고 전용 결과를 검토한 뒤, 운영 환경을 바꾸기 전에 승인된 환경에서 강제 적용과 최소 범위 예외를 시험하세요. 회의실 장비나 기기 등록 과정이 영향을 받을 수 있습니다.

## 5. 승인된 오프라인 실습

[Python 디바이스 코드 실습 다운로드]({{ '/assets/labs/oauth-device-code-evidence.py' | relative_url }})에서 파일을 받아 관리하는 폴더에 저장하고 Python 3.9 이상에서 실행하세요. 여덟 사례는 모두 가상의 관측 자료입니다. 스크립트는 네트워크나 인증을 사용하지 않으며 유효한 코드나 토큰이 들어 있지 않습니다. 실습의 참조 값은 가상 로그 양쪽에서 같은 뜻임이 이미 검증된 비밀이 아닌 연결 키를 가정합니다. `Action`은 리소스 감사에서 관측된 가상의 작업입니다. 실습은 로그인 정책의 결정과 별개로 작업을 연결할 수 있는지 판정합니다.

```sh
python3 oauth-device-code-evidence.py
```

| 사례 | 비교할 점 |
| --- | --- |
| A와 B | 두 사례 모두 리소스 작업과 연결됩니다. A는 직접 디바이스 코드 인가이고 B는 현재 인가 방식이 다르지만 최초 세션 정보를 이어받았습니다 |
| C, E, H | 각각 토큰 참조 값, 테넌트, 사용자가 달라 해당 로그인과 작업을 연결할 수 없습니다 |
| D와 G | 이 자료에는 둘 다 리소스 감사 행이 없습니다. G에서만 디바이스 코드로 시작했다는 증거가 있습니다 |
| F | 디바이스 코드 단서와 토큰 참조 값이 없습니다. 양쪽 참조 값이 모두 비어 있어도 일치로 처리할 수 없습니다 |

예상 결과는 `8/8 synthetic cases matched.`입니다. 파일을 열지 못하면 현재 폴더와 파일명을 확인하세요. 파일을 수정한 뒤 결과가 달라졌다면 표에서 기대하는 증거를 대조하고 다운로드한 원본으로 확인합니다. Python 실습은 가상 기록으로 실행 검증했습니다. 제품에서 별도로 검증할 때는 조직이 승인한 자체 테스트 테넌트와 테스트 계정·기기로 정상 연결과 영향 없는 리소스 읽기를 수행하세요. 로그인 두 종류와 리소스 감사가 내보내지는지 확인하고 실제 정책 적용 결과를 기록합니다. 실사용자의 승인은 시험 자료로 쓰지 않습니다.

## 6. 확인 문제와 완료 기준

1. **현재 인가 방식이 다른데 세션 출처는 `deviceCodeFlow`입니다. 코드를 새로 입력했나요?** 이 값으로는 세션이 시작된 방식까지만 확인할 수 있습니다. 새 코드 입력을 판단하려면 직접 로그인 이벤트나 승인된 기기 기록을 찾아야 합니다.
2. **같은 사용자의 로그인 성공과 API 읽기가 1분 차이입니다. 읽기를 이 세션에 연결할 수 있나요?** 시각은 단서입니다. 양쪽에서 같은 의미로 쓰이는 식별자와 테넌트, 계정, 리소스 맥락을 대조해야 합니다.
3. **보고 전용 정책이 평소 쓰는 회의실 화면을 차단할 것으로 표시했습니다. API 접근이 실제로 중단됐나요?** 활성 정책의 결과와 리소스 감사를 확인해야 합니다. 보고 전용 결과는 영향 평가에 활용합니다.
4. **조회 결과가 0건입니다. 이 흐름을 사용한 적이 없다고 봐도 될까요?** 두 종류의 로그 전송, 시각 범위, 스키마와 실제 필드 값, 보존 범위를 먼저 확인하세요.

토큰을 받는 주체를 설명하고 실습 여덟 건을 재현한 뒤, 작업을 입증하는 데 필요한 자료를 하나 이상 제시할 수 있으면 완료입니다. [Entra 로그인 조사]({{ '/ko/wiki/entra-signin-evidence/' | relative_url }}) 또는 [OAuth 토큰 인트로스펙션]({{ '/ko/wiki/oauth-token-introspection-evidence/' | relative_url }})을 이어서 읽을 수 있습니다.

## 공식 참고자료

검토일 2026-12-16.

- [RFC 8628, 3절과 5절](https://www.rfc-editor.org/rfc/rfc8628.html#section-3) · 2019년 8월. 디바이스 인가 흐름, 상태 조회 간격, 보안 고려 사항.
- [Microsoft Learn 조건부 액세스의 인증 흐름](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-authentication-flows), [인증 흐름 차단 정책](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-authentication-flows) · 2026년 12월 검토. 프로토콜 추적, 기기 등록 영향, 정책 배포 순서.
- [Azure Monitor 대화형 테이블](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs), [비대화형 테이블](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadnoninteractiveusersigninlogs), [Microsoft Graph 베타 로그인 스키마](https://learn.microsoft.com/en-us/graph/api/resources/signin?view=graph-rest-beta) · 2026년 12월 필드 검토. 실제 커넥터 출력은 별도로 확인합니다.
- [Microsoft 위협 인텔리전스 Storm-2372 보고서](https://www.microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign/) · 2025년 2월 조사와 업데이트. 과거 오용 사례이며 최신 제품 권고는 위 정책 문서를 참고하세요.
