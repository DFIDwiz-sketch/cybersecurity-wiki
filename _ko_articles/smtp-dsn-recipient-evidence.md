---
title: "SMTP 배달 상태 알림(DSN) · 수신자별 결과 대조하기"
description: "DSN의 기계 판독용 MIME 부분을 읽고 재시도 여부와 진단 코드를 구분한 뒤 신뢰하는 메일 전송 기록과 대조합니다."
category: network
tags: [Email Security, SMTP, MIME, Blue Team, DFIR]
level: Beginner
updated: "2026-12-05"
translation_url: /wiki/smtp-dsn-recipient-evidence/
---

실패 알림 한 통에는 같은 메일의 수신자가 여럿 들어 있을 수 있고, 수신자마다 결과도 다를 수 있습니다. 메일 제목은 요약으로 보고, 원본에서 기계가 읽는 부분을 찾아 수신자별로 정리한 뒤 메일 시스템에서 해당 발송 건을 확인해 보세요.

[이전 글 · SMTP 전송 증거]({{ '/ko/wiki/smtp-delivery-evidence/' | relative_url }}) · [다음 글 · Authentication-Results의 출처 조사]({{ '/ko/wiki/mail-authentication-results-evidence/' | relative_url }})

## 1. 지금 읽는 기록은 무엇인가요?

**배달 상태 알림(Delivery Status Notification, DSN)**은 이전 메일 전송 건의 결과를 전달하는 별도의 메시지입니다. 실패 알림은 흔히 **반송 메일** 또는 **NDR(Non-Delivery Report)**이라고 부릅니다. 공급자마다 화면에 보이는 형식은 다를 수 있습니다. 서버 로그의 동기식 `550` 응답은 전송 한 구간에서 특정 SMTP 명령에 대한 답입니다. DSN은 **메일 전송 에이전트(MTA)**가 나중에 생성할 수 있는 보고입니다. 한 서버가 메시지를 수락한 뒤 후속 배달 단계에서 실패하는 경우도 있습니다.

RFC 3464의 일반 DSN은 `report-type=delivery-status`가 붙은 `multipart/report` MIME 컨테이너를 사용합니다. RFC 6522가 이 보고서 컨테이너를 정의합니다. 첫 부분은 사람이 읽는 설명이고, 두 번째 일반 DSN 부분은 `message/delivery-status`입니다. 선택적인 세 번째 부분에는 원본 메시지나 원본 헤더가 들어갈 수 있습니다. 기계 판독용 부분에서는 메시지 전체에 적용되는 블록 다음에 수신자별 블록들이 빈 줄로 구분되어 나옵니다. 한 수신자의 필드를 다른 수신자에 적용하면 안 됩니다. RFC 6533은 `message/global-delivery-status` 같은 국제화 형식도 정의합니다. 실제 MIME 유형과 분석 도구의 지원 범위를 확인하세요.

<figure>
  <img src="{{ '/assets/diagrams/smtp-dsn-recipient-evidence-ko.svg' | relative_url }}" width="354" height="280" alt="원본의 최상위 MIME 보고서에서 수신자별 Action과 Status를 확보합니다. 신뢰하는 메시지 추적과 큐 기록으로 결과를 대조합니다.">
  <figcaption>형식이 맞는 보고서에서도 발송 건과 배달 상태는 전송 기록으로 별도 확인합니다.</figcaption>
</figure>

| 필드 또는 식별자 | 확인할 위치 | 읽는 방법 |
| --- | --- | --- |
| `Reporting-MTA` | 메시지 공통 블록 | 보고서가 주장하는 보고 MTA입니다. 원격 진단을 반환한 서버와 다를 수 있습니다. 출처는 독립적인 로그로 확인합니다. |
| `Original-Envelope-Id` | 메시지 공통 블록의 선택 필드 | 수집돼 있다면 원래 봉투의 전송 건을 찾는 키입니다. 원본 헤더의 `Message-ID`나 DSN 자체의 `Message-ID`는 별도의 식별자입니다. |
| `Original-Recipient`와 `Final-Recipient` | 수신자별 블록에서 원래 주소는 선택, 최종 주소는 필수 | 둘 다 있으면 별도로 기록합니다. 보고 시스템에 도착하기 전에 주소가 바뀌었을 수 있습니다. `Final-Recipient`는 보고된 주소이며, 사람이 메일을 봤다는 증거는 아닙니다. |
| `Action`과 `Status` | 수신자별 필수 필드 | `Action`은 보고 MTA가 한 조치, `Status`는 해당 결과의 확장 상태 코드입니다. 반드시 두 값을 함께 남깁니다. |
| `Remote-MTA`, `Diagnostic-Code`, `Will-Retry-Until` | 수신자별 선택 필드 | 원격 서버와 진단문이 있으면 함께 기록합니다. `Will-Retry-Until`은 지연 보고에만 들어갈 수 있는 예상 기한입니다. 이후에 실제로 재시도했는지는 별도 기록으로 확인합니다. |

두 시스템이 SMTP DSN 확장을 지원하면 `EHLO` 응답에 `DSN`이 표시됩니다. 보내는 클라이언트는 `MAIL FROM`에 `ENVID`와 `RET`를 넣어 전송 건 식별자와 반환 내용의 범위를 요청할 수 있습니다. `RCPT TO`의 `ORCPT`와 `NOTIFY`는 원래 수신자 정보와 해당 수신자의 알림 조건을 전달합니다. 실제 추적에서 이 필드들은 없어도 될 수 있는 부가 증거입니다. 한 구간의 DSN 지원이 이후 모든 구간의 지원, 로그 보존 또는 보고서 도착까지 보장하지는 않습니다.

## 2. Action과 Status를 같이 읽으세요

| Action | 보고서가 주장하는 결과 | 판단 한계 |
| --- | --- | --- |
| `delivered` | 해당 주소로 배달했다고 보고합니다. | 메일링 리스트를 확장하는 시스템까지의 전달도 포함될 수 있습니다. 사람이 열람했는지는 알 수 없습니다. |
| `delayed` | 보고 MTA가 계속 시도할 예정입니다. | 실제 경과는 후속 큐 기록 또는 이후 알림을 확인합니다. |
| `failed` | 보고 MTA가 이 수신자에 대한 시도를 중단했습니다. | 임시 실패가 재시도 기간을 넘겼다면 원인 상태는 여전히 `4.x.x`일 수 있습니다. |
| `relayed` | 성공 DSN 발행을 책임지지 않는 환경으로 전달했습니다. | 최종 배달 여부를 이 보고서만으로 알 수 없습니다. |
| `expanded` | 한 수신자 주소를 여러 주소로 확장했습니다. | 최종 상태가 아닙니다. 확장 후 단계의 배달 문제가 다시 보고될 수 있습니다. |

확장 상태 코드의 첫 숫자는 성공(`2.x.x`), 지속된 임시 실패(`4.x.x`), 영구 실패(`5.x.x`) 같은 범주를 나타냅니다. 구체적인 코드 의미는 IANA 등록부에서 확인하세요. 원격 진단문에는 별도 코드나 자유 형식 설명이 들어갈 수 있습니다. 수신자별 `Status`와 진단문을 구분해 보존하고, 그것을 생성한 제품과 전송 단계를 확인합니다. 보고 MTA가 이미 시도를 끝냈다면 상태 코드의 첫 숫자만 보고 재시도를 예약하면 안 됩니다.

## 3. 수신자별 결과가 다른 예시 따라가기

**가상 예시.** 09:05 UTC에 앱이 `training-tx-42`라는 전송 건을 수신자 셋에게 제출했습니다. 10:15 UTC의 실습용 DSN에는 아래 결과가 들어 있습니다. 시간과 조치는 학습용 가상 값입니다. 각 메일 제품의 재시도 기본값으로 사용하지 마세요.

1. `accepted@receiver.training.invalid`에 대해서는 `delivered / 2.0.0`입니다. 이 주소에 배달됐다는 보고를 남깁니다. 수신자가 실제로 열었는지는 알 수 없습니다.
2. 원래 `help@receiver.training.invalid`가 최종 `team@receiver.training.invalid`로 표시되며 `delayed / 4.2.0`입니다. 원격 진단문에는 `451 4.2.0`이 나옵니다. 승인된 별칭·라우팅 설정에서 주소 변경을 확인하고, 이 주소에 대한 후속 큐 결과를 찾습니다. 첫 번째 수신자의 성공을 이 행에 적용하지 않습니다.
3. `expired@receiver.training.invalid`에 대해서는 `failed / 4.4.7`입니다. 상태 코드는 배달 기한 만료를 나타내고 조치는 보고 MTA가 시도를 끝냈음을 뜻합니다. 이전 재시도 로그가 있다면 처음 실패한 이유를 확인하세요. 최종 요약에는 초기 연결 오류나 사서함 문제가 생략될 수 있습니다.

원래 앱 메시지와 DSN은 서로 다른 헤더 ID와 큐 ID를 가질 수 있습니다. 발송 시스템이 `ENVID`를 기록했다면 연결 단서로 쓰고, 발송 시스템·시각·수신자도 함께 비교합니다. `ENVID`가 없다면 보존된 원본 헤더 `Message-ID`, 해당 시스템의 로컬 큐 ID, 봉투 수신자 이력 등 여러 항목을 대조하세요. 큐 ID는 해당 MTA와 시간 범위 안에서 해석합니다.

## 4. 오용 가능성과 독립적인 증거 확인하기

MIME 문법이 맞는 보고서도 위조될 수 있습니다. 예상 밖 반송은 **백스캐터(backscatter)**일 수도 있습니다. 원래 발송에 관여하지 않은 사람의 주소가 봉투 발신자로 사용돼, 실제 MTA의 반송이 그 사람에게 돌아가는 경우입니다. DSN에 사용하는 빈 봉투 발신 주소는 반복 반송을 막는 데 도움이 됩니다. 화면에 표시된 발신자나 이전 발송 건의 진위를 확인해 주지는 않습니다. 정상 메일과 위조 메일 모두 원본 헤더, 본문, 링크, 첨부를 포함할 수 있습니다. 원문을 보존하고 승인된 사본을 읽되 포함된 콘텐츠를 열지 않아도 전송 결과를 확인할 수 있습니다.

| 수집 위치 | 확보할 항목과 전제 | 확인 가능한 범위 |
| --- | --- | --- |
| 받은 DSN | 승인된 원본 `.eml`, 수신 시각, 외부 보고의 자체 메시지 ID, 신뢰 경계 안 수신 홉의 메타데이터, 대상 수신자별 구조화 필드. 반환된 원본 내용은 민감할 수 있습니다. | 받은 보고서가 무엇을 주장하며, 어느 시스템이 보고서를 조직 안으로 수락했는지 확인합니다. |
| 원래 제출 기록과 발송 큐 | 인증된 제출 주체 또는 앱, 봉투 발신·수신자, 원본 메시지 ID, 로컬 큐 ID, 재시도 시각과 SMTP 응답. | 승인된 서비스가 원본을 보냈는지, 수집된 전송 구간마다 어떤 결과가 있었는지 확인합니다. 로그 적용 범위와 보존 기간을 먼저 확인하세요. |
| 수신 시스템 또는 호스팅 메시지 추적 | 승인된 테넌트 범위, 정확한 수신자, UTC 시간 구간, 이벤트 상세, 가능한 원본·DSN 참조, 격리 또는 전달 이벤트. | 해당 서비스 안에서 어디까지 처리됐는지 확인합니다. 그 이후의 홉, 사람의 열람 또는 로그가 없는 동작까지는 알 수 없습니다. |

Exchange Online에서는 승인된 권한으로 **원래 메시지**에 대한 메시지 추적을 조회합니다. 좁은 시간 범위와 발신·수신자를 지정하고 전송 이벤트 상세를 확인하세요. Extended 보고서를 쓸 수 있는 경우 Microsoft는 `reference` 필드의 DSN·원본 메시지 교차 참조를 설명합니다. 조회하는 행이 어느 쪽에서 어느 쪽을 가리키는지 확인하세요. 사용자 화면의 NDR 요약이나 외부 서버의 자유 형식 설명만으로 결론을 내리지 않습니다.

탐지에서는 수신자 도메인과 보고 출처별로 예상 밖 실패 알림이 급증하는지, 승인된 서비스의 배달 실패가 반복되는지 살펴봅니다. 실제 발송량, 승인된 변경, 신뢰할 수 있는 메시지 추적을 대조한 뒤 원인을 판단하세요. 원본 발송이 비인가로 확인됐으면 계정·서비스 사고 대응 절차에 따라 증거를 보존하고 조치합니다. 수집 범위를 확인했는데 원본 발송이 일치하지 않으면 스푸핑이나 오해를 유도하는 보고서를 조사하고 메일 보안 절차에 따라 격리합니다. 보고서가 재전송을 요구하거나 상태 코드가 하나 보인다는 이유만으로 그 주소에 원문을 다시 보내지 마세요.

## 5. 오프라인 실습 · 가상 메일의 실제 MIME 구조 읽기

<a href="{{ '/assets/labs/smtp-dsn-recipient-evidence/review-dsn.py' | relative_url }}" download>review-dsn.py</a>와 <a href="{{ '/assets/labs/smtp-dsn-recipient-evidence/training-dsn.eml' | relative_url }}" download>training-dsn.eml</a>을 같은 디렉터리에 저장하세요. Python 3.9 이상과 표준 라이브러리만 사용합니다. 예시에는 예약된 `.invalid` 도메인만 들어 있으며, 전송하지 않고 파일로 읽습니다. 실습은 최대 1MiB의 ASCII 기반 최상위 일반 DSN에서 필요한 필드만 골라 JSON으로 표시하고, 선택적으로 반환된 원본 부분은 분석하지 않습니다. 국제화 DSN, 발신 진위 판정, 메일 서비스 접속, MIME 규격 전체 검증은 범위에 포함되지 않습니다.

```bash
python3 review-dsn.py training-dsn.eml --self-test
```

`delivered / 2.0.0`, `delayed / 4.2.0`, `failed / 4.4.7` 행이 각각 나오고, 마지막에 `9 checks passed`가 표시됩니다. 봉투 ID, 서로 다른 원래·최종 수신자, 줄바꿈된 진단문, `4.x.x`인데도 시도를 끝낸 결과를 확인합니다. 조치 필드 중복, 최종 수신자 누락, 잘못된 상태 코드, 첨부 안의 DSN은 의도적으로 거부합니다. 자가 검사에는 원본 실습 파일을 사용하세요. 파일을 열지 못하면 두 파일 이름과 현재 디렉터리를 확인합니다. 보고서 부분을 찾지 못하면 최상위 MIME 유형, 경계 줄, 필드 블록 사이의 빈 줄을 살펴보세요. 아홉 검사는 Python 3.12.16으로 실행했습니다. 실제 SMTP 전송, 제품 로그, Exchange 메시지 추적은 공식 문서로 검토했습니다.

## 6. 확인 문제와 완료 기준

1. **상태 코드가 4로 시작하는데 왜 시도를 멈췄나요?** `Action: failed`는 보고 MTA가 해당 수신자에 대한 시도를 끝냈음을 뜻합니다. 임시 문제가 재시도 기한을 넘길 수 있습니다.
2. **두 수신자의 봉투 ID가 같으면 같은 결과를 적용하나요?** 봉투 ID는 원래 전송 건을 가리킵니다. 결과는 각 수신자 블록에서 확인하세요.
3. **반송 주소가 우리 도메인이면 우리 시스템이 원본을 발송했나요?** 수집 범위를 아는 제출 로그나 메시지 추적에서 확인하세요. 실제 반송이라도 백스캐터일 수 있습니다.
4. **`delivered`는 직원이 메일을 읽었다는 뜻인가요?** 메일 시스템의 배달에 관한 결과입니다. 사람이 읽었는지는 별도의 증거가 필요합니다.

**완료 기준.** 아홉 검사를 재현하세요. 지연된 수신자와 기한이 만료된 수신자에 대해 보고 MTA, 확인된 원래·최종 주소, 조치와 상태 코드, 추가로 조회할 독립적인 로그를 적습니다. 각 판단이 보고서 자체의 주장인지 실제 관측된 전송 이벤트인지도 구분하세요.

## 공식 참고자료

검토일 2026-12-05. 아래 RFC의 날짜는 표준 발행일입니다. 등록부와 공급자 자료는 검토일에 공개된 문서를 기준으로 합니다.

- IETF 2003년 1월 및 2012년 1월. SMTP 확장 매개변수, DSN 필드와 보안 고려사항, multipart/report 개정. [RFC 3461](https://www.rfc-editor.org/rfc/rfc3461.html) · [RFC 3464](https://www.rfc-editor.org/rfc/rfc3464.html) · [RFC 6522](https://www.rfc-editor.org/rfc/rfc6522.html)
- IETF 2012년 2월 국제화 DSN과 검토일의 IANA 등록부. [RFC 6533](https://www.rfc-editor.org/rfc/rfc6533.html) · [SMTP 확장 상태 코드](https://www.iana.org/assignments/smtp-enhanced-status-codes/smtp-enhanced-status-codes.xhtml)
- Microsoft Exchange Online. [NDR과 SMTP 오류](https://learn.microsoft.com/en-us/exchange/mail-flow-best-practices/non-delivery-reports-in-exchange-online/non-delivery-reports-in-exchange-online) · [메시지 추적과 Extended 보고서](https://learn.microsoft.com/en-us/exchange/monitoring/trace-an-email-message/message-trace-modern-eac)
- Python 3.12 표준 라이브러리. [email.parser](https://docs.python.org/3.12/library/email.parser.html)

[MX 조회와 Null MX로 SMTP 경로 조사하기]({{ '/ko/wiki/smtp-mx-routing-evidence/' | relative_url }}).

[SMTP PIPELINING과 응답 순서]({{ '/ko/wiki/smtp-pipelining-reply-evidence/' | relative_url }})에서 한 번에 보낸 명령을 논리적 응답과 차례대로 맞추고 수신자 단계와 최종 수락을 대조합니다.
