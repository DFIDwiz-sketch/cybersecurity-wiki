---
title: "SMTP REQUIRETLS · 메일 릴레이마다 TLS 요구 확인하기"
description: "TLS 이후 EHLO, SMTP 봉투, 릴레이 큐와 배달 기록으로 발신자가 요청한 TLS 보호를 추적합니다."
category: network
tags: [SMTP, REQUIRETLS, Email Security, TLS, Postfix, Blue Team, DFIR]
level: Beginner
updated: "2026-12-17"
translation_url: /wiki/smtp-requiretls-evidence/
---

발신자가 보고서를 보호된 경로로 보내도록 요청했습니다. 첫 릴레이는 TLS 연결에서 메일을 인수했지만 수신자의 사서함에는 도착하지 않았습니다. 어떤 구간에서 요구 사항이 확인됐고, 어디에서 전달이 멈췄는지 살펴봅니다.

## 1. 어떤 범위에 적용되는 정책인가요?

**메일 전송 에이전트(MTA)**는 메일을 보내거나 중계합니다. **홉(hop)**은 전송 MTA와 바로 다음 서버 사이의 한 구간입니다. **SMTP 봉투**에는 `MAIL FROM`의 반송 경로와 `RCPT TO`의 수신자 같은 전송 정보가 들어갑니다. **메시지 헤더**는 본문과 함께 메일 데이터에 들어갑니다. **STARTTLS**는 기존 연결을 TLS로 전환합니다. **REQUIRETLS**는 한 통의 메일에 적용할 발신 측 요구 사항을 표현하고, 이를 지원하는 릴레이를 거쳐 전달하는 ESMTP 확장입니다.

| 기능 | 적용 범위 | 확인할 증거 |
| --- | --- | --- |
| 기회적 STARTTLS | TLS를 협상할 수 있는 바로 다음 연결 | TLS 협상 결과와 검증 수준. TLS 연결만으로 이후 릴레이의 정책 적용은 확인되지 않습니다. |
| MTA-STS 또는 SMTP DANE | 수신 도메인의 정책과 다음 서버의 신원 | 유효한 MTA-STS 정책, MX와 PKIX 인증서 검사, 또는 DNSSEC으로 검증한 TLSA와 TLS 신원 일치 여부 |
| SMTP REQUIRETLS | 발신자가 특정 메시지에 요청한 전송 정책 | 발신 측 상태, TLS 이후의 기능 광고, 봉투 옵션, 각 릴레이가 요구 사항을 이어받은 기록 |
| `TLS-Required: No` | 수신 도메인의 TLS 정책을 충족하기 어려울 때 전달을 우선하도록 요청하는 메시지 헤더 | RFC 8689의 예외 요청입니다. 같은 메일의 봉투에 REQUIRETLS가 있으면 봉투가 우선합니다. 서버 자체의 필수 정책은 별도로 확인합니다. |

REQUIRETLS의 적용 범위는 이를 지원하고 집행하는 SMTP 홉입니다. 종단 간 메시지 암호화, 수신자의 메시지 접근, 메일을 새로 만들어 재발송하는 시스템의 동작은 별도 확인이 필요합니다. 사서함 조회는 웹메일이나 별도의 메일 조회 연결을 사용할 수 있습니다.

## 2. 보호된 릴레이 전달을 따라가기

**가상 예시.** 제출 시스템이 `reader@recipient.example`에게 보내는 메일에 REQUIRETLS 요청을 기록합니다. 릴레이 A의 큐 ID는 `Q-A17`입니다. A는 릴레이 B로 가는 경로를 검증합니다. RFC 8689에 따르면 MX 조회에 유효한 DNSSEC 서명이 없으면 MTA-STS로 서버 이름을 검증합니다. 또한 TLS 연결을 맺고 적용되는 신뢰 체인 또는 DANE으로 상대 인증서를 확인합니다. 경로 검증, TLS 연결 성립, 상대 서버 신원 확인은 각각 다른 증거입니다.

STARTTLS가 끝나면 클라이언트는 EHLO를 다시 보냅니다. 서버가 **TLS 연결 안에서** REQUIRETLS 지원을 광고하는지 확인한 후 `MAIL FROM`에 REQUIRETLS 옵션을 넣습니다. B는 메시지 데이터가 끝난 뒤 최종 응답 `250`을 반환하고 자체 큐 ID를 남깁니다. 이후 B가 다음 서버를 고를 때도 같은 요구 사항을 적용합니다.

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/smtp-requiretls-evidence.ko.svg' | relative_url }}" width="360" height="382" style="max-width:100%;height:auto" alt="릴레이가 신뢰할 수 있는 경로에서 TLS 상대를 인증하고, TLS 이후 EHLO 응답과 봉투 옵션을 확인한 다음 상대가 메일을 인수했는지 기록합니다.">
  <figcaption>요구 사항이 기록된 메일은 SMTP 릴레이를 거칠 때마다 해당 구간을 확인합니다.</figcaption>
</figure>

| 가상 기록 | 확인할 수 있는 사실 |
| --- | --- |
| A의 큐 `Q-A17`에 TLS 요구 사항이 남습니다. | 제출 단계에서 발신자의 요청을 유지했습니다. |
| A가 B를 인증하고 TLS 이후 REQUIRETLS 지원을 확인한 뒤 봉투에 옵션을 넣습니다. | A에서 B로 전달하는 데 필요한 검사 결과가 있습니다. |
| B가 DATA 종료 후 인수하고 `Q-B93`을 기록합니다. | 메일을 B가 인수했습니다. 수신자 명령 `RCPT TO`의 `250`과는 시점이 다릅니다. |
| B가 접속한 다음 MX는 TLS 이후 REQUIRETLS를 광고하지 않고, 다른 적합한 후보도 없습니다. | TLS 연결은 성립했지만 B의 다음 홉은 요구 사항을 충족하지 못했습니다. 사서함 배달은 확인되지 않았습니다. |

## 3. 실패와 오용 신호 해석

RFC 8689의 엄격한 처리에서는 필수 검사에 실패한 후보에게 해당 메일을 보내지 않습니다. 전송 MTA는 남은 적합 후보를 시도하고, 조건을 만족하는 서버가 없으면 미배달 알림을 생성합니다. 표준은 REQUIRETLS 지원이 없을 때 확장 상태 코드 `5.7.30`을, 필요한 TLS 연결을 성립시키지 못했을 때 `5.7.10`을 권고합니다. 오류는 발신 서버에서 자체 생성될 수 있으므로 어느 서버가 어떤 단계에서 남겼는지 확인하세요. 제품에 따라 큐에 일시 실패가 기록될 수 있습니다. 큐 결과와 후속 시도를 함께 살펴봅니다.

메일이 인수됐는데 봉투 옵션이 빠졌다면 필터에서 정책이 사라졌거나 게이트웨이에 의도적으로 예외가 설정됐거나 수집 자체가 불완전할 수 있습니다. 옵션이 실제로 빠진 경우와 암호화 때문에 명령을 관측하지 못한 경우를 구분하세요. 기능 광고의 손실은 통신 방해나 릴레이 설정 오류로도 일어납니다. 광고가 없다는 사실만으로 공격자를 판단할 수 없으므로 해당 서버의 배포 버전과 정책 이력을 대조해야 합니다. 메일링 리스트와 앱 게이트웨이가 메일을 새로 만들면 새 메시지에 어떤 정책과 큐 ID가 붙었는지도 확인하세요.

## 4. 블루팀의 수집·탐지·대응

1. **제출부터 확인합니다.** 발신 측 TLS 요구, UTC 시각, MTA 호스트 이름, 큐 ID, 봉투 수신자를 기록하세요. 큐 ID의 범위는 각 릴레이입니다. 신뢰하는 전달 기록, 시각, 수신자, 상대 서버가 제공한 큐 ID로 구간을 연결합니다. 메시지의 `Message-ID` 하나만으로 동일 건이라고 확정할 수 없습니다.
2. **릴레이의 판단을 읽습니다.** 선택한 MX, 경로 검증, TLS 협상과 상대 인증, TLS 이후 기능 광고와 봉투·큐 정책을 승인된 MTA 로그에서 수집합니다. 수동 캡처에서는 초기 협상과 연결 끝점을 볼 수 있어도 TLS 이후 SMTP 명령은 암호화됩니다. 일반 로그에 메일 본문을 추가하기보다 검사 결과와 정책 상태를 보존하세요.
3. **정책 증거가 빠진 인수를 조사합니다.** REQUIRETLS 요청이 있었는데 집행 결과가 예상과 다른 건을 추립니다. 메시지 데이터 전 거부, 다음 릴레이 인수, 사서함 저장 기록을 구분하고, 재시도 단계와 큐 결과를 대조하세요. 최근의 인증서, 경로, 필터, 전송 정책 변경을 확인한 뒤 대응하세요. 예외나 회귀가 확인되면 승인된 정책에 맞게 릴레이를 복구하고 관리 대상 인프라에서 승인된 테스트 메일로 확인합니다.
4. **반송 경로를 별도로 추적합니다.** 반송 메시지가 없다는 사실만으로 정방향 전송을 판단할 수 없습니다. RFC 8689는 미배달 알림의 기밀성도 다루며, 이 알림 자체가 돌아오지 못할 수 있습니다. 알림을 만든 릴레이의 큐와 배달 상태 알림(DSN) 기록을 확인하세요.

**Postfix 3.11**의 유지보수 문서는 SMTP 서버와 클라이언트의 REQUIRETLS 지원, 배달 로그의 TLS 기능 상태를 설명합니다. 권한이 있는 관리자는 아래 읽기 전용 명령으로 대상 인스턴스의 기본 설정을 점검할 수 있습니다. 서비스별 재정의, 정책 맵, 필터 동작은 별도로 살펴야 합니다. 3.11 계열 외의 버전은 설정과 동작이 다를 수 있습니다.

~~~bash
postconf mail_version requiretls_enable smtp_requiretls_policy smtp_log_tls_feature_status
~~~

## 5. 오프라인 실습 · 가상 홉 기록 12건 분류하기

[Python 실습 파일 다운로드]({{ '/assets/labs/smtp-requiretls-evidence.py' | relative_url }}). Python 3.10 이상에서 자신이 관리하는 디렉터리에서 실행합니다.

~~~bash
python3 smtp-requiretls-evidence.py
~~~

마지막 줄은 **`12/12 matched`**입니다. TLS 이후 기능이 없음을 확인한 `requiretls-not-advertised`와 이를 확인할 증거가 없는 `enforcement-unconfirmed`를 비교하세요. `acceptance-with-policy-gap`과 `verified-hop-accepted`는 둘 다 상대 인수가 기록됐지만, 모든 검사 증거가 일치하는 것은 후자입니다. 파일을 찾을 수 없으면 다운로드한 파일이 있는 디렉터리에서 실행하세요. 실습은 정리된 가상 관측을 사용하며 네트워크 연결을 만들지 않습니다. 가상 사례는 Python 3.12로 실행했고, Postfix 설정과 실제 메일 교환·TLS 집행은 공식 문서로 검토했습니다.

## 6. 확인 문제와 완료 기준

1. **STARTTLS 전에는 REQUIRETLS가 광고됐는데 새 EHLO 응답에는 없습니다. 엄격한 정책을 적용하는 이 서버로 전송할 수 있나요?** TLS 이후 광고가 기준입니다. 나머지 후보와 큐 기록을 확인하세요.
2. **다음 릴레이가 DATA 이후 `250`을 반환했습니다. 무엇을 보고할 수 있나요?** 해당 릴레이의 인수입니다. 이후 큐 기록 또는 사서함 배달 기록으로 실제 도착을 확인하세요.
3. **헤더는 `TLS-Required: No`인데 봉투에는 REQUIRETLS가 있습니다. 지원 서버는 어느 쪽을 적용하나요?** 봉투 옵션이 우선입니다. 헤더, 봉투, 서버의 필수 정책은 별도로 기록하세요.

**완료 기준.** 사례 12건을 재현합니다. 두 릴레이 예시에서 A에서 B까지 보호를 확인할 증거를 나열하고, 사서함 도착을 확인하려면 어떤 증거가 더 필요한지 설명해 보세요.

## 7. 공식 참고자료

**2026년 12월 17일 검토.** 프로토콜의 기준은 IETF 문서, 제품 동작의 기준은 Postfix 3.11 문서입니다.

- 규격의 적용 범위, 보호된 릴레이, 반송 경로와 재발송. 2019년 11월. [RFC 8689 §§2–6](https://www.rfc-editor.org/rfc/rfc8689.html#section-2)
- TLS 업그레이드와 수신 측 정책. [RFC 3207, 2002년 2월](https://www.rfc-editor.org/rfc/rfc3207.html) · [SMTP DANE, 2015년 10월](https://www.rfc-editor.org/rfc/rfc7672.html) · [MTA-STS, 2018년 9월](https://www.rfc-editor.org/rfc/rfc8461.html)
- 2026년 3월에 도입된 Postfix 3.11 지원. [3.11.0 릴리스](https://www.postfix.org/announcements/postfix-3.11.0.html) · [REQUIRETLS 가이드](https://www.postfix.org/REQUIRETLS_README.html) · [SMTP 클라이언트 매뉴얼](https://www.postfix.org/smtp.8.html)

[이전 · SMTP 전달 증거]({{ '/ko/wiki/smtp-delivery-evidence/' | relative_url }}) · [다음 · MTA-STS와 TLS-RPT]({{ '/ko/wiki/smtp-mta-sts-evidence/' | relative_url }}) · [관련 · SMTP DANE]({{ '/ko/wiki/smtp-dane-evidence/' | relative_url }})
