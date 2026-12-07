---
title: "SMTP MX와 Null MX · 메일 전달이 멈춘 지점 찾기"
description: "수신자 경로 선택, 명시적인 수신 거부, DNS 장애를 구분하고 오프라인 증거 사례 11개를 분석합니다."
category: network
tags: [SMTP, DNS, Email Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-08"
translation_url: /wiki/smtp-mx-routing-evidence/
---

**학습 순서** · [SMTP 전달 증거]({{ '/ko/wiki/smtp-delivery-evidence/' | relative_url }}) → MX 경로 증거 → [수신자별 배달 상태 알림]({{ '/ko/wiki/smtp-dsn-recipient-evidence/' | relative_url }}).

## 1. 봉투 수신자와 경로를 정한 서버부터 찾기

발신 메일 큐를 담당하고 있다고 가정해 보세요. 한 수신자에게 보낸 메시지는 즉시 실패했고, 다른 메시지는 큐에 남아 있습니다. 두 수신자 도메인 모두 웹사이트는 열립니다. 이 차이를 설명하려면 SMTP 거래 기록이나 신뢰하는 메시지 추적에서 **봉투 수신자**의 도메인을 찾으세요. 전달 또는 숨은 참조를 거치면 화면에 보이는 `To:` 헤더와 실제 SMTP 수신자가 다를 수 있습니다.

**MX(Mail Exchanger)**는 발신 SMTP 서버가 직접 전달할 때 수신 도메인의 메일 처리 호스트를 찾는 데 쓰는 DNS 레코드입니다. 선호도 숫자와 교환 호스트 이름을 담습니다. 숫자가 작을수록 우선이며, 숫자가 같은 후보는 특별히 우선할 사유가 없다면 순서를 무작위로 정합니다. **A**와 **AAAA**는 호스트의 IPv4 및 IPv6 주소를 제공합니다. **RRset**은 이름·클래스·유형이 모두 같은 레코드의 집합입니다.

첫 연결은 인증된 제출 서버나 설정된 릴레이를 향할 수 있습니다. 어느 서버가 수신 도메인으로 갈 경로를 정했는지 파악한 뒤 DNS 결과와 큐 로그를 비교하세요. 다음 홉을 고정한 커넥터가 있으면 애플리케이션의 발신 서버가 공개 MX와 다른 곳에 연결하는 이유를 설명할 수 있습니다.

<figure>
  <img src="{{ '/assets/diagrams/smtp-mx-routing-evidence-ko.svg' | relative_url }}" alt="직접 전달에서는 봉투 수신자의 MX를 확인합니다. 일반 MX는 지정된 호스트를 쓰고, MX가 없음을 확인하면 수신자 도메인의 주소를 조회합니다. MX 0 점 한 건은 메일을 받지 않는다는 뜻이며 조회 실패는 따로 처리합니다.">
  <figcaption>A나 AAAA를 해석하기 전에 MX 응답부터 읽으세요. 그림은 수신 도메인의 별칭을 처리한 뒤 직접 전달할 때의 흐름입니다.</figcaption>
</figure>

## 2. SMTP 결과를 보기 전에 DNS 응답 구분하기

| 실제 조회 대상의 응답 | 직접 전달에서 알 수 있는 점 | 이어서 확인할 증거 |
|---|---|---|
| `NOERROR` 및 일반 MX | 지정된 교환 호스트의 주소를 조회합니다. 사용 가능한 후보는 선호도 순서로 고려합니다. | 메일 로그에 찍힌 다음 홉과 선택된 호스트·주소가 일치하는지 확인합니다. |
| `NOERROR`이며 MX가 없음을 확인(NODATA) | 그 이름 자체를 가리키는 암시적 MX가 있는 것처럼 처리합니다. | 해당 이름의 A와 AAAA를 조회합니다. 별칭이 나온 경우 최종 이름에서 MX가 없다는 응답을 받았는지도 확인합니다. |
| MX가 `0 .` 한 건 | **Null MX**는 해당 도메인이 SMTP 메일을 받지 않는다는 선언입니다. 점은 DNS 루트이며 교환 호스트를 지정하지 않습니다. | 전체 MX 집합과 발신 서버의 실패 기록을 확인합니다. 같은 이름에 웹 주소가 있어도 이 판단은 그대로입니다. |
| `NXDOMAIN` | 별칭을 확인한 뒤의 조회 이름이 이 DNS 관점에서 존재하지 않습니다. | 이름 오류를 기록하고 철자, 분리 DNS, 최근 존 변경을 확인합니다. |
| `SERVFAIL` 또는 타임아웃 | 사용 가능한 조회 결과를 얻지 못했습니다. 타임아웃에는 DNS 응답 코드가 없습니다. | 일시 장애라면 큐 유예와 재시도를 찾고, 리졸버 상태와 관련 DNSSEC 검증 문제를 확인합니다. |
| 일반 MX가 있으나 모든 교환 호스트 이용 불가 | 수신 도메인 자체의 웹 A·AAAA가 암시적 MX로 쓰이지 않습니다. | 교환 호스트마다 주소 조회와 연결 결과를 확인하고 일시 장애인지 판단합니다. |
| `0 .`과 일반 MX가 함께 있음 | Null MX 규격에 맞지 않는 레코드 집합입니다. | 응답 원문을 보존하고 존 설정을 조사합니다. 명시적 수신 거부라고 단정할 수 없고 제품에 따라 동작이 달라질 수 있습니다. |

**정상 흐름 예시.** 가상 존의 `mail.example.test.`에는 MX 10 `mx1.example.test.`와 MX 20 `mx2.example.test.`가 있습니다. 발신 MTA 로그에는 `mx1`의 주소로 연결한 기록과 메시지 데이터 뒤의 250 응답이 남았습니다. DNS는 연결 후보를 보여주고, 데이터 뒤의 250은 그 구간에서 상대 서버가 메시지를 인수했다는 증거입니다. 실제 사서함 배달은 이후 구간의 증거로 확인합니다. MX 20은 우선순위가 낮은 후보이며 등록돼 있다는 사실만으로 실제 재시도에 쓰였는지는 알 수 없습니다.

같은 가상 존의 `web.example.test.`에 웹 A 레코드와 `MX 0 .` 한 건만 있다면 메일을 받지 않겠다는 명시적 설정입니다. RFC 7505는 제출 또는 릴레이 서버가 Null MX를 이유로 봉투 수신자를 거부할 때 `556 5.1.10`을 권고합니다. 실패를 발견한 시점에 따라 원격 MX의 SMTP 응답 대신 발신 시스템의 큐 진단이나 DSN이 남을 수 있습니다. 코드와 함께 어느 서버가 기록했는지 확인하세요.

## 3. DNS를 바꾸기 전에 증거를 모으고 대조하기

1. **발신 시스템에서 시작합니다.** 표준시로 환산한 시각과 원래 시간대, 봉투 수신자, 큐 또는 추적 ID, 설정된 릴레이, 조회·연결 오류, 확인 가능한 원격 응답을 보존합니다. DSN에서는 수신자별 동작, 상태, 진단 필드를 읽습니다. 첫 홉이 남긴 실패 기록만으로 원격 메일 교환기와 대화했다고 판단할 수 없습니다.
2. **리졸버가 본 응답을 확보합니다.** 질의 이름과 유형, 리졸버 식별 정보, DNS 응답 상태, MX 레코드와 TTL, 가능하다면 부정 응답의 권한 섹션을 보존합니다. 승인된 권한 DNS의 응답 및 변경 기록과 대조합니다. 현재 응답은 캐시, 분리 DNS, 이후 변경 때문에 큐에 있던 메시지가 당시 본 결과와 다를 수 있습니다.
3. **기준선에서 벗어난 변경을 조사합니다.** 승인된 교환 호스트, 선호도, 의도적으로 메일을 받지 않는 도메인을 기록해 두세요. 승인 내역이 없는 교환 호스트 변경, 루트와 일반 MX 혼재, 운영 중인 수신 도메인의 Null MX 전환을 탐지합니다. 등록기관·DNS 공급자 감사 기록, 승인된 이전 작업, 리졸버 관측, 메일 큐를 대조합니다. 승인되지 않은 MX 변경은 메일 기밀성과 전달에 영향을 줄 수 있습니다. 레코드 변경만으로 우회 전달, 메시지 인수, 침해를 확정할 수는 없습니다.
4. **확인된 실패 지점을 조치합니다.** DNS 담당자와 승인된 레코드를 확인하고 증거를 보존한 후 검토를 거쳐 수정합니다. 영향 시간대에 기록된 실제 다음 홉을 조사하고, 변경이 적용된 DNS 관점과 캐시의 영향을 확인합니다. 승인된 환경에서 성공 및 실패 대조를 확인하고 각 결과를 본 홉을 기록합니다.

아래는 **읽기 전용 조회**입니다. BIND `dig`, 조사 권한이 있는 이름, MTA가 실제 사용하는 리졸버에 대한 접근이 필요합니다. 변수에는 승인된 값을 넣으세요. 주소는 위 표에 따라 확인할 이름을 선택한 뒤 조회합니다. 실행 시각과 응답 서버를 출력과 함께 보존하세요. `+short` 출력이 비었다는 사실만으로는 위 DNS 사례를 구별할 수 없습니다.

```sh
dig @"$resolver" "$recipient_domain" MX +comments +answer +authority
dig @"$resolver" "$selected_name" A +comments +answer +authority
dig @"$resolver" "$selected_name" AAAA +comments +answer +authority
```

**함께 알아둘 개념.** Null MX는 도메인의 메일 수신 정책입니다. SPF는 특정 SMTP 구간에서 발신 서버가 해당 도메인으로 발신할 권한이 있는지 검사합니다. 빈 SMTP 역방향 경로(`MAIL FROM:<>`)는 DSN 같은 알림에 쓰는 봉투 값입니다. 세 신호가 답하는 질문은 각각 다릅니다.

## 4. 오프라인 실습 · 가상 경로 사례 11개

[review-mx.py]({{ '/assets/labs/smtp-mx-routing-evidence/review-mx.py' | relative_url }}){: download="review-mx.py"}와 [mx-cases.json]({{ '/assets/labs/smtp-mx-routing-evidence/mx-cases.json' | relative_url }}){: download="mx-cases.json"}을 사용이 승인된 같은 실습 디렉터리에 저장하세요. Python 3.8 이상이 필요합니다. JSON에는 정리된 가상 DNS 관측값이 들어 있습니다. 스크립트는 DNS 질의나 SMTP 연결 없이 입력에 담긴 경로 증거만 분류합니다.

```sh
python3 review-mx.py
```

| 사례 | 기대하는 해석 |
|---|---|
| `explicit-with-backup`, `implicit-address`, `null-with-web-address` | 우선 MX(10), 암시적 후보, 명시적 수신 거부를 각각 찾습니다. |
| `nonexistent-domain`, `resolver-failure`, `resolver-timeout` | 존재하지 않는 이름과 일시적인 조회 실패를 구분합니다. |
| `broken-explicit`, `exchange-lookup-failure`, `mixed-root-exchange` | 쓸 수 없는 교환 호스트 주소, 일시적인 주소 조회 실패, 규격에 맞지 않는 레코드 집합을 구별합니다. |
| `implicit-followup-missing`, `configured-relay` | 주소 증거가 빠졌는지, 경로 결정을 별도 릴레이에서 확인해야 하는지 판단합니다. |

결과 11줄과 종료 상태 0을 확인하세요. 실패 대조는 JSON 사본의 첫 기대 값을 `implicit-candidate`로 바꾸고 `python3 review-mx.py your-copy.json`을 실행합니다. 불일치 메시지와 종료 상태 1이 기대 결과입니다. 파일을 읽을 수 없다면 두 파일의 이름과 위치, UTF-8 JSON 형식을 확인하세요. 정상 실행과 실패 대조는 클라우드 Linux의 Python 3.12에서 실행했습니다. `dig` 옵션과 프로토콜 해석은 공식 문서로 검토했습니다. 실제 MTA·DNS 존에 연결하거나 메일을 보내는 통합 검증은 수행하지 않았습니다.

## 5. 확인 문제와 완료 기준

1. **Null MX를 게시한 뒤에도 웹사이트가 열리는 이유는 무엇인가요?** MX는 메일 처리 경로를 설명합니다. 웹 클라이언트는 주소 조회와 웹 프로토콜을 사용합니다.
2. **큐에는 일시 오류가 있고 MX 출력은 비어 있습니다. 수신 도메인의 웹 주소로 전환하면 되나요?** 암시적 후보는 MX 조회가 성공했고 레코드가 없음을 확인한 경우에 성립합니다. 일시 오류에는 재시도와 원인 조사가 필요합니다.
3. **낯선 교환 호스트로 바뀌면 침해로 확정할 수 있나요?** 먼저 조사 단서로 삼으세요. 변경 승인 기록을 대조하고, 영향 메시지가 그 호스트에 실제로 도달했는지 신뢰하는 전송 기록에서 확인합니다.

사례 11개를 각각 설명하고 수신자 도메인, 경로를 결정한 홉, 리졸버가 본 응답, 실제 시도의 증거와 공백을 담은 짧은 조사 결론을 쓰면 실습을 마친 것입니다.

## 공식 참고자료

**2026-12-08 검토.** 공개된 경로 표준은 RFC 5321 및 RFC 7505를 기준으로 설명합니다. 2026년 12월에 게시된 통합 문서는 검토일 기준 Internet-Draft입니다.

- IETF, 2008년 10월, SMTP 대상 조회와 재시도. [RFC 5321 §5.1](https://www.rfc-editor.org/rfc/rfc5321.html#section-5.1)
- IETF, 2015년 6월, Null MX 구문과 응답 코드. [RFC 7505](https://www.rfc-editor.org/rfc/rfc7505.html) · [RFC 7504](https://www.rfc-editor.org/rfc/rfc7504.html)
- IETF, 1998년 3월 및 2023년 12월, DNS 부정 응답과 조회 실패 캐시. [RFC 2308](https://www.rfc-editor.org/rfc/rfc2308.html) · [RFC 9520](https://www.rfc-editor.org/rfc/rfc9520.html)
- ISC, 검토일 기준 BIND 9.20 문서. [dig 매뉴얼](https://bind9.readthedocs.io/en/stable/manpages.html#dig-dns-lookup-utility)
- IETF EMAILCORE, 2026년 12월 2일, SMTP 통합 초안 개정 45. [SMTP Internet-Draft](https://datatracker.ietf.org/doc/html/draft-ietf-emailcore-rfc5321bis-45)
