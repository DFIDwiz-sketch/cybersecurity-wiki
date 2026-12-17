---
title: "SMTP 전달 증거 · 전송 큐에서 사서함까지 추적하기"
description: "수신자별 SMTP 응답, 큐의 재시도, 배달 상태 알림을 읽고 다음 서버의 인수와 사서함 배달을 구분합니다."
category: network
tags: [SMTP, Email Security, Postfix, Exchange Online, Blue Team, DFIR]
level: Beginner
updated: "2026-11-21"
translation_url: /wiki/smtp-delivery-evidence/
---

**학습 목표.** 발신자는 보냈다고 하는데 수신자는 메일이 오지 않았다고 합니다. 그 수신자의 메일이 어디까지 전달됐는지 조사합니다. 마지막으로 확인한 단계와 다음 증거를 갖고 있을 시스템을 찾아봅니다.

어느 릴레이까지 독립 증거로 경로를 확인할 수 있는지는 [SMTP Received 헤더와 수신 로그 대조]({{ '/ko/wiki/smtp-received-trace-evidence/' | relative_url }})에서 이어서 살펴보세요.

## 1. SMTP 전송 한 구간에서 무슨 일이 일어나나요?

**메일 전송 에이전트**(MTA)는 SMTP(Simple Mail Transfer Protocol)로 메시지를 주고받습니다. **홉**은 두 시스템 사이의 전송 한 구간입니다. 발신 중계 서버, 수신 보안 게이트웨이, 사서함 배달 시스템은 각자 기록을 남길 수 있습니다. **큐**는 시스템이 다음 처리를 기다리는 메시지를 저장하는 곳입니다. **큐 ID**는 해당 시스템 안에서 큐 항목을 찾는 데 씁니다. **봉투**는 전송에 쓰는 반송 주소와 수신자를 담습니다. 메일 화면에 표시되는 From·To와 값이 다를 수 있습니다.

| 단계 | 관측 예시 | 증거가 뒷받침하는 내용 |
| --- | --- | --- |
| `MAIL FROM`과 `RCPT TO` | 특정 `RCPT TO`에 서버가 `250`으로 응답 | 수신자 지정 단계에서 그 주소를 받아들였습니다. 응답은 수신자별로 읽습니다 |
| `DATA` 명령 | `354` | 서버가 클라이언트에 메시지 내용을 보내라고 응답했습니다 |
| 메시지 데이터 종료 | 최종 `250` | 그 거래에서 받아들인 수신자에 대해 수신 서버가 메시지 처리 책임을 인수했습니다 |
| 사서함 또는 격리 처리 | 로컬 배달 이벤트나 격리 기록 | 해당 시스템이 연결된 수신자의 후속 처리 결과를 보고했습니다 |
| 사용자 활동 | 별도로 수집한 메일 앱 또는 사서함 감사 증거 | 기록된 활동이 무엇인지, 수집 범위가 어디까지인지 확인합니다 |

`4xx`는 해당 단계의 일시적 실패 응답입니다. 이미 메시지를 갖고 있는 전송 서버는 그 수신자의 배달을 보류하고 큐 정책에 따라 재시도할 수 있습니다. `5xx`는 해당 요청을 영구적으로 거부하는 응답입니다. 세 자리 응답 코드, `5.1.1` 같은 확장 상태 코드가 있다면 그 값, 진단 문구를 함께 남기세요. 어느 서버가 어떤 단계에서 보낸 답인지도 중요합니다.

## 2. 정상적인 재시도를 따라가 보기

**가상 예시**입니다. 발신 중계 서버 `mx-a.example`가 09:00 UTC에 보고서 메일을 `A1`로 큐에 넣었습니다. 첫 발신 시도에서 상대 서버는 Alice의 `RCPT TO`에 `250`, Bob의 요청에는 `550 5.1.1`을 반환합니다. Alice의 메일을 보낼 때 `DATA`에는 `354`, 내용 전송이 끝난 뒤에는 `451 4.3.0`이 돌아옵니다. Alice의 배달은 보류되며 09:17 재시도에서 상대 서버가 최종 `250`과 자체 큐 참조 `B73`을 돌려줍니다. 처음 시도에서 Bob이 거부됐다는 기록은 그대로입니다. 재시도에서는 새 SMTP 거래가 시작되므로 Alice의 주소부터 다시 받아들여져야 합니다.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/smtp-delivery-ko.svg' | relative_url }}" alt="발신 큐의 수신자별 응답에서 시작해 일시 실패와 재시도를 따라갑니다. 다음 서버가 메시지를 인수한 뒤 사서함 배달이나 격리는 별도 기록에서 확인합니다.">
  <figcaption>같은 수신자의 시도를 따라가세요. 수신 서버에는 자체 큐 ID와 후속 처리 기록이 있습니다.</figcaption>
</figure>

`B73`을 신뢰할 수 있는 상대 서버 응답이나 연결이 확인된 수신 로그에서 얻었다면, Alice의 `A1`과 `B73`을 각각 발신 큐와 수신 큐에 대응시킬 수 있습니다. 최종 `250`만으로는 사서함의 폴더나 사용자 활동을 알 수 없습니다. 내용 종료 표시를 보낸 뒤에 연결이 끊겨 마지막 응답을 받지 못했다면 **인수 미확인**으로 남기세요. 상대 서버가 메시지는 인수했지만 응답을 돌려주지 못했을 수도 있습니다. 재시도로 중복 메일이 생길 수 있으므로, 허용된 범위에서 수신 측 기록을 확인합니다.

## 3. 반송 메일과 배달 누락 해석하기

**배달 상태 알림**(DSN)은 배달 결과를 알려주는 별도의 메시지입니다. 표준 형식의 DSN에는 `Reporting-MTA`와 수신자별 `Final-Recipient`, `Action`, `Status`가 들어갑니다. 선택 항목인 `Diagnostic-Code`는 원래 전송 응답을 담을 수 있습니다. `Remote-MTA`가 있으면 진단을 제공한 상대 시스템도 확인할 수 있습니다. `Action: delayed`는 보고한 서버가 추가 시도를 예상한다는 뜻이고, `Action: failed`는 그 수신자에게 더 이상 시도하지 않는다는 뜻입니다. 한 홉에서 메시지를 받아들였더라도 이후 서버에서 실패해 DSN이 돌아올 수 있습니다.

| 단서 | 함께 확인할 자료 |
| --- | --- |
| 예상하지 못한 실패 알림 | 신뢰할 수 있는 제출·큐 기록, 원래 수신자와 시각. 위조된 DSN이나 다른 발송 건의 반송도 그럴듯해 보일 수 있습니다 |
| 일시 실패 응답 급증 | 상대 서버, 응답 단계, 확장 코드, 수신자별 큐 증가와 서비스 상태. 점검 작업이나 전송률 제한도 원인일 수 있습니다 |
| 수신자 한 명의 `5xx` | 수신자와 단계, 정책 상세, 다른 시도의 결과. 같은 메시지의 다른 수신자는 성공할 수 있습니다 |
| 최종 `250` 이후 수신자는 못 받았다고 함 | 수신 측 추적, 별칭 확장, 격리, 사서함 배달 또는 사서함 규칙 |
| `Message-ID` 또는 큐 ID가 같음 | 후보를 찾는 데 쓰고, 큐 인스턴스·시간·봉투 수신자·상대 서버·신뢰할 수 있는 홉 기록을 대조한 뒤 연결합니다 |

탈취된 계정에서 승인되지 않은 메일을 발송하거나, 가짜 실패 알림으로 링크 클릭이나 파일 열기를 유도할 수 있습니다. 제출량이나 수신자 분포가 평소와 다르면 인증 기록과 애플리케이션 로그를 대조합니다. 예상치 못한 DSN을 조사할 때는 메시지와 전송 증거를 보존하세요. 반송 한 건이나 발송량 변화만으로 계정 탈취를 확정할 수는 없습니다.

## 4. 블루팀의 수집·탐지·대응

1. **검색 키를 잡습니다.** 대략적인 제출 시각과 시간대, 발신자, 봉투 수신자, 커넥터, 알려진 중계 서버를 적습니다. 원래 시각을 보존하면서 UTC로 정규화합니다. 헤더의 `Message-ID`로 후보를 찾고, 큐 ID는 재사용될 수 있으므로 메일 시스템이나 인스턴스와 큐 유입 시각을 함께 봅니다. 응답 단계, 원본 응답, 앞뒤 로그와 검증된 다음 홉 식별자를 남깁니다.
2. **큐가 보여주는 시점을 확인합니다.** 승인된 Postfix 인스턴스에서 큐 조회 권한이 있으면 Postfix 3.1 이상의 `postqueue -j`로 큐 파일을 JSON 줄 단위로 볼 수 있습니다. 인스턴스, 수집 시각, 큐 이름, 유입 시각, 아직 처리해야 할 수신자를 적습니다. 조회하는 동안 큐가 바뀌면 항목이 누락되거나 중복될 수 있습니다. 과거에 인수했는지 또는 반송했는지는 전송 로그에서 확인합니다.
3. **최종 처리를 별도로 확인합니다.** Exchange Online에서는 메시지 추적 권한이 있는 관리자가 `Get-MessageTraceV2`로 수신자와 짧은 시간 구간을 검색하고, `Get-MessageTraceDetailV2`로 수신자별 세부 이벤트를 확인할 수 있습니다. Microsoft 문서 기준 최근 90일을 조회하며 V2 쿼리 한 번의 범위는 최대 10일입니다. 출력 시각은 UTC입니다. `Delivered`가 보이면 추적의 목적지와 세부 이벤트부터 봅니다. 외부 목적지로의 전달일 수도 있으므로, 관측 범위 밖이라면 다음 홉 담당자에게 해당 시스템의 처리 증거를 요청합니다.
4. **증거에 맞춰 대응합니다.** 사고 시각, 수신자 매핑, 게이트웨이 응답, 정책 이벤트를 보존합니다. 악용이 확인되면 권한 있는 메일 운영팀과 격리 등 대응을 조율하세요. 장애가 의심되면 상대 서버와 수신자별 원인 조사를 계속합니다. 재검증할 때는 관리하는 시험 테넌트에서 허가된 경로로 무해한 메시지를 보내고 양쪽에 기대한 기록이 남는지 확인합니다.

서버 로그 열람, 추적 역할과 보존 기간이 전제 조건입니다. 신고자가 보낸 원본 메시지만 있다면 이메일 인증 장의 신뢰 가능한 수신 경계부터 시작하세요. 추적 결과가 없을 때는 잘못된 별칭, 보존 기한 초과, 수집 지연, 앞선 서버에서의 실패도 고려합니다.

## 5. 오프라인 실습 · 아홉 가지 수신자 결과 비교

<a href="{{ '/assets/labs/smtp-delivery-lab.py' | relative_url }}" download>smtp-delivery-lab.py</a>를 내려받아 Python 3.10 이상에서 `python3 smtp-delivery-lab.py`를 실행합니다. 사전에 정규화한 가상 기록으로만 동작하므로 네트워크 연결이나 메일 전송이 없습니다. 수신 측 이벤트는 발신 쪽 추적과 이미 연결된 자료입니다. 실제 제품의 원본 로그를 파싱하는 도구는 아닙니다.

| 사례 | 기대 결과 |
| --- | --- |
| A1 Alice와 A1 Bob | Alice는 재시도 끝에 `NEXT_HOP_ACCEPTED`입니다. Bob은 별도 응답에 따라 `PERMANENT_REPLY`입니다 |
| B2 Carol과 G7 Hana | 수신자 단계의 성공 응답은 `RECIPIENT_ACCEPTED_ONLY`, `4xx`는 `TEMPORARY_REPLY`입니다 |
| C3 Dan | `HANDOFF_UNCONFIRMED`입니다. 다른 서버나 나중에 생긴 큐에 같은 ID가 있어도 빠진 응답을 대신할 수 없습니다 |
| D4 Eve와 F6 Gina | 따로 연결한 수신 측 이벤트에서 각각 `QUARANTINED`, `MAILBOX_DELIVERED`입니다 |
| E5 Farah와 목록에 없는 A1 수신자 | 데이터 전송 종료 후 거부는 `PERMANENT_REPLY`, 사례에 없는 수신자는 `NO_MATCHING_EVIDENCE`입니다 |

마지막 줄은 `9 synthetic checks passed.`입니다. 파일을 열 수 없다면 다운로드 폴더와 저장된 파일명을 확인하세요. 기대 결과가 달라졌다면 중계 서버, 큐 유입 시각, 수신자를 대조한 다음 가장 최근의 일치 기록을 찾습니다. 다른 서버의 기록을 가져오지 않고 Dan의 결과를 설명해 보세요. 가상 실습은 Python 3.12에서 실행했습니다. Postfix와 Exchange Online 동작은 제품 문서로 검토했습니다.

## 6. 확인 문제와 완료 기준

- **수신자 지정 단계에 `250`이 왔습니다. 내용도 인수했나요?** 거래의 데이터 종료 응답을 봐야 합니다. 수신자 단계의 답은 그 수신자 명령에 대한 응답입니다.
- **중계 서버의 기록이 최종 `250`을 보여줍니다. 사서함 도착은 어디서 확인하나요?** 수신 시스템의 추적이나 승인된 사서함 증거를 확인합니다. 중계 서버는 상대 SMTP 서버로 인계된 사실을 관측했습니다.
- **원래 시각과 UTC를 왜 둘 다 남기나요?** 원래 시각과 시간대는 변환 오차나 시계 차이를 설명하는 데 쓰입니다. UTC는 여러 홉을 한 타임라인에서 대조하는 데 도움이 됩니다.
- **익숙한 수신자가 들어간 DSN을 받았습니다. 이 조사와 어떻게 연결하나요?** 출처를 확인한 뒤, 보고 시스템, 원래 또는 최종 수신자, 신뢰할 수 있는 전송 식별자와 대략적인 발송 시각을 큐 기록과 대조합니다.

**완료 기준.** 수신자 한 명을 골라 마지막으로 확인된 단계, 중계 서버와 해당 범위의 ID, UTC 시각, 근거가 된 응답 또는 추적 이벤트, 추가로 필요한 증거를 적으세요.

[이전 · 이메일 인증 증거]({{ '/ko/wiki/mail-auth-evidence/' | relative_url }}) · [다음 · 디지털 증거 보존]({{ '/ko/wiki/evidence-preservation/' | relative_url }})

## 공식 참고자료

2026년 11월 21일 검토했습니다. 아래 RFC는 SMTP 교환과 DSN 필드를 설명합니다. 상태 코드는 최신 등록부를, 제품 동작은 설치 환경에 맞는 문서를 확인하세요.

- [RFC 5321 · SMTP 거래와 인수 책임, 2008](https://www.rfc-editor.org/rfc/rfc5321.html) · [RFC 7504 · 추가 SMTP 코드, 2015](https://www.rfc-editor.org/info/rfc7504/)
- [RFC 3463 · 확장 메일 상태 코드, 2003](https://www.rfc-editor.org/info/rfc3463/) · [IANA · 최신 SMTP 확장 상태 코드 등록부](https://www.iana.org/assignments/smtp-enhanced-status-codes)
- [RFC 3464 · 배달 상태 알림 형식, 2003](https://www.rfc-editor.org/info/rfc3464/)
- [Postfix · postqueue 매뉴얼, JSON 큐 형식과 큐 ID 범위](https://www.postfix.org/postqueue.1.html) · [Debian · Postfix 패키지 매뉴얼](https://manpages.debian.org/bookworm/postfix/postqueue.1.en.html)
- [Microsoft · Exchange Online 메시지 추적 FAQ](https://learn.microsoft.com/en-us/exchange/monitoring/trace-an-email-message/message-trace-faq) · [Get-MessageTraceV2](https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/get-messagetracev2) · [Get-MessageTraceDetailV2](https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/get-messagetracedetailv2)

## ARC와 전달 메일 이어서 조사하기

[ARC 체인과 배달 증거 확인하기]({{ '/ko/wiki/arc-forwarding-evidence/' | relative_url }}) · 직접 인증과 수신 정책, 실제 배달을 구분합니다.

## 메일 서버 간 TLS 정책 확인하기

[MTA-STS와 TLS-RPT 조사]({{ '/ko/wiki/smtp-mta-sts-evidence/' | relative_url }})에서 SMTP의 MX 선택, 인증서 검사와 TLS 실패 보고를 연결해 보세요.

[수신 SMTP 구간에서 SPF 판정 근거 확인하기]({{ '/ko/wiki/spf-policy-evaluation-evidence/' | relative_url }})

## SMTP 클라이언트 제출 조사

보내는 앱이 제출 큐에 도달하기 전에 실패했다면 [STARTTLS, 연결 즉시 TLS와 AUTH 비교]({{ '/ko/wiki/smtp-submission-tls-evidence/' | relative_url }})에서 단계별 증거를 확인하세요.

[DSN 원본에서 수신자별 배달 결과 확인하기]({{ '/ko/wiki/smtp-dsn-recipient-evidence/' | relative_url }})

[MX 조회와 Null MX로 SMTP 경로 조사하기]({{ '/ko/wiki/smtp-mx-routing-evidence/' | relative_url }}).

[SMTP PIPELINING과 응답 순서]({{ '/ko/wiki/smtp-pipelining-reply-evidence/' | relative_url }})에서 한 번에 보낸 명령을 논리적 응답과 차례대로 맞추고 수신자 단계와 최종 수락을 대조합니다.

[SMTP REQUIRETLS · 메일 릴레이마다 TLS 요구 확인하기]({{ '/ko/wiki/smtp-requiretls-evidence/' | relative_url }})에서 발신자가 요청한 TLS 요구가 릴레이마다 이어지는지 확인하는 방법을 살펴보세요.
