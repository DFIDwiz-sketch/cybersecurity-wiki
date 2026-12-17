---
title: "Zeek DNS 증거 · 질의와 연결을 대조하며 행 보존하기"
description: "dns.log 필드를 읽고 연결 하나의 여러 질의를 보존하며 응답 정보 누락과 UDP에서 TCP로 넘어간 후보를 해석합니다."
category: blue-team
tags: [Zeek, DNS, Network Monitoring, Detection Engineering, Blue Team, DFIR]
level: Intermediate
updated: "2026-12-03"
translation_url: /wiki/zeek-dns-transaction-evidence/
---

센서에 잘린 DNS 응답, TCP로 받은 답, 응답 코드가 없는 행이 나란히 보입니다. 대시보드에서는 DNS 트랜잭션 ID로 합쳐 실패 한 건으로 표시했습니다. 전송 계층의 흐름, 실제 보인 DNS 메시지, 이후 애플리케이션의 동작부터 구분해 봅시다.

## 1. 관측하려는 대상에 맞춰 식별자를 고르기

Zeek의 **`conn.log`**는 전송 흐름을 요약합니다. UDP에는 핸드셰이크가 없지만 Zeek는 UDP도 흐름 단위로 기록합니다. **`dns.log`**는 DNS 프로토콜에서 관측한 내용을 담으며, 전송 UID 하나에 여러 질의 행이 연결될 수 있습니다. **`uid`**는 Zeek가 추적한 연결의 식별자입니다. **`trans_id`**는 DNS 메시지의 16비트 값으로, 해당 전송에서 대기 중인 질문과 응답을 짝짓는 데 사용합니다. 이 값은 재사용될 수 있습니다. 재귀 리졸버가 별도 연결에서 다른 업스트림 질문을 보낼 수도 있습니다.

| 필드 또는 증거 | 뒷받침하는 사실 | 해석 조건 |
| --- | --- | --- |
| 센서 출처와 `uid` | DNS 행을 대응하는 Zeek 전송 흐름과 연결 | 캡처 재실행이나 여러 수집 흐름을 합칠 때는 캡처·실행 식별자를 보존 |
| `trans_id`, `query`, `qtype_name` | 같은 흐름의 시간 구간에서 후보를 해석 | 같은 흐름에서도 ID가 다시 나올 수 있음. A와 AAAA는 다른 질문 |
| `rcode_name`, `TC`, `answers`, `TTLs` | Zeek가 요약할 수 있었던 DNS 관측 | 선택 필드와 분석기 설정을 확인. 패킷 전체를 담지는 않음 |
| `ts`와 `rtt` | Zeek의 이벤트 시각과, 기록됐다면 질의부터 응답까지 관측한 시간 | 수집기 도착 시각이나 앱 처리 시간과 구분 |

수집 파이프라인에서 제공하는 원본 출처를 사용하세요. 아래 실습의 `sensor`는 가상 메타데이터이며 Zeek의 기본 `DNS::Info` 필드가 아닙니다. 연결과 DNS 행은 일대다 관계입니다. 연결을 찾지 못한 DNS 행도 조사에서 빠뜨리지 마세요.

## 2. UDP 응답이 잘린 뒤 TCP로 답을 받는 흐름

아래는 클라이언트 근처의 센서에서 봤다고 가정한 **가상 기록**입니다. `svc.example` A 질문에 대한 UDP 응답이 잘렸습니다. 클라이언트가 잠시 뒤 같은 목적지에 TCP로 같은 이름과 유형을 묻습니다. 출발지 포트, UID와 DNS 트랜잭션 ID는 달라질 수 있습니다. 두 번째 관측에는 A 레코드가 있습니다. 첫 UDP 흐름의 별도 AAAA 질의에는 NOERROR가 있지만 답은 로그에 없습니다.

| 상대 시각 | 전송 증거 | DNS 관측 |
| --- | --- | --- |
| 0ms | UDP, UID `CU1` | `svc.example` A, ID 41, `TC=true` |
| 30ms | TCP, UID `CT1` | `svc.example` A, ID 92, NOERROR, `192.0.2.42` |
| 인접 시각 | UDP, UID `CU1` | `svc.example` AAAA, ID 42, NOERROR, 로그에 답 없음 |
| 이후 | UDP, UID `CU1` | 다른 질문이 ID 41 재사용 |

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/zeek-dns-transaction-ko.svg' | relative_url }}" alt="한 UDP UID가 여러 DNS 행으로 이어집니다. 다른 UID의 후속 TCP 응답은 질문과 양 끝점, 시각을 사용해 대조할 수 있습니다.">
  <figcaption>한 연결에 속한 질의는 모두 남깁니다. TCP 재조회 후보는 연결 간에 질문, 양 끝점과 시각을 대조해 찾습니다.</figcaption>
</figure>

응답이 잘리면 TC 비트가 설정되고 클라이언트는 TCP로 다시 시도할 수 있습니다. 여기서 TCP 질의는 가능성 높은 후보입니다. 실제 인과관계는 패킷 시각과 양 끝점, 확인할 수 있다면 리졸버나 클라이언트 증거로 검토하세요. DNS 응답만으로는 앱이 해당 주소를 썼는지, 연결했는지, 데이터를 전송했는지 알 수 없습니다.

## 3. 블루팀의 수집·탐지·대응

1. **어디서 본 기록인지 남깁니다.** 센서 위치, 캡처·실행 ID, 수집 출처, 시간대와 시계 오차를 보존합니다. 클라이언트 VLAN과 재귀 리졸버의 업링크, 전달된 캡처는 서로 다른 범위를 보여줍니다. NAT나 공용 리졸버 뒤에서 보이는 주소에는 앱이 여럿 있을 수 있습니다. 허용된 범위에서 엔드포인트나 리졸버 로그로 출처를 확인하세요.
2. **집계 전에 각 DNS 행을 해석합니다.** `NXDOMAIN`은 관측된 응답에서 질문한 이름이 없다는 결과이고, `SERVFAIL`은 요청을 처리하지 못했다는 결과입니다. NOERROR인데 로그에 답이 없으면 NODATA 가능성을 검토하세요. 요청한 레코드 집합의 부재를 판단하려면 실제 응답, 질의 유형, Answer와 Authority 섹션을 봅니다. `rcode_name`이 빠졌다는 사실만으로 서버 무응답을 확정하기 어렵습니다. 캡처 잘림, 단방향 관측, 필터, 파싱 필드와 로그 보존을 확인하세요.
3. **주변 전송 흐름을 대조합니다.** 출처와 UID로 연결하고 DNS 행을 모두 유지합니다. TCP 후속 질의는 환경에 맞는 짧은 시간 범위에서 센서 관점, 정규화한 질문 이름, 유형과 리졸버 끝점을 비교합니다. 두 전송에서 UID나 ID가 같아야 하는 것은 아닙니다. PCAP이 있으면 확인하고, 관측 지점이 달라졌다면 NAT, 리졸버 라우팅, 프록시와 남은 불확실성을 기록하세요.
4. **정상 패턴과 비교한 뒤 대응합니다.** 의심되는 행을 출처, 리졸버, 질의 유형, 접미사와 시간별로 묶고 워크로드 배포, 정상 DNS 검색 접미사 확장, 리졸버 문제와 대조합니다. 특이한 질의나 응답이 반복되면 은닉 통신 가능성을 확인할 수 있습니다. 정상 업데이트나 서비스 탐색, 재시도도 비슷한 기록을 남길 수 있으므로 프로세스, 예상 대상과 관련 네트워크 증거를 함께 봅니다. 접근 제한이나 복구는 승인된 사고 절차를 따릅니다.
5. **기록 부재를 해석하기 전에 관측 범위를 봅니다.** 암호화된 DoH나 DoT 구간에서 센서는 일반 DNS 행으로 내부 질문을 보기 어렵습니다. 로컬 캐시, 로깅 정책이나 관측하지 못한 경로 때문에 행이 없을 수도 있습니다. 필요한 경우 승인된 리졸버·엔드포인트 자료를 확보하세요.

다음 `jq` 식은 Zeek 필드가 있는 JSON Lines 형식의 `dns.log`에서 잘림 표시 또는 응답 코드가 없는 후보를 고릅니다. 승인된 센서와 시간 구간으로 범위를 제한한 파일을 사용하고, 여러 출처의 내보내기라면 출처 필드도 함께 유지하세요. 이 식은 로그를 변경하지 않습니다.

~~~bash
jq -c 'select(.TC == true or (.rcode_name == null)) |
  {uid, trans_id, query, qtype_name, rcode_name, TC}' dns.log
~~~

## 4. 승인된 오프라인 실습 · 검증 항목 9개

<a href="{{ '/assets/labs/review_zeek_dns.py' | relative_url }}" download>review_zeek_dns.py</a>를 내려받아 본인 작업 디렉터리에서 Python 3으로 실행합니다. 가상 레코드만 쓰며 실제 캡처나 네트워크는 사용하지 않습니다.

~~~bash
python3 review_zeek_dns.py
python3 review_zeek_dns.py --dns-json |
  jq -c 'select(.TC == true or (.rcode_name == null)) |
  {uid, trans_id, query, qtype_name, rcode_name, TC}'
~~~

| 확인할 항목 | 예상 결과 |
| --- | --- |
| 출처와 UID로 연결 | 센서 A의 UDP 흐름에 4행이 유지되고, 센서 B의 행과 연결을 찾지 못한 행도 구분 |
| ID 재사용과 TCP 후속 후보 | 다른 질문에 같은 ID가 다시 나타남. TCP 후보는 UID와 ID가 모두 다름 |
| 응답 구분 | 잘림, NOERROR이지만 로그에 답 없음, 응답 코드 부재, NXDOMAIN, SERVFAIL을 따로 표시 |
| `jq` 필터 | `TC=true`인 행 하나와 응답 코드 필드가 없는 행 하나 |

마지막에 `9 controls passed.`가 나옵니다. `jq` 결과의 null 값은 원본 JSON과 대조해 필드가 처음부터 없었는지 확인하세요. 실제 내보내기에서 결과가 없다면 줄 단위 JSON인지, 필드명과 범위가 맞는지, 해당 이벤트가 포함됐는지 확인합니다. Python 3.12.16과 jq 1.7로 가상 기록을 검증했습니다. Zeek 분석기와 필드 동작은 공식 문서로 검토했습니다.

## 5. 확인 문제와 완료 기준

- **`trans_id` 하나로 모든 이벤트를 연결할 수 있나요?** 출처, 흐름, 질문, 유형과 시각을 함께 보세요. 여러 클라이언트나 이어지는 여러 질문에서 같은 값을 쓸 수 있습니다.
- **UID 하나에 행 하나만 남겨도 될까요?** 여러 유형과 결과가 있을 수 있으니 흐름 안의 서로 다른 DNS 관측을 유지합니다.
- **`answers`가 없는 NOERROR는 부정 응답인가요?** 요약 로그에서 답이 보이지 않는 상태입니다. 패킷이나 리졸버 증거의 답 유형과 권한부를 확인합니다.
- **UDP 뒤 TCP 재조회를 무엇으로 판단하나요?** 잘린 응답 뒤 같은 리졸버에 대응하는 질문이 가까운 시각에 나타나면 후보입니다. 관측 지점을 공유하는 클라이언트가 여럿이라면 패킷이나 엔드포인트 기록으로 확인하세요.

**완료 기준.** 검사 9개와 필터 결과 2행을 재현합니다. 가장 가능성 높은 재조회 후보, 다른 설명 하나, 둘을 구분할 수 있는 관측 하나를 짧게 기록하세요.

[이전 · Zeek 연결 증거]({{ '/ko/wiki/zeek-conn-evidence/' | relative_url }}) · [다음 · DNS TCP 재시도]({{ '/ko/wiki/dns-tcp-fallback-evidence/' | relative_url }})

## 공식 참고자료

2026년 12월 3일 검토했습니다.

- Zeek의 [dns.log](https://docs.zeek.org/en/current/reference/logs/dns.html), [DNS::Info 필드](https://docs.zeek.org/en/current/scripts/base/protocols/dns/main.zeek.html), [conn.log](https://docs.zeek.org/en/current/reference/logs/conn.html). 검토 시점의 업스트림 9.0 문서입니다. 설치된 센서의 스키마와 정책을 확인하세요.
- IETF의 [RFC 7766](https://www.rfc-editor.org/rfc/rfc7766.html)(2016년 3월, DNS의 TCP 전송)과 [RFC 2308](https://www.rfc-editor.org/rfc/rfc2308.html)(1998년 3월, DNS 부정 응답 의미).

## 네트워크 기록을 단말 증거와 비교하기

[Sysmon 이벤트 22]({{ '/ko/wiki/sysmon-dns-query-evidence/' | relative_url }})로 Windows에서 이름을 조회한 프로세스를 확인한 뒤 Zeek의 관측과 비교합니다.
