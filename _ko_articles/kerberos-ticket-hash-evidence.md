---
title: "Kerberos 티켓 해시 · Windows 이벤트 4768과 4769 연결하기"
description: "도메인 컨트롤러가 발급하고 받은 티켓의 해시를 대조하고, 누락된 기록과 서비스 측 증거를 해석합니다."
category: active-directory
tags: [Kerberos, Active Directory, Windows Security Events, Blue Team, DFIR]
level: Beginner
updated: "2026-12-13"
translation_url: /wiki/kerberos-ticket-hash-evidence/
---

도메인 컨트롤러 한 대에 서비스 티켓 요청이 성공했다고 기록돼 있습니다. 다른 컨트롤러에서는 앞서 같은 지문의 티켓을 발급했습니다. 두 기록을 연결하면 어디까지 알 수 있을까요? 이 장에서는 Windows 감사 로그에서 티켓 하나를 따라가고, 연결이 끊겨 보일 때 점검할 증거를 다룹니다.

먼저 [Kerberos 인증]({{ '/ko/wiki/kerberos-authentication/' | relative_url }})에서 기본 흐름을 익히세요. 캐시의 티켓 만료 시각이나 지문이 예상과 다를 때는 [티켓 갱신 증거]({{ '/ko/wiki/kerberos-ticket-renewal-evidence/' | relative_url }})를 이어서 읽을 수 있습니다.

## 1. 두 교환에서 같은 티켓 찾기

**키 배포 센터(KDC)**는 Windows 도메인 컨트롤러(DC)에서 동작하는 Kerberos 서비스입니다. 클라이언트는 인증 서비스(AS)에서 **티켓 발급 티켓(TGT)**을 받은 뒤, 티켓 발급 서비스(TGS)에 TGT를 제시해 서비스 티켓을 요청합니다. 받은 서비스 티켓은 별도의 교환에서 응용 서버에 제시합니다. 파일 서버나 응용 서비스는 자체 권한 정책으로 요청한 작업의 허용 여부를 판단합니다.

이벤트의 **티켓 해시**는 티켓의 지문입니다. 티켓이 오간 방향에 맞춰 전체 값을 정확히 비교합니다. 감사 로그에 기록된 해시는 티켓 원본, 계정의 비밀번호 해시, 암호화 키와 별개입니다. 여러 인증 기록을 연결할 수 있는 값이므로 다른 감사 데이터와 마찬가지로 보호합니다. 이 장의 기본 예시는 같은 Kerberos 렐름의 일반 요청입니다. 갱신, 다른 렐름을 위한 추천 티켓(referral TGT), 위임은 별도 맥락이 필요합니다.

<figure>
  <img src="{{ '/assets/diagrams/kerberos-ticket-hash-evidence-ko.svg' | relative_url }}" alt="DC-A가 4768에 TGT 지문 A를 발급한 사실을 기록합니다. DC-B가 4769에서 A를 받아 서비스 티켓 B를 반환합니다. 응용 서비스의 인증과 권한 판정은 별도입니다." width="640" height="420">
  <figcaption>4768의 응답 값과 4769의 요청 값을 대조합니다. 4769의 응답 값은 두 번째 교환에서 반환한 티켓의 지문입니다.</figcaption>
</figure>

| 증거 | 확인할 값 | 판단할 수 있는 범위 |
| --- | --- | --- |
| 성공한 Security 이벤트 `4768` | 갱신된 XML 예제의 `ResponseTicket`, `Status=0x0`, 보고 DC와 시각 | KDC가 이 지문에 해당하는 TGT를 반환했습니다. |
| Security 이벤트 `4769`의 요청 | `RequestTicketHash`, 요청 계정과 주소, 대상 서비스, `Status` | 지문 필드에 값이 있으면 KDC가 그 티켓이 포함된 요청을 받았음을 확인할 수 있습니다. |
| 성공한 Security 이벤트 `4769`의 응답 | `ResponseTicketHash`와 `Status=0x0` | KDC가 반환한 티켓의 지문입니다. 이 장의 기본 사례에서는 서비스 티켓입니다. |
| 응용 서비스 또는 서버 감사 | 기록되는 경우 인증 수락, 세션·요청 ID, 인증 주체, 처리 결과 | 서비스가 인증 요청을 받아들였는지, 이후 어떤 접근을 허용했는지 판단합니다. |

Microsoft에 따르면 Windows Server 2016 이상 DC에서 2025년 1월 14일자 이후 보안 누적 업데이트를 적용하면 4768·4769가 확장된 형식으로 기록됩니다. 공식 확장 XML 예제의 `System/Version`은 `2`입니다. 이전 스키마나 수집기에는 필드가 없을 수 있습니다. 화면에 표시되는 이름과 SIEM 필드명이 다를 수 있으므로 원본 공급자 XML을 확인하세요. 특히 Microsoft는 4768의 항목을 설명문에서 “Response ticket hash”로 부르지만 XML 이름은 `ResponseTicket`입니다. 인덱스 필드에 의존하기 전에 DC 버전과 파서별로 이 매핑을 확인합니다.

## 2. 정상 사례 한 건 따라가기

아래 값과 이름은 모두 가상입니다. `TGT-A`와 `SVC-B`는 각 티켓의 전체 지문을 대신하는 표기입니다. 실제 조사에서는 대소문자를 포함해 전체 필드 값을 비교합니다.

| UTC | 출처 | 관측한 증거 |
| --- | --- | --- |
| 08:00:00 | `dc-a.lab.example` | 4768, 상태 `0x0`. `LAB.EXAMPLE` 계정에 대한 `ResponseTicket=TGT-A`가 기록됩니다. |
| 08:02:00 | `dc-b.lab.example` | 4769, 상태 `0x0`. 파일 서비스에 대한 요청에 `RequestTicketHash=TGT-A`, 응답에 `ResponseTicketHash=SVC-B`가 기록됩니다. |
| 08:02:03 | 파일 서버 감사 | Kerberos로 인증한 세션이 수락됩니다. 이후 파일 읽기는 응용 로그에 거부로 기록됩니다. |

앞의 두 행은 같은 TGT의 발급과 제시로 설명할 수 있습니다. 한 TGT는 여러 차례의 4769 요청에 쓰일 수 있습니다. 렐름과 지문을 기준으로 검색하고, 기록 출처를 설명할 수 있도록 DC 이름도 함께 남기세요. 두 이벤트가 같은 DC에서 나올 필요는 없습니다. 셋째 행의 수락과 거부는 서비스 측 기록으로 판단합니다. 가까운 시각의 서버 로그만으로 특정 티켓 지문과 세션이 연결됐다고 보기는 어렵습니다. 서비스 식별자, 상관관계 ID, 계정과 시각 등 실제 연결 근거와 부족한 식별자를 구분해 적으세요. 캐시된 서비스 티켓을 다시 쓰는 경우에는 새 4769가 생기지 않을 수도 있습니다.

## 3. 블루팀 수집·탐지·대응

1. **수집 범위를 확인합니다.** 조사 대상 DC에서 Security 감사 하위 범주 **Kerberos Authentication Service**(4768)와 **Kerberos Service Ticket Operations**(4769)를 확인하세요. 성공과 실패가 각각 들어오는지 봅니다. 실제 적용 정책, 보안 업데이트와 이벤트 버전, XML 필드, 전달 지연, 보존 기간, 시계 상태, 검색 가능한 DC를 기록합니다. 승인받은 환경에서 정상 로그온으로 파싱 결과를 확인하세요. DC에서는 Kerberos 감사 로그가 대량으로 생성될 수 있습니다.
2. **시각과 출처를 보존합니다.** `TimeCreated`, 수집기 도착 시각, 발행 DC와 채널, 레코드 ID, 스키마 버전, 상태, 원본 해시 필드, 도메인, 주소, 서비스 계정을 남깁니다. Windows에서 같은 도메인을 여러 이름으로 표기할 수 있으므로 신뢰할 수 있는 도메인 매핑을 적용하고 원본도 보존합니다. 재전송으로 확인된 중복은 출처 정보와 함께 제거하되, 로그 초기화로 레코드 ID가 다시 쓰일 수 있음을 고려합니다. 서로 다른 발급 기록은 유지합니다.
3. **조건에 맞는 행을 연결합니다.** 해당 렐름의 성공한 4769 중 요청 해시가 있는 행부터 시작합니다. 같은 렐름의 앞선 성공 4768에서 전체 응답 값이 같은 행을 찾습니다. 조회 기간은 실제 티켓 정책, 캐시·갱신 동작, 수집 지연을 근거로 정합니다. 시각이나 주체가 충돌하는 일치는 검토 대상으로 남기세요. 시계 오차, 수집 범위 누락, 캐시, 갱신, 다른 렐름의 추천 티켓은 각각 확인할 사유입니다. 누락이나 자리표시자 값은 조인에서 제외합니다.
4. **독립 증거로 우선순위를 정합니다.** 평소 계정이 사용하던 서비스 집합이 급격히 바뀌거나 같은 지문의 티켓이 예상하지 않은 출발지에서 나타나면 확인할 가치가 있습니다. 장비 목록, VPN·VDI 출구, NAT, 이동 및 승인된 관리 작업과 비교하세요. 탈취된 티켓이 재사용돼도 같은 지문이 여러 요청에 보일 수 있습니다. 지문이 같아도 누가 어떤 장비에서 세션을 사용했는지는 별개입니다. 반대로 짝을 못 찾은 4769 한 건만으로 티켓 위조를 판단할 수도 없습니다.
5. **대응 판단을 기록합니다.** 원본 DC와 응용 로그를 보존하고, 검색 가능한 DC 범위와 설정 변경, 엔드포인트의 세션 정보를 확인하세요. 서비스 담당자와 요청 및 권한 판정 결과를 확인합니다. 독립 증거에서 자격 증명이나 티켓 오용이 확인되면 사고 대응 절차에 따라 범위 파악, 격리, 복구를 진행합니다. 격리 판단의 근거와 알려진 로그 공백을 구분해 적습니다.

해시는 어떤 티켓이 오갔는지 추적하는 값입니다. 4769의 `TicketEncryptionType`은 티켓 암호화 유형이고 `SessionKeyEncryptionType`은 세션 키 암호화 유형입니다. 이 값으로 티켓 지문이나 서비스 접근 기록을 대신할 수 없습니다. RC4 의존성을 조사할 때는 Microsoft의 별도 안내를 참고하고 실제 DC에 적용된 업데이트 단계를 기록하세요. 암호화 유형 하나로 오용을 판단하지 않습니다.

## 4. 오프라인 방어 검증 실습

[Python 실습 파일]({{ '/assets/downloads/kerberos-ticket-hash-lab.py' | relative_url }})을 내려받고 본인이 관리하는 실습 디렉터리에서 Python 3.10 이상으로 실행하세요. 표준 라이브러리로 파일에 내장된 가상 Windows 이벤트 XML을 읽습니다. 도메인 컨트롤러, 계정, 네트워크는 변경하지 않습니다.

~~~sh
python3 kerberos-ticket-hash-lab.py
~~~

서로 다른 DC 사이의 일치, 중복 전송, 발급 후보가 여러 건인 경우, 해시 누락과 발급 기록 누락, 실패 및 범위를 벗어난 기록을 포함해 9개 사례가 통과해야 합니다. 마지막 줄은 `9/9 cases passed`입니다. 실습의 조회 범위 7,200초는 교육용 설정입니다. 가상 자료에서는 시계, 렐름, 원본 레코드 ID가 명확합니다. 운영 적용 시에는 원본 시계 오차, 실제 필드 매핑, 전달 지연을 따로 확인해야 합니다.

자료를 수정한 뒤 실패하면 Windows 이벤트 XML의 네임스페이스와 정확한 `Data Name`부터 확인하세요. 이어서 이벤트 ID, UTC 시각, 상태, 렐름, 지문의 전체 값을 비교합니다. 파일을 열지 못하면 파일명과 현재 디렉터리를 확인합니다. 이 파일은 가상 XML로 실행해 검증했습니다. Windows DC, WEF, SIEM 동작은 공식 문서를 검토했으며 실행 검증에는 포함하지 않았습니다.

## 5. 확인 문제와 완료 기준

1. **어느 필드끼리 연결하나요?** 4768의 `ResponseTicket`과 4769의 `RequestTicketHash`입니다. 4769의 응답 값은 요청 처리 뒤 반환한 티켓의 지문입니다.
2. **두 행의 DC가 달라도 되나요?** 같은 렐름의 일반 요청에서는 가능합니다. 양쪽 DC를 출처로 기록하고 수집 범위를 확인합니다. 동일성을 비교하는 대상은 티켓입니다.
3. **일치하면 파일을 열었다고 볼 수 있나요?** KDC 관측 두 건이 연결됩니다. 세션을 수락했는지, 파일 읽기를 허용했는지는 파일 서버나 응용 로그에서 확인합니다.
4. **4769만 보이면 어떻게 하나요?** 필드와 상태를 검증하고 현재 조회 범위에서 발급 기록을 관측하지 못했다고 적습니다. 보안 결론을 내리기 전에 DC 수집 범위, 렐름, 발생 시각, 보존 기간, 갱신 여부를 확인합니다.

실습 9개 결과를 재현한 뒤 조사 기록을 한 건 작성해 보세요. 두 이벤트의 출처, 일치하거나 빠진 필드, 확보한 서비스 증거, 아직 확인할 가설을 적으면 이 장을 마친 것입니다.

## 공식 참고자료

검토일은 2026-12-13입니다. 프로토콜 교환은 RFC 4120을, Windows 감사 필드는 Microsoft가 문서화한 2025년 1월 이후 DC 보안 업데이트 및 확장 XML 예제를 기준으로 설명했습니다. 운영 환경에 적용할 때는 실제 정책과 패치 수준을 확인하세요.

- RFC 4120 3.1~3.3절, Kerberos 인증·응용·티켓 발급 교환(2005년 7월). [RFC Editor](https://www.rfc-editor.org/rfc/rfc4120)
- Microsoft Security 이벤트의 XML 예제 및 필드 설명. [이벤트 4768](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768) · [이벤트 4769](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769)
- Microsoft 감사 정책과 암호화 정책 변경 안내. [Kerberos 인증 서비스 감사](https://learn.microsoft.com/windows/security/threat-protection/auditing/audit-kerberos-authentication-service) · [Kerberos 서비스 티켓 작업 감사](https://learn.microsoft.com/windows/security/threat-protection/auditing/audit-kerberos-service-ticket-operations) · [RC4 사용 탐지 및 해결](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)

다음은 [Kerberos 티켓 갱신 증거]({{ '/ko/wiki/kerberos-ticket-renewal-evidence/' | relative_url }})에서 만료 시각과 갱신 한계를 비교해 보세요.
