---
title: "Zeek TLS 인증서 증거 · ssl.log와 x509.log 연결하기"
description: "연결·TLS·인증서 로그를 대조하고, 기록이 비거나 서로 다를 때 가상 사례 9건으로 판단 근거를 확인합니다."
category: network
tags: [Zeek, TLS, PKI, Network Monitoring, Blue Team, DFIR]
level: Beginner
updated: "2026-12-08"
translation_url: /wiki/zeek-tls-certificate-evidence/
---

**학습 순서** · [Zeek 연결 증거]({{ '/ko/wiki/zeek-conn-evidence/' | relative_url }}) → TLS와 인증서 로그 → [TLS 핸드셰이크와 엔드포인트 증거]({{ '/ko/wiki/tls-handshake-evidence/' | relative_url }}). 핸드셰이크 패킷 자체가 빠졌다면 [캡처 가시성]({{ '/ko/wiki/capture-visibility/' | relative_url }})을 함께 살펴보세요.

수동 관측 센서에 `server_name=reports.example`과 `established=true`가 남았지만 해당 연결의 인증서는 보이지 않습니다. 먼저 센서가 무엇을 볼 수 있었는지부터 확인합니다. TLS 버전, 세션 재개 여부, 패킷 수집 범위에 따라 인증서 가시성이 달라집니다. 네트워크나 TLS 세션이 성립한 뒤에도 웹 애플리케이션의 요청 수락 여부는 별도로 확인해야 합니다.

## 1. 로그 세 종류와 연결 키 두 가지

Zeek는 TLS 분석 로그에 과거 이름인 `ssl.log`를 사용합니다. **UID**는 Zeek의 연결 식별자입니다. 같은 센서나 논리적 데이터셋 안에서 TLS 기록과 전송 계층 기록을 잇습니다. **인증서 지문(fingerprint)**은 설정된 해시로 인증서 바이트를 표현한 값입니다. Zeek 9.0.2의 스키마에서는 서버가 제시한 인증서의 순서가 담긴 배열 `cert_chain_fps`로 `x509.log`의 `fingerprint`를 조회합니다. 클라이언트 쪽 배열은 `client_cert_chain_fps`입니다. 인증서 필드는 TLS 파일 분석 스크립트가 로드됐는지와 핸드셰이크를 실제로 볼 수 있었는지에 따라 달라집니다. 다른 배포의 기록을 합치기 전에 스키마와 해시 정책부터 확인하세요.

<figure style="margin-left:0;margin-right:0">
  <img src="{{ '/assets/diagrams/zeek-tls-certificate-ko.svg' | relative_url }}" alt="conn.log와 ssl.log는 UID로 연결합니다. 서버 인증서 지문이 있다면 x509.log를 지문으로 조회하고, 지문이 없다면 관측 범위를 확인합니다." width="420" height="370">
  <figcaption>그림 1. UID는 연결을 식별하고, 지문은 여러 연결에서 재사용될 수 있는 인증서를 식별합니다.</figcaption>
</figure>

| 기록 | 주로 확인할 증거 | 해석 한계 |
| --- | --- | --- |
| `conn.log` | UID, 양쪽 주소와 포트, 전송 상태, 바이트 수, `missed_bytes` | 수집 공백은 상위 프로토콜 증거가 빠진 이유가 될 수 있습니다. 누락 바이트가 0이라도 핸드셰이크 전체를 봤다고 보장할 수 없습니다. |
| `ssl.log` | UID, 관측된 SNI, 파싱된 버전·암호 스위트, `resumed`, `established`, 관측된 `last_alert` | SNI는 클라이언트가 보낸 이름 힌트입니다. `established`는 분석기 관측 결과입니다. 엔드포인트의 신뢰 판정, HTTP 성공, 애플리케이션 신원은 별도 증거가 필요합니다. |
| `x509.log` | 지문, 주체, 발급자, 유효 기간, 제공되는 확장 필드 | 파싱한 인증서의 설명입니다. Zeek가 중복을 줄이므로 연결보다 오래된 행일 수 있고 여러 연결이 같은 행을 참조할 수 있습니다. |
| 엔드포인트 또는 승인된 TLS 종료 지점 | 검증한 상대 신원, 로컬 신뢰 판정, 요청과 애플리케이션 감사 기록 | 어느 TLS 구간에서 언제 수집됐는지 확인합니다. 백엔드 연결은 다른 인증서를 제시할 수 있습니다. |

오래된 Zeek 예시에는 `ssl.cert_chain_fuids`와 `x509.id`를 잇는 방식이 나옵니다. 그 필드가 실제로 있는 스키마에서만 사용하세요. 파일 ID와 인증서 해시를 직접 비교할 수는 없습니다. 로그 파이프라인이 JSON을 정규화한다면 배열 순서, 누락 값, 지문 표현이 보존되는지도 점검합니다.

## 2. 정상적인 TLS 1.2 관측과 이후 요청 비교

1. 가상 브라우저가 10:00 UTC에 `reports.example`로 TLS 1.2 연결을 엽니다. 센서는 전체 핸드셰이크의 시작과 평문 서버 인증서 메시지를 관측합니다. 전송과 TLS 기록은 같은 UID `c01`을 사용합니다. 서버 배열 첫 항목은 최종 인증서(leaf)의 지문이며, 센서는 인증서 행을 기록합니다.
2. 10:01에 새 전체 핸드셰이크 `c02`가 같은 최종 인증서를 사용합니다. TLS 행은 같은 지문을 가리켜도 중복 제거 때문에 X.509 행이 한 번 더 생성되지 않을 수 있습니다. 수집 범위 내에 보존된 인증서 목록에서 찾고, 타임스탬프가 같아야 한다는 조건은 두지 마세요. 클러스터라면 같은 중복 제거 범위의 다른 워커가 남긴 행을 써야 할 수 있습니다.
3. 세션 키가 없는 수동 TLS 1.3 관측 `c03`과 비교해 보세요. 분석기가 Hello의 일부 정보를 기록할 수 있지만, TLS 1.3에서 인증서 메시지가 전송되는 경우 ServerHello 뒤에서 암호화됩니다. TLS 1.2 재개 세션에서는 새 인증서 교환 자체가 생략될 수 있습니다. 빈 필드만 보여 주는 보고서에서는 두 경우가 비슷해 보입니다.

Encrypted Client Hello(ECH)는 내부 서버 이름을 보호할 수 있습니다. ECH가 사용된 환경에서 보이는 SNI는 바깥쪽 이름일 수 있습니다. HTTP 성공, 계정 사용, 클라이언트가 실제로 검증한 서버 신원이 필요하면 엔드포인트나 승인된 앞단의 기록을 수집하세요.

## 3. 증거를 수집하고 이상 징후 조사하기

| 관측 | 다음 확인 |
| --- | --- |
| 새 인증서 지문 또는 발급자 변경 | 승인된 교체 내역, 서비스·프록시 목록, 엔드포인트 검증 결과와 목적지를 대조합니다. 인증서의 역할과 관측 지점을 기록하세요. 정상 교체나 인그레스 차이, 검사 프록시도 원인이 될 수 있습니다. |
| 지문은 있지만 인증서 목록에 일치하는 행이 없음 | X.509 보존 기간, 중복 제거, 해시 정책, 수집·전달 상태와 조회 범위를 확인합니다. 행을 복구할 수 없다면 관측한 지문을 보존하고 인증서 메타데이터를 확보하지 못했다고 표시합니다. |
| TLS 1.2에서 인증서가 보이지 않고 수집 공백이 있음 | 양방향 패킷, 캡처 시작점, `missed_bytes`, 센서 드롭과 패킷 잘림을 확인합니다. 핸드셰이크 실패로 판단하기 전에 재개 여부와 분석기 정책을 대조합니다. |
| 인증서는 파싱됐지만 `established=false`이거나 경고가 보임 | 패킷이나 엔드포인트 로그로 경고를 보낸 방향을 확인합니다. 신뢰 체인, 호스트 이름, 유효 기간과 정책을 살펴보세요. Zeek 인증서 검증을 켰다면 그 결과에는 센서의 신뢰 루트와 정책이 적용됩니다. |

원본 로그와 승인된 경우 관련 패킷 구간을 보존하세요. UTC 시각, 사이트 또는 센서 범위, 캡처 인터페이스, 양쪽 주소·포트, UID, TLS 버전, 지문, 적용된 정책 버전을 남깁니다. 설명되지 않는 변경은 엔드포인트, 변경 기록, 애플리케이션 결과로 교차 확인합니다. 승인된 기준선에서 벗어난 징후가 여러 출처에서 일치하면 경보를 검토하세요. 인증서, SNI, 목적지 IP 하나만으로 악성코드나 트래픽 가로채기, 실제 수행된 작업을 확정할 수 없습니다.

## 4. 오프라인 실습과 실패 점검

[zeek-tls-certificate-lab.py 다운로드]({{ '/assets/labs/zeek-tls-certificate-lab.py' | relative_url }}){: download="zeek-tls-certificate-lab.py"}. Python 3.8 이상으로 본인 실습 환경에서 실행하세요. 가상 기록만 읽으며 네트워크, 패킷 파일, 별도 패키지가 필요 없습니다. `sensor`는 수집기에서 추가한 필드입니다. 실제 클러스터에서는 이를 논리적 수집 범위로 정규화할 수 있습니다.

```bash
python3 zeek-tls-certificate-lab.py
```

`c02`가 더 오래된 인증서 행에 연결되는 이유와, `c09`에서 다른 관측 지점의 지문이 같아도 해결을 보류하는 이유를 먼저 적어 보세요. `c08`은 TLS 결과가 거짓이어도 인증서 기록과 연결됩니다. 마지막 줄은 `PASS 9/9 synthetic Zeek evidence joins`입니다. 파일을 열 수 없다면 다운로드 위치를 확인하세요. 자료를 수정한 뒤 검증이 실패하면 수집 범위, UID, 지문, `established` 기대값을 하나씩 확인합니다.

**검증 범위.** Python 3.12.16으로 가상 자료를 연결하고 분류했습니다. 필드의 의미는 Zeek 9.0.2 공식 문서로 확인했습니다. 실제 Zeek 설치, 운영 수집기, 실시간 TLS 세션이나 패킷 캡처에서는 실행하지 않았습니다.

## 5. 확인 문제와 완료 기준

1. **TLS 행 두 건이 같은 인증서 행을 가리킵니다. 같은 연결인가요?** 같은 수집 범위 안의 UID를 확인하세요. 서로 다른 연결이 인증서를 재사용할 수 있습니다.
2. **TLS 1.3 행에 SNI는 있고 최종 인증서는 빠질 수 있나요?** ECH의 영향을 받는 Hello 정보가 평문으로 일부 보일 수 있습니다. 인증서가 전송되는 경우 인증서 메시지는 암호화됩니다.
3. **`established=false`인데 X.509 행과 연결하면 무엇을 확인한 건가요?** 해당 TLS 기록에서 파싱한 인증서 메타데이터를 확인한 것입니다. 협상 결과와 애플리케이션 동작에는 각각 증거가 필요합니다.

사례 9건을 재현하고, 두 연결 키를 설명해 보세요. 보존된 목록에서 행이 누락된 경우와 센서가 인증서를 볼 수 없었던 경우를 구분할 수 있으면 이 장을 완료한 것입니다.

## 공식 참고자료

검토일은 2026-12-08입니다. 필드는 Zeek 9.0.2 기준입니다. Zeek의 예시에는 이전 파일 ID 방식도 남아 있습니다. TLS 1.3은 2018년, ECH는 2026년 3월 표준입니다.

- [Zeek · SSL::Info 필드](https://docs.zeek.org/en/current/scripts/base/protocols/ssl/main.zeek.html)
- [Zeek · X509::Info, 해시와 중복 제거](https://docs.zeek.org/en/current/scripts/base/files/x509/main.zeek.html)
- [Zeek · x509.log 예시](https://docs.zeek.org/en/current/reference/logs/x509.html)
- [Zeek · 선택형 인증서 검증 정책](https://docs.zeek.org/en/current/scripts/policy/protocols/ssl/validate-certs.zeek.html)
- [RFC 8446 · TLS 1.3 핸드셰이크](https://www.rfc-editor.org/rfc/rfc8446.html#section-2)
- [RFC 9849 · TLS Encrypted Client Hello](https://www.rfc-editor.org/rfc/rfc9849.html)
