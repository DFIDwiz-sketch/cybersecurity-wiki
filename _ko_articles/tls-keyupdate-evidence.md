---
title: "TLS 1.3 KeyUpdate · 같은 연결에서 바뀌는 트래픽 키"
description: "연결 중 트래픽 키 갱신과 새 핸드셰이크를 구분하고, OpenSSL에서 한 방향과 양방향 갱신을 관측합니다."
category: network
tags: [TLS, Cryptography, OpenSSL, Network Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-08"
translation_url: /wiki/tls-keyupdate-evidence/
---

**학습 순서** · [TLS 핸드셰이크 증거]({{ '/ko/wiki/tls-handshake-evidence/' | relative_url }}) → KeyUpdate → [TLS 1.3 세션 재개와 0-RTT]({{ '/ko/wiki/tls-resumption-evidence/' | relative_url }}).

## 1. 트래픽 키와 인증서 키의 역할

오래 유지된 연결에서 한쪽 끝점이 키 갱신을 기록했고 애플리케이션 데이터도 계속 오갑니다. 클라이언트가 다시 연결한 걸까요? 인증서가 바뀐 걸까요? TLS 1.3의 **KeyUpdate**는 진행 중인 연결에서 레코드를 보호하는 대칭키를 갱신하는 메시지입니다. 송신자가 `Finished`를 보낸 뒤 애플리케이션 트래픽 키로 보호해 전송합니다. 새 핸드셰이크를 시작하는 신호는 아닙니다.

**트래픽 비밀(traffic secret)**은 트래픽 키와 초기화 벡터(**IV**, 레코드별 논스 생성에 쓰이는 값)를 파생하는 데 쓰입니다. TLS는 클라이언트→서버와 서버→클라이언트 방향의 애플리케이션 트래픽 비밀을 따로 관리합니다. 한 방향을 갱신하면 키 스케줄로 다음 비밀을 구하고, 새 키와 IV를 파생하며, 그 키의 레코드 순번을 0부터 시작합니다. KeyUpdate 과정에는 새로운 비대칭 키 교환이 없습니다. 트래픽 키를 갱신해도 인증서로 확인한 상대의 신원과 합의한 애플리케이션 프로토콜은 이어집니다.

트래픽이 많은 연결에서는 키 사용량 한도가 중요합니다. TLS 구현은 다시 연결하지 않고도 키를 갱신해 더 많은 레코드를 보호할 수 있습니다. 표준은 암호 방식별 한도를 다루며, 실제 갱신 시점과 임계값은 구현과 설정의 영향도 받습니다.

<figure>
  <img src="{{ '/assets/diagrams/tls-keyupdate-evidence-ko.svg' | relative_url }}" alt="Finished 뒤 송신자는 기존 쓰기 키로 KeyUpdate를 보낸 후 다음 쓰기 키로 전환합니다. 수신자는 대응하는 읽기 키를 갱신합니다. 반대 방향 갱신을 요청받았다면 수신자는 다음 애플리케이션 데이터 전에 자신의 기존 쓰기 키로 KeyUpdate를 보냅니다.">
  <figcaption>화살표마다 송신 방향이 다릅니다. 갱신 메시지 자체는 그 방향의 기존 키로 보호합니다.</figcaption>
</figure>

## 2. 메시지 순서 따라가기

1. **송신자가 변경을 알립니다.** 기존 쓰기 키로 `KeyUpdate`를 보낸 후, 이어지는 레코드부터 다음 세대 키를 씁니다.
2. **수신자가 변경 알림을 처리합니다.** 기존 읽기 키로 갱신 메시지를 처리하고, 해당 송신 방향에 대응하는 읽기 키를 갱신합니다.
3. **반대 방향은 별도입니다.** `request_update=0`(`update_not_requested`)이면 상대방에게 자신의 쓰기 방향을 바꾸라고 요청하지 않습니다. `request_update=1`(`update_requested`)이면, 표준의 키 갱신 횟수 한도 안에서 상대방은 다음 Application Data 레코드를 보내기 전에 값이 0인 KeyUpdate를 보냅니다. 상대가 한동안 데이터를 보내지 않는다면 이 시점 차이를 고려해야 합니다. 값 1을 다시 보내려면 상대의 KeyUpdate를 먼저 받아야 합니다.

| 사건 | 발생 범위 | 확인할 증거 |
|---|---|---|
| TLS 1.3 KeyUpdate | 기존 TLS 연결 | 복호화 후 핸드셰이크 유형 24. 방향과 `request_update`를 확인한 뒤 이후 앱 데이터를 대조합니다. |
| TLS 1.3 세션 재개 | 새로운 TLS 핸드셰이크 | 새로운 ClientHello와 확인된 사전 공유 키(PSK) 선택. 앞서 받은 세션 티켓만으로 재개 성공을 판단할 수 없습니다. |
| 인증서 갱신 또는 교체 | 인증서 수명 주기와 이후 핸드셰이크 | TLS를 종료하는 올바른 홉에서 일련번호·지문·체인을 확인합니다. 갱신된 인증서 설치는 기존 세션 교체의 증거가 아닙니다. |
| TLS 1.2 재협상 | 지원하는 기존 TLS 1.2 연결 안에서 추가 핸드셰이크 | 협상된 버전과 추가 핸드셰이크를 확인합니다. TLS 1.3에는 재협상이 없습니다. |
| QUIC 키 갱신 | QUIC 패킷 보호 | RFC 9001 §6의 Key Phase를 사용합니다. QUIC 끝점은 이 TLS 핸드셰이크 메시지를 보내지 않습니다. |

**가상 정상 사례.** 기존 TLS 연결에서 클라이언트가 값 1로 갱신을 요청합니다. 다음 클라이언트 요청은 새 송신 키로 보호됩니다. 서버가 그 요청을 읽고 응답을 보낼 때, 서버 방향의 Application Data 레코드 앞에 값 0인 갱신 메시지가 나옵니다. 갱신 전후 애플리케이션 기록은 같은 TLS 구간에 해당합니다. 값 0의 한 방향 갱신에서는 서버가 기존 쓰기 키를 유지하면서도 클라이언트가 새 키로 보낸 데이터를 읽을 수 있습니다.

## 3. 증거 수집과 이상 징후 대응

1. **TLS 구간을 먼저 정합니다.** TLS를 끝내는 프로세스, 협상 버전, 역할, 각 끝점의 주소, 연결 식별자, UTC 시간 범위를 기록하세요. 로드밸런서가 TLS를 종료하고 다시 암호화한다면 서로 다른 TLS 연결이 생깁니다. 한쪽의 갱신을 반대쪽 연결에서도 일어났다고 볼 수 없습니다. 시간차를 두고 재사용된 TCP 주소·포트 조합이나 HTTP 요청 ID만으로 동일 연결을 확정할 수 없습니다.
2. **수집으로 무엇이 보이는지 확인합니다.** 세션 비밀 없이 수동 캡처를 보면 암호화된 TLS 1.3 레코드의 내부 핸드셰이크 유형을 식별할 수 없습니다. 시간 간격, 레코드 크기, TCP 세그먼트 개수만으로 KeyUpdate의 발생이나 횟수를 확정할 수 없습니다. 승인된 세션에서 끝점의 TLS 메시지 추적을 사용하거나, 권한 있는 세션 비밀로 보호된 캡처를 복호화하고 레코드를 재조립합니다. 비밀은 공유 보고서에 넣지 않고 증거 정책에 따라 보관하세요. 평문이 필요 없다면 방향과 메시지 유형 같은 메타데이터를 우선 보존합니다.
3. **기준선과 영향 범위를 확인합니다.** 연결별 갱신 빈도를 트래픽 양, 라이브러리 업데이트, 설정 변경과 대조합니다. 갱신 근처에서 빈도가 급증하거나 연결이 끊겼다면 끝점 경보, TCP 연결 경계, 애플리케이션 결과를 함께 확인하세요. 잘못된 메시지 순서는 프로토콜 오류를 일으킬 수 있습니다. 정상적인 키 사용량 제한이나 구현 변경으로도 빈도가 달라질 수 있습니다. 갱신 자체로 침해나 의도를 확정할 수 없습니다.
4. **확인한 원인에 따라 대응합니다.** 앱이 멈췄다면 승인된 환경에서 한 방향 갱신과 응답 요청의 정상 동작을 재현하고 양 끝점 기록을 비교합니다. 트래픽 비밀 유출이 확인되면 KeyUpdate만으로 그 비밀에서 파생되는 이후 트래픽의 기밀성을 되찾을 수 없습니다. 사고 대응 과정에서 독립적인 비대칭 키 교환이 있는 새 연결로 비밀을 다시 수립하고, 침해된 끝점이나 자격 증명은 별도로 조치합니다.

아래 두 줄은 **복호화·재조립을 완료한** 승인된 TLS-over-TCP 캡처에 적용하는 Wireshark 표시 필터입니다. 세션 비밀이 해당 연결과 일치해야 합니다. 올바른 TCP 스트림을 먼저 찾고 필터를 각각 사용하세요. 결과가 비어 있다면 복호화 실패나 누락 구간도 확인합니다. 항상 메시지 방향과 이후 앱 데이터 증거를 함께 봅니다.

```text
tls.handshake.type == 24
tls.handshake.key_update.request_update == 1
```

## 4. 오프라인 실습 · 메모리에서 실제 TLS 연결 세 가지 관측

[observe-keyupdate.c]({{ '/assets/labs/tls-keyupdate-evidence/observe-keyupdate.c' | relative_url }}){: download="observe-keyupdate.c"}를 내려받으세요. 승인된 Linux 환경에 C 컴파일러, `pkg-config`, OpenSSL 3.x 명령줄 도구와 개발 헤더가 필요합니다. 프로그램은 OpenSSL 메모리 BIO 쌍으로 실제 TLS 레코드를 주고받으며 소켓이나 네트워크를 사용하지 않습니다. 수명이 짧은 `localhost` 시험 인증서를 클라이언트에서 검증하고 OS 신뢰 저장소는 건드리지 않습니다. 메시지 콜백은 클라이언트 쪽만 관측하며 비밀이나 앱 데이터 본문을 출력하지 않습니다.

다운로드한 디렉터리에서 같은 셸로 실행하세요. 시험용 키와 인증서는 임시 디렉터리에 두고 실습이 끝나면 그 디렉터리를 정리합니다.

```sh
(
  lab_dir=$(mktemp -d) || exit 1
  trap 'rm -rf -- "$lab_dir"' EXIT
  openssl req -x509 -newkey rsa:2048 -noenc -days 1 \
    -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost' \
    -keyout "$lab_dir/local-key.pem" -out "$lab_dir/local-cert.pem" &&
  cc -std=c11 -Wall -Wextra -o "$lab_dir/observe-keyupdate" observe-keyupdate.c \
    $(pkg-config --cflags --libs openssl) &&
  "$lab_dir/observe-keyupdate" "$lab_dir/local-cert.pem" "$lab_dir/local-key.pem"
)
```

| 실습 | 클라이언트에서 기대하는 관측 |
|---|---|
| 대조군 | ClientHello 1건, 갱신 0건. |
| 내 송신 방향 갱신 | ClientHello 1건 및 값 0인 KeyUpdate 송신 1건. 상대 갱신은 요청하지 않습니다. |
| 내 방향 갱신과 상대 방향 갱신 요청 | ClientHello 1건, 값 1인 갱신 송신 1건과 값 0인 갱신 수신 1건. |

각 실습은 갱신 시점 앞뒤로 양방향 앱 바이트가 제대로 전달되는지 확인합니다. `PASS` 세 줄과 종료 상태 0이 기대 결과입니다. 컴파일이 실패하면 컴파일러, `pkg-config`, OpenSSL 헤더를 확인합니다. 인증서 오류라면 생성한 경로, 호스트 이름, 유효기간을 확인하세요. 인증서 인수에 존재하지 않는 경로를 주는 실패 대조에서는 준비 단계에서 종료 상태가 0이 아니어야 합니다. 세 실습과 인증서 누락 대조는 클라우드 Linux의 OpenSSL 3.5.9로 실행했습니다. Wireshark 필터는 공식 필드 문서로 확인했습니다. 이 실습은 PCAP을 만들거나 실제 프록시를 거치지 않습니다.

## 5. 확인 문제와 완료 기준

1. **값 0인 KeyUpdate를 받으면 수신자의 쓰기 키도 바로 바뀌나요?** 송신 방향에 대응하는 읽기 키가 갱신됩니다. 수신자는 자기 쓰기 키를 별도로 갱신할 수 있습니다.
2. **값 1을 봤지만 캡처가 끝날 때까지 응답이 없다면 무엇을 보고하나요?** 요청과 관측이 끝난 지점을 기록합니다. 같은 구간에서 이후 상대 Application Data가 있었는지, 복호화됐는지 확인합니다.
3. **수동 캡처에서 패킷 크기 변화로 KeyUpdate와 세션 재개를 구분할 수 있나요?** KeyUpdate는 복호화된 메시지나 끝점 추적으로 확인합니다. 재개는 새 핸드셰이크와 PSK 선택을 근거로 판단합니다.

한 방향 갱신과 상대 갱신 요청의 추적 결과를 설명하고, 연결 식별 정보·방향·요청 값·데이터 전달 여부·수집 한계를 기록하면 실습을 마친 것입니다.

## 공식 참고자료

**2026-12-08 검토.** 2026년 7월 RFC 9846은 2018년 8월의 초기 TLS 1.3 명세 RFC 8446을 대체했습니다. 아래 절 번호는 현행 명세를 따릅니다.

- IETF, 2026년 7월. [RFC 9846 §4.7.3](https://datatracker.ietf.org/doc/html/rfc9846#section-4.7.3) · [§7.2 트래픽 비밀 갱신](https://datatracker.ietf.org/doc/html/rfc9846#section-7.2) · [§5.5 키 사용량 한도](https://datatracker.ietf.org/doc/html/rfc9846#section-5.5)
- IETF, 2021년 5월. [RFC 9001 §6 QUIC 키 갱신](https://www.rfc-editor.org/rfc/rfc9001.html#section-6)
- OpenSSL 3.5 문서. [SSL_key_update](https://docs.openssl.org/3.5/man3/SSL_key_update/) · [메모리 BIO 쌍](https://docs.openssl.org/3.5/man3/BIO_s_bio/) · [메시지 콜백](https://docs.openssl.org/3.5/man3/SSL_CTX_set_msg_callback/)
- Wireshark, 검토일 기준 문서. [TLS 표시 필터](https://www.wireshark.org/docs/dfref/t/tls.html) · [TLS 복호화](https://wiki.wireshark.org/TLS)

[TLS 1.3 종료와 HTTP 응답 완료]({{ '/ko/wiki/tls-close-notify-evidence/' | relative_url }})에서 TCP FIN, TLS 종료 알림, HTTP 본문 경계를 각각 확인하는 방법을 이어서 학습합니다.
