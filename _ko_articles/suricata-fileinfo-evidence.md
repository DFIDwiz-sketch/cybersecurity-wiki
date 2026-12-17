---
title: "Suricata Fileinfo · 파일 관측부터 추출본 검증까지"
description: "Suricata EVE fileinfo를 HTTP 트랜잭션과 연결하고, 파일 관측과 저장을 구분해 추출본을 검증합니다."
category: blue-team
tags: [Suricata, HTTP, File Analysis, Network Monitoring, Blue Team, DFIR]
level: Beginner
updated: "2026-12-17"
translation_url: /wiki/suricata-fileinfo-evidence/
---

**학습 목표.** EVE 파일 기록과 같은 HTTP 트랜잭션을 찾고, 센서가 어디까지 관측했는지 설명하며, 확보한 사본이 그 기록과 일치하는지 판단합니다. 경보와 트랜잭션의 관계가 궁금하면 [Suricata EVE 트랜잭션 증거]({{ '/ko/wiki/suricata-eve-transaction-evidence/' | relative_url }})부터 읽어 보세요.

## 1. 파일 메타데이터, 추출, 검증

**플로**는 관련 패킷을 하나의 통신으로 묶은 단위입니다. **트랜잭션**은 그 안에서 일어나는 애플리케이션 수준의 교환입니다. HTTP 요청과 그 응답이 한 예입니다. 프로토콜 파서는 교환 내용을 해석해 파일을 식별할 수 있을 때 해당 바이트를 재구성합니다. **EVE**는 Suricata의 JSON 이벤트 출력입니다. `fileinfo` 이벤트는 파서가 파일 하나를 어떻게 추적했는지 상태와 함께 남기고, 해시를 구할 수 있으면 함께 기록합니다.

EVE의 `files` 로거는 메타데이터를 남깁니다. 바이트를 디스크에 추출하려면 별도의 `file-store` 출력과 해당 파일에 적용되는 저장 정책이 필요합니다. **SHA-256 해시**는 특정 바이트열의 요약값입니다. 확보한 사본의 해시를 다시 계산하면 기록된 해시와 같은 바이트인지 대조할 수 있습니다.

| 증거 | 판단에 쓰는 방법 | 함께 확인할 항목 |
| --- | --- | --- |
| `flow_id`, 트랜잭션 ID | 같은 센서와 실행 구간에서 HTTP 교환을 찾습니다. | HTTP의 최상위 `tx_id`와 `fileinfo.tx_id`를 맞춥니다. 0도 유효한 ID입니다. |
| `filename`, `size` | 파서가 추적한 이름과 크기를 확인합니다. | 이름은 외부 입력일 수 있습니다. 추적 크기는 원본이나 단말의 파일 크기와 다를 수 있습니다. |
| `state`, `gaps` | 파서가 파일을 끝까지 관측했는지 판단합니다. | `TRUNCATED`나 `gaps:true`는 관측의 한계를 보여 줍니다. 오류·미확인 상태와 필드 누락도 살핍니다. |
| `stored`, `storing` | 저장됐다는 기록이나 진행 중인 저장을 확인합니다. | 해당 센서와 보존 기간을 확인한 뒤 사본이 지금도 있는지 확인합니다. |
| `sha256` | 기록된 해시와 확보한 바이트의 해시를 비교합니다. | 이 필드는 없을 수 있습니다. 일치하더라도 잘림이나 누락 여부를 별도로 확인합니다. |

## 2. 정상 사례 · 보고서 다운로드

**가상 예시.** 승인된 센서가 내부 서비스 구간의 평문 HTTP를 관측합니다. HTTP 기록에 `GET /reports/summary.txt`, 상태 코드 `200`, `flow_id:7201`, `tx_id:0`이 남습니다. 같은 센서의 같은 실행 구간에서 남긴 `fileinfo`에는 `fileinfo.tx_id:0`, `file_id:11`, `size:16`이 있습니다. `state:"CLOSED"`, `gaps:false`, `stored:true`와 함께 마지막 줄바꿈을 포함한 `training report\n`의 SHA-256도 기록됐습니다.

1. 센서, 실행 구간, 플로, 트랜잭션을 모두 대조합니다. 트랜잭션 하나에 여러 파일 객체가 들어갈 수 있으므로 각각의 기록과 `file_id`가 있으면 그 값도 보존합니다. 다른 센서나 실행 구간에서 같은 파일 ID가 나올 수 있습니다.
2. 해당 센서의 설정에서 보존 사본의 위치를 확인합니다. file-store v2는 SHA-256 해시의 첫 두 16진수 문자로 된 디렉터리 아래에 전체 해시를 이름으로 파일을 저장합니다. 사본을 확보하기 전에 저장 상태와 사건 시각이 보존 기간에 들어오는지 확인합니다.
3. 사본의 해시를 계산하고 기록된 해시와 크기를 대조합니다. 두 값이 일치하면 센서가 기록한 파일 바이트와 일치한다고 보고할 수 있습니다. 단말에 저장됐는지, 앱이 받았는지, 실행됐는지는 필요한 경우 별도의 자료로 확인합니다. HTTP `200`은 서버가 보낸 응답 상태입니다.

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/suricata-fileinfo-evidence.ko.svg' | relative_url }}" width="360" height="418" style="max-width:100%;height:auto" alt="같은 센서와 실행 구간에서 HTTP 교환을 찾고, 파일 상태와 저장 여부를 읽은 뒤, 추출본 해시를 대조하고 앱이나 단말의 결과를 별도로 확인합니다.">
  <figcaption>트랜잭션 연결, 센서가 관측한 내용, 단말에서 일어난 결과에는 각각 근거가 필요합니다.</figcaption>
</figure>

## 3. 오용과 관측 공백

익숙한 파일 이름이 예상 밖의 전송에서 나타날 수 있습니다. 정상적인 보고서 다운로드와 정책 위반 전송에 같은 경로, 파일 이름, 성공 응답이 남을 수 있습니다. 전송 방향, 인증된 계정, 승인된 목적지, 앱의 감사 로그를 대조하세요. 룰이나 저장 정책은 센서가 왜 파일을 따로 기록했는지 설명하는 데 도움이 됩니다. 파일 이름이나 저장 조건만으로 악성 여부나 공격자를 판단할 수 없습니다.

파일 기록이 없으면 센서가 암호화된 구간을 봤는지, 프로토콜 파서가 파일을 인식할 수 있는지, 캡처·재조립에서 데이터가 빠졌는지, 수집기에 이벤트가 도착했는지 확인합니다. 스트림 깊이 제한이나 프로토콜의 본문 크기 설정 때문에 관측이 잘릴 수도 있습니다. 승인된 관측 지점이 TLS 종료 전인지 후인지 확인하세요. 어느 범위까지 볼 수 있는지 판단하려면 파서, 로거, 캡처 설정 버전도 함께 확인해야 합니다.

같은 내용이 반복 추출되면 file-store 사본의 시각 정보가 갱신될 수 있습니다. 디스크 수정 시각만으로 특정 트랜잭션에 해시를 연결하기는 어렵습니다. 정확한 시간 순서가 필요한 조사에서는 원본 EVE 행과 실행 구간 정보를 보존하세요.

## 4. 블루팀의 수집·탐지·대응

1. **핵심 증거를 수집합니다.** 원본 HTTP·`fileinfo` 이벤트, UTC 시각, 확인된 전송 방향, 센서와 실행 구간 또는 캡처 ID, 적용 설정을 보존합니다. 패킷 유실, TCP 재조립, 로그 전달 상태가 각각 어디서 측정되는지 기록합니다. 앱 감사 로그와 단말 텔레메트리는 별도 수집원이므로 수집 범위와 시계 차이를 확인하세요. JSON을 인덱싱할 때는 식별자 정수의 정밀도를 보존합니다.
2. **전송 단위로 판단합니다.** 검색을 센서 하나와 해당 실행 구간으로 좁힙니다. 플로와 트랜잭션으로 묶은 뒤 파일 기록을 하나씩 검토합니다. 연결 후보가 여럿이거나, 저장됐다는 사본을 찾을 수 없거나, 해시가 다르면 조사 대상으로 표시합니다. 사본이 없을 때는 로거 설정과 보존 정책부터 확인합니다. 정책상 허용된 전송 방향에 맞는지, 계정과 앱 기록이 설명하는 거래인지 확인한 뒤 대응 범위를 정합니다.
3. **근거가 확보되면 보존하고 대응합니다.** 증거 취급 정책에 따라 승인된 사본을 확보합니다. 의심스러운 파일을 열거나 실행하지 않은 상태에서 해시를 계산합니다. 해시가 다르면 기록과 사본의 출처 및 확보 시각을 보존하고, 올바른 객체를 선택했는지와 보존·내보내기 과정을 살핍니다. 단말 기록으로 피해가 확인되면 사고 대응 절차에 따라 영향받은 단말을 파악하고 노출을 차단합니다.

캡처와 로그 전달의 공백은 [Suricata 센서 상태 증거]({{ '/ko/wiki/suricata-sensor-health-evidence/' | relative_url }})에서, 별도 센서가 파일 객체를 식별하는 방식은 [Zeek HTTP 파일 증거]({{ '/ko/wiki/zeek-http-file-evidence/' | relative_url }})에서 이어서 살펴볼 수 있습니다.

## 5. 오프라인 실습 · 가상 사례 13건 검증

[Python 실습 파일 다운로드]({{ '/assets/labs/suricata-fileinfo-evidence.py' | relative_url }}). 승인된 장비에서 쓰기 가능한 디렉터리를 열고 Python 3.10 이상을 사용합니다. 필드 출력까지 확인하려면 jq 1.7도 준비합니다. 실습은 가상 이벤트와 메모리 안의 무해한 문장을 사용합니다. 네트워크 전송이나 실제 캡처 읽기, Suricata 설치는 필요하지 않습니다. 예시 JSON 행의 `sensor`와 `run`은 수집기에서 붙여 줄 수 있는 출처 정보입니다.

~~~bash
python3 suricata-fileinfo-evidence.py
python3 suricata-fileinfo-evidence.py --emit-eve > training.eve.jsonl
jq -c 'select(.event_type == "fileinfo") |
  {flow_id, tx_id: .fileinfo.tx_id, state: .fileinfo.state,
   gaps: .fileinfo.gaps, stored: .fileinfo.stored,
   size: .fileinfo.size, sha256: .fileinfo.sha256}' training.eve.jsonl
~~~

첫 명령의 마지막 줄은 `13/13 matched`입니다. 둘째 명령은 가상 HTTP 이벤트와 파일 이벤트를 하나씩 출력합니다. jq 출력에서 플로 `7201`, 트랜잭션 `0`, 상태 `CLOSED`, `gaps:false`, `stored:true`, 크기 `16`, `db02dd1c`로 시작하는 SHA-256을 확인하세요. jq는 필드를 골라 표시하는 역할만 합니다. 기록 연결과 사본 검증은 Python 실습에서 수행합니다.

| 실습 결과 | 점검할 항목 |
| --- | --- |
| `http-unresolved` 또는 `http-ambiguous` | 센서, 실행 구간, 트랜잭션 ID 유무와 원본 행의 중복을 확인합니다. |
| `incomplete-observation` 또는 `completeness-unverified` | 누락, 파서 상태, 스트림 및 프로토콜 관측 한계를 확인합니다. |
| `stored-copy-unavailable` | 해당 센서의 보존 기간, 보관 위치, 접근 권한을 확인합니다. |
| `copy-disagrees` | 확보한 객체와 해시 계산 대상을 다시 확인합니다. 크기가 같아도 바이트는 다를 수 있습니다. |

**검증 범위.** Python 3.12로 가상 사례 13건을 실행했고 jq 1.7로 필드 출력을 확인했습니다. Suricata 8.0.8 동작은 OISF 문서로 확인했습니다. 실제 센서와 패킷 재생, 파일 추출은 운영 환경에서 별도로 검증해야 합니다.

## 6. 확인 문제와 완료 기준

1. 두 기록에 플로 `7201`과 트랜잭션 `0`이 있지만 센서가 다릅니다. 연결해도 될까요? **해설.** 연결을 보류합니다. ID 값이 같아도 같은 통신을 처리한 기록인지는 확인되지 않습니다.
2. 사본 해시는 일치하지만 파일 상태가 `TRUNCATED`입니다. 무엇을 보고할 수 있나요? **해설.** 일치하는 해시로 사본의 바이트를 설명할 수 있습니다. 전체 파일을 확인하려면 별도 자료가 필요합니다.
3. `stored:true`인데 사본이 없습니다. 기록이 틀렸다고 볼 수 있을까요? **해설.** 먼저 해당 센서와 보존 기간을 확인합니다. 이 값은 이벤트 기록 시점의 저장 사실을 나타냅니다.

**완료 기준.** 정상 사례를 재현하고, 해시가 일치해도 다른 센서의 트랜잭션과 연결할 수 없는 이유, 잘린 파일의 관측이 불완전한 이유, 크기만 같을 때 검증할 수 없는 이유를 각각 설명해 보세요.

## 7. 공식 참고자료

**2026년 12월 17일 검토.** 아래 Suricata 문서는 **8.0.8**과 **file-store v2** 기준입니다. Suricata 6에서 제거된 file-store v1 설명은 이전 형식에 해당합니다.

- EVE 구조와 로거 설정. [OISF EVE JSON 형식](https://docs.suricata.io/en/suricata-8.0.8/output/eve/eve-json-format.html) · [OISF EVE 출력](https://docs.suricata.io/en/suricata-8.0.8/output/eve/eve-json-output.html)
- 저장 구조, 중복 파일 처리와 관측 범위. [OISF 파일 추출](https://docs.suricata.io/en/suricata-8.0.8/file-extraction/file-extraction.html) · [OISF 설정](https://docs.suricata.io/en/suricata-8.0.8/configuration/suricata-yaml.html)
- 필드 출력과 JSON 필드 접근. [jq 1.7 매뉴얼](https://jqlang.org/manual/v1.7/)

[이전 · Suricata EVE 트랜잭션 증거]({{ '/ko/wiki/suricata-eve-transaction-evidence/' | relative_url }}) · [다음 · Zeek HTTP 파일 증거]({{ '/ko/wiki/zeek-http-file-evidence/' | relative_url }})
