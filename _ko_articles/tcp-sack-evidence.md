---
title: "TCP ACK와 SACK · 빠진 바이트 범위 읽기"
description: "누적·선택 확인 응답으로 수신 측의 빈 구간, 캡처 누락, 중복 수신을 구분합니다."
category: network
tags: [TCP, SACK, Wireshark, Packet Capture, Blue Team, DFIR]
level: Beginner
updated: "2026-12-02"
translation_url: /wiki/tcp-sack-evidence/
---

TCP 분석기에서 재전송 표시가 나왔습니다. 실제로 데이터가 유실됐을까요, 순서가 바뀌어 도착했을까요, 아니면 센서가 처음 전송된 패킷을 놓쳤을까요? 원인을 판단하기 전에 확인 응답이 가리키는 바이트 범위를 살펴보세요. 연결의 기본 순서는 [TCP 연결과 패킷 증거 입문]({{ '/ko/wiki/tcp-evidence/' | relative_url }})에서 다룹니다.

## 1. ACK와 블록이 가리키는 범위

TCP는 방향마다 별도의 바이트 번호를 사용합니다. 시퀀스 1100에서 시작하는 100바이트는 `[1100,1200)`을 차지합니다. 왼쪽 번호는 포함하고 오른쪽 번호는 제외합니다. SYN과 FIN은 페이로드 길이와 별도로 시퀀스 번호를 각각 하나씩 소비합니다. B에서 A로 보낸 ACK는 A가 전송한 데이터의 번호를 가리킵니다. 실제 시퀀스 번호는 32비트여서 최대값 뒤에 순환합니다. 이 장에서는 순환이 없는 정규화된 예시 번호를 씁니다.

| 신호 | 의미 | 판단 한계 |
|---|---|---|
| 누적 ACK 1100 | 수신 TCP 스택이 순서상 다음으로 기대하는 바이트는 1100입니다. | 그보다 뒤의 바이트가 이미 도착했을 수 있습니다. TCP 수신만으로 앱이 데이터를 처리했다고 볼 수는 없습니다. |
| SACK Permitted | SACK 블록을 받을 수 있음을 SYN에서 알리는 TCP 옵션입니다. | 조사하는 방향의 협상부터 확인하세요. 핸드셰이크가 캡처에 없으면 처음에 어떤 옵션을 알렸는지 알 수 없습니다. |
| SACK 블록 `[1200,1300)` | 수신 측이 1200번부터 1299번까지 연속으로 받았다는 보고입니다. | 수신 측이 보관하던 바이트를 나중에 버릴 수 있는 참고 정보입니다. 한 ACK에 담을 수 있는 블록 수도 제한됩니다. |
| D-SACK | 첫 SACK 블록으로 중복 수신 범위를 알릴 수 있는 확장입니다. | 같은 패킷의 누적 ACK와 첫 블록을 비교하세요. 첫 블록이 ACK보다 아래에 있으면 중복을 보고했을 수 있습니다. RFC 2883은 ACK 위에서 두 번째 블록이 첫 블록을 포함하는 경우도 정의합니다. |

SACK은 빈 구간 전후에서 어떤 데이터가 수신됐는지 송신 측에 알려 줍니다. 누적 ACK가 그대로라면 어느 바이트까지 연속으로 도착했는지 알 수 있지만 이후에 도착한 범위는 SACK을 봐야 합니다. 재전송에는 송신 측 알고리즘과 타이머도 관여합니다. ACK와 SACK만으로 어떤 알고리즘이 재전송을 시작했는지 확정할 수 없습니다.

## 2. 정상적인 빈 구간과 복구 따라가기

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/tcp-sack-evidence-ko.svg' | relative_url }}" width="360" height="318" alt="수신 측이 누적 ACK 1100과 선택 블록 1200부터 1299까지를 보고합니다. 그 순간 1100부터 1199까지는 비어 있고, 이 범위가 도착하면 누적 ACK가 1300으로 전진합니다.">
  <figcaption>같은 TCP 연결의 한 방향에 놓인 가상 바이트 번호입니다. 늦게 도착한 데이터나 재전송이 빈 구간을 채울 수 있습니다.</figcaption>
</figure>

수신 측은 1099까지 받았습니다. 그런데 1100–1199가 오기 전에 1200–1299가 먼저 도착합니다. 수신 측은 `ACK=1100`, `SACK=[1200,1300)`을 보냅니다. 이후 1100–1199가 도착하고 뒤쪽 블록도 그대로 보관돼 있다면 `ACK=1300`으로 두 구간을 모두 확인합니다. 첫 보고는 그 순간 수신 측에 빈 구간이 있었음을 보여 줍니다. 폐기 위치나 영구 손실을 입증하려면 추가 증거가 필요합니다. 중간 구간에서 `ACK=1300`만 보이고 1100–1199가 없다면 캡처가 놓친 구간이나 보지 못한 재전송이 있는지 살펴보세요. ACK는 어느 전송본이 도착했는지 알려 주지 않습니다.

## 3. 블루팀 수집·탐지·대응

1. **방향과 번호 기준을 맞춥니다.** 승인된 양방향 캡처에서 5튜플(양쪽 주소·포트와 전송 프로토콜), 패킷 순서, 시각, 인터페이스, 수집 누락과 잘림을 기록하세요. 같은 연결에 속한 양방향을 찾아 도구와 지점별 시퀀스 번호 기준을 확인합니다. TCP를 종료하는 프록시는 앞뒤에 별도의 연결을 만듭니다. 호스트 캡처는 송수신 오프로딩 때문에 실제 회선과 세그먼트 모양이 다를 수 있습니다.
2. **도구 표시와 원본 필드를 함께 읽습니다.** Wireshark에서 `tcp.stream == 0 && tcp.options.sack_le`를 적용하세요. 0은 해당 캡처에서 확인한 스트림 번호로 바꿉니다. 왼쪽 경계가 해석된 프레임의 `tcp.options.sack_re`와 `tcp.ack`도 함께 보세요. 핸드셰이크와 일반 ACK를 보려면 SACK 필터를 해제합니다. 다른 도구와 비교하기 전에 상대 번호 표시 설정을 확인하세요. TCP 분석 표시는 캡처된 순서와 디섹터 설정에 따라 달라집니다. “ACKed unseen segment”는 캡처에서 보인 데이터 범위와 ACK가 어긋난다는 단서입니다.
3. **다른 지점과 앱 증거를 대조합니다.** 빈 구간은 손실, 재정렬 또는 지연으로 생길 수 있습니다. 미러링 혼잡, 비대칭 경로, 늦게 시작한 캡처, 센서 누락도 자료를 비게 합니다. 중간 장비가 경로를 바꾸거나 연결을 종료할 수 있으며 의도적인 방해도 비슷한 흔적을 남길 수 있습니다. 인터페이스 카운터, 승인된 변경과 엔드포인트·앱 기록을 비교하세요. 수집 설정을 바꾸기 전에 캡처를 보존합니다. 송신 쪽에는 원래 전송이 있고 신뢰할 수 있는 수신 쪽 캡처에서 재전송 때 해당 범위를 처음 봤다면, 담당자와 영향 경로와 시간을 좁힐 수 있습니다. 남은 관측 공백은 결과에 표시하세요. [실제 통신 손실과 캡처 누락]({{ '/ko/wiki/capture-visibility/' | relative_url }})

## 4. 오프라인 실습 · 가상 ACK 관측 일곱 건

승인된 Python 3 환경에서 <a href="{{ '/assets/labs/tcp-sack-evidence/ack-observations.csv' | relative_url }}" download>ack-observations.csv</a>를 받으세요. 각 행은 서로 독립적인 가상 페이로드 구간과 역방향 ACK입니다. `bytes_seen`은 해당 ACK까지 로컬 캡처에서 대상 바이트 전체를 관측했는지를 뜻합니다. 코드는 첫 SACK 블록만 보며 누적 ACK 아래에 있는 단순한 D-SACK 단서만 확인합니다. PCAP을 해석하거나 TCP 복구 알고리즘을 재현하는 실습은 아닙니다.

아래 코드를 CSV 옆에 `review_ack.py`로 저장하고 `python3 review_ack.py ack-observations.csv`를 실행하세요.

```python
import csv
import sys


def classify(row):
    low, high, ack = (int(row[k])
                      for k in ("target_left", "target_right", "ack"))
    if not 0 <= low < high or ack < 0:
        raise ValueError("invalid interval or ACK")
    left, right = row["first_left"], row["first_right"]
    if bool(left) != bool(right) or row["bytes_seen"] not in {"yes", "no"}:
        raise ValueError("incomplete observation")
    if left:
        start, end = int(left), int(right)
        if not 0 <= start < end:
            raise ValueError("invalid SACK interval")
        if end <= ack:
            return "possible-dsack-below-ack"
        if start <= low and high <= end and ack <= start:
            return "target-selectively-acknowledged"
        if ack == low and start >= high:
            return "receiver-gap-with-later-bytes"
    if ack >= high:
        if row["bytes_seen"] == "no":
            return "ack-covers-unseen-bytes"
        return "ack-covers-observed-bytes"
    if ack > low:
        return "partial-cumulative-coverage"
    return "no-target-receipt-shown"


with open(sys.argv[1], newline="", encoding="utf-8") as file:
    results = [(row["case"], classify(row)) for row in csv.DictReader(file)]
for case, result in results:
    print(case, result)
```

| 사례 | 기대 라벨 | 해석 |
|---|---|---|
| hole | `receiver-gap-with-later-bytes` | ACK는 1100에서 멈췄지만 1200부터 받은 블록이 있습니다. |
| ack-unseen | `ack-covers-unseen-bytes` | 수신 측 ACK가 이 캡처에서 빠진 바이트를 포함합니다. |
| duplicate | `possible-dsack-below-ack` | 첫 블록 전체가 같은 패킷의 ACK보다 아래에 있습니다. |
| sack-target | `target-selectively-acknowledged` | 누적 ACK는 도달하지 않았지만 선택 블록이 대상 범위를 포함합니다. |
| partial | `partial-cumulative-coverage` | ACK 1150이 대상의 처음 50바이트를 포함합니다. |
| stalled | `no-target-receipt-shown` | 이 관측에서는 대상 범위를 확인한 ACK나 SACK이 없습니다. |
| matched | `ack-covers-observed-bytes` | 캡처에서 본 대상 전체를 ACK가 포함합니다. |

선택 확인을 누적 확인으로 읽었다면 어느 필드를 비교했는지 보세요. 대조군으로 CSV 복사본의 첫 행에서 SACK 오른쪽 경계 `1300`을 `1199`로 바꿔 실행합니다. 범위가 뒤집혔으므로 라벨을 출력하기 전에 오류가 나야 합니다. 일곱 사례와 대조군은 Python에서 실행했고, Wireshark 필드와 분석 동작은 공식 문서에서 확인했습니다.

## 5. 확인 문제와 완료 기준

1. **ACK 1300이면 바이트 1300도 도착했다는 뜻인가요?** 1300은 다음 바이트의 번호이므로 1299까지 확인한 것입니다.
2. **SACK 예시로 손실 위치를 알 수 있나요?** 수신 시점의 빈 구간과 이후 바이트를 보고한 것입니다. 지점 사이에서 무슨 일이 있었는지 판단하려면 캡처와 시각을 대조하세요.
3. **D-SACK으로 누가 중복을 만들었는지 알 수 있나요?** 중복 바이트의 수신은 알 수 있지만 전송 재시도와 경로상의 복제 등 여러 원인이 가능합니다.

빈 구간이 생기고 사라지는 과정을 그려 보고, 일곱 사례와 역전된 범위의 오류를 재현하세요. 실제 폐기를 보고하기 전에 필요한 추가 증거를 설명할 수 있으면 완료입니다.

## 공식 참고자료

2026년 12월 2일 검토했습니다. RFC 날짜는 발행일이며, Wireshark 필드 제공 범위는 버전에 따라 달라집니다.

- TCP 시퀀스 공간과 ACK의 의미, 2022년 8월. [RFC 9293](https://www.rfc-editor.org/rfc/rfc9293.html)
- 선택 확인의 협상, 블록 경계와 해석, 1996년 10월. [RFC 2018](https://www.rfc-editor.org/rfc/rfc2018.html)
- 중복 수신 보고, 2000년 7월. [RFC 2883](https://www.rfc-editor.org/rfc/rfc2883.html)
- Wireshark TCP 분석 표시와 4.6.10까지의 TCP 표시 필드. [TCP 분석](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvTCPAnalysis.html), [TCP 필드 문서](https://www.wireshark.org/docs/dfref/t/tcp.html)
