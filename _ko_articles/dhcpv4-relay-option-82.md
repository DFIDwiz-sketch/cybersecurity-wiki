---
title: "DHCPv4 릴레이와 Option 82 · 요청과 응답 따라가기"
description: "클라이언트 쪽과 서버 쪽 DHCPv4 증거를 대조해 릴레이 정보를 해석하고, 응답이 보이지 않는 구간을 좁힙니다."
category: network
tags: [DHCP, Option 82, Wireshark, Network Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-02"
translation_url: /wiki/dhcpv4-relay-option-82/
---

스위치를 교체한 뒤 특정 VLAN의 새 장치들이 주소를 받지 못합니다. 서버 기록에는 임대 확정 응답이 있지만 클라이언트 쪽 캡처에는 없습니다. 이때는 릴레이 양쪽에서 같은 트랜잭션을 따라가 보세요. 서버가 응답을 기록했는지, 서버 쪽 망에서 응답이 실제로 보였는지, 클라이언트 링크까지 도달했는지는 각각 다른 증거로 확인합니다.

전체 임대 순서는 [DHCPv4 임대 기록 조사]({{ '/ko/wiki/dhcp-lease-evidence/' | relative_url }})에서 먼저 살펴보세요. 미러 포트가 어느 트래픽까지 보는지는 [VLAN 태그와 센서 가시성 조사]({{ '/ko/wiki/vlan-capture-evidence/' | relative_url }})에서 이어서 확인할 수 있습니다.

## 1. 릴레이 주소와 접속 지점 정보 읽기

네트워크 설정을 아직 받지 못한 클라이언트는 로컬 링크에서 DHCP 메시지를 브로드캐스트할 수 있습니다. **릴레이 에이전트**는 이를 받아 다른 네트워크에 있는 지정된 DHCP 서버로 전달합니다. 서버 한 곳에서 여러 링크를 지원할 수 있고, 릴레이는 서버 응답을 클라이언트가 연결된 링크로 되돌려 줍니다.

| 필드 | 어떤 정보인가요? | 무엇과 대조하나요? |
|---|---|---|
| `giaddr` · 릴레이 에이전트 주소 | 고정 DHCP 헤더 필드입니다. 일반적인 DHCPv4 릴레이 구성에서 서버가 응답을 돌려보낼 주소이며, 서브넷을 고르는 단서로도 쓰입니다. | 릴레이 인터페이스와 라우팅 인벤토리를 확인하세요. 바깥 IPv4 헤더의 출발지, 클라이언트에 제공하는 기본 게이트웨이는 각각 별도 필드입니다. |
| Option 82 · 릴레이 에이전트 정보 | 릴레이가 덧붙일 수 있는 메타데이터입니다. 하위 옵션 1인 Circuit ID는 요청이 들어온 회선을, 하위 옵션 2인 Remote ID는 접속망 설계에 따라 상대 장비나 접속 대상을 나타낼 수 있습니다. | 릴레이별 범위 안에서 원본 바이트를 비교하고 장비 설정에 맞춰 해석하세요. 서로 다른 릴레이가 모두 `p17`이라는 회선 이름을 쓸 수 있습니다. |
| `xid`와 클라이언트 식별 필드 | 트랜잭션 ID는 요청과 응답을 연결하는 단서입니다. Option 61(있는 경우 클라이언트 식별자)과 `chaddr`(클라이언트 하드웨어 주소)는 클라이언트를 구분하는 데 도움이 됩니다. | 원본 값을 보존하고 서버가 실제로 어느 필드를 쓰는지 확인하세요. 짧은 시간 구간과 관측한 네트워크 범위도 함께 사용하세요. `xid`가 같아도 서로 다른 교환일 수 있습니다. |
| `yiaddr`와 Option 54 | 제안 또는 확정 응답에서 `yiaddr`는 제안하거나 할당한 주소를 담습니다. 메시지에 Option 54가 있으면 DHCP 서버 식별자를 확인할 수 있습니다. | 기대한 주소 풀과 승인된 서버 목록을 실제 범위 및 장애 조치 설정과 대조하세요. |

장비에서 지원하고 설정한 경우 Option 82의 Link Selection 하위 옵션으로 주소를 할당할 링크를 지정할 수 있습니다. 응답을 받을 릴레이 주소와 별개로 결정되는 값이므로, 서버가 잘못된 네트워크를 골랐다고 판단하기 전에 실제 하위 옵션과 주소 풀 설정을 함께 보세요. DHCPv6의 릴레이 메시지와 식별자는 별도입니다. [DHCPv6 임대 증거]({{ '/ko/wiki/dhcpv6-lease-evidence/' | relative_url }})

## 2. 정상적인 임대 확정 응답 따라가기

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/dhcpv4-relay-option-82-ko.svg' | relative_url }}" width="360" height="364" alt="클라이언트 쪽 요청에는 Option 82가 없습니다. 릴레이는 서버 쪽 요청에 giaddr와 Option 82를 추가합니다. 서버는 확정 응답에 Option 82를 그대로 넣고, 릴레이는 클라이언트 링크로 전달하기 전에 이를 제거합니다.">
  <figcaption>Option 82 삽입을 켠 단일 릴레이 구성입니다. 서버 쪽 센서에서는 요청에 삽입된 값과 응답에 그대로 담긴 값을 볼 수 있습니다.</figcaption>
</figure>

가상 예시에서 A 지점 VLAN 110의 클라이언트가 서버 제안을 선택하고 `xid=0x3a71c204`인 DHCPREQUEST를 보냅니다. 접속망 센서에서는 `giaddr=0.0.0.0`이고 Option 82가 없습니다. 서버 쪽 센서에서는 릴레이가 `giaddr=192.0.2.1`과 Option 82 값 `0103703137020473772d61`을 넣은 요청을 봅니다. 이 자료에서 앞의 `01 03`은 하위 옵션 1과 값의 길이 3바이트를 뜻합니다. 뒤따르는 값이 `p17`입니다. 다음 `02 04`에는 4바이트 값 `sw-a`가 이어집니다. 실제 장비는 사람이 읽는 문자열 대신 이진 식별자를 사용할 수 있습니다.

서버는 설정된 주소 풀에서 `192.0.2.42`를 할당하고 `192.0.2.1`의 UDP 67번으로 DHCPACK를 돌려보냅니다. Option 82를 인식하는 서버는 응답에 담을 수 있을 때 원본 바이트를 그대로 넣습니다. 옵션을 추가했던 릴레이나 신뢰된 하위 장비는 응답을 클라이언트에게 보내기 전에 그 옵션을 제거합니다. 따라서 이 구성에서는 접속망에서 본 ACK에 Option 82가 없어도 정상입니다. 클라이언트의 유니캐스트 갱신은 서버에 직접 닿을 수 있어 이 네 지점 예시의 범위를 벗어납니다. 삽입 기능을 끈 릴레이, 옵션을 지원하지 않거나 응답 공간이 부족한 서버, 다중 릴레이 구성에서도 관측 결과는 달라질 수 있습니다.

## 3. 두 관측 지점으로 장애 구간 좁히기

신뢰 경계 밖에서 들어온 접속 정보를 그대로 정책에 사용하면, 잘못된 주소 풀이나 구성이 적용될 수 있습니다. RFC 3046은 첫 번째 릴레이가 신뢰하지 않는 회선에서 `giaddr`가 0인데 이미 Option 82가 있는 요청을 받으면 버리고 오류 횟수를 늘리도록 합니다. 반면 신뢰된 하위 스위치가 라우팅 릴레이에 도착하기 전에 해당 옵션을 넣는 정상 구성도 있습니다. 실제로 어떤 포트가 신뢰 대상인지, 장비 카운터에 무엇이 남았는지 확인한 뒤 원인을 판단하세요.

1. **양쪽 구간을 수집하세요.** 승인된 미러 또는 캡처 지점에서 접속망과 릴레이의 서버 방향을 양방향으로 봅니다. 패킷 시각과 센서 간 시각 차이, 프레임 번호, 인터페이스, VLAN 또는 VRF(라우팅 문맥), 캡처 손실과 수집 길이를 기록하세요. DHCP 헤더와 옵션 전체가 보여야 합니다. 회선을 실제 장치에 연결할 때는 스위치의 포워딩 이력이나 동등한 기록을 확인하고, 원본 식별자에는 필요한 인원만 접근하도록 합니다.
2. **교환이 어디까지 보였는지 확인하세요.** 메시지 유형, 트랜잭션 ID, 클라이언트 식별 정보, 시각과 네트워크 범위를 대조합니다. 서버 쪽에는 ACK가 있고 접속망에서 보이지 않으면 릴레이 응답·폐기 카운터, VLAN 송출 상태, 접속망 센서의 가시성과 수집 손실을 차례로 확인합니다. 요청이 서버에 닿았는데 그곳에서 ACK가 보이지 않으면 서버 로그와 주소 풀 여유, 정책 결과, NAK 또는 다른 서버의 응답 여부를 확인하세요.
3. **승인된 평상시 구성과 비교하세요.** 유입 범위별로 릴레이 주소, Option 82 바이트 또는 제안된 주소 풀의 변화가 반복되는지 살피고, 승인된 변경과 릴레이·장애 조치 서버 목록에 대조합니다. 평소 옵션을 돌려주는 경로에서 응답의 옵션이 갑자기 사라지면 그 지점을 조사하세요. 경계 오류가 급증했으면 해당 유입 경로부터 확인합니다. 이미 잘못된 설정이 클라이언트에 적용됐다면 시각과 VLAN으로 영향을 받은 임대를 좁히고, 증거를 보존한 뒤 담당자와 승인된 설정 복원 및 대상 장치의 임대 갱신을 조율합니다.

기존 DHCPv4 캡처를 Wireshark에서 열었다면 표시 필터 `dhcp.id == 0x3a71c204`부터 사용해 보세요. 양쪽 구간의 `dhcp.ip.relay`, `dhcp.ip.your`, Option 82 전체를 확인합니다. `dhcp.option.type == 82`는 옵션이 포함된 프레임을 찾는 보조 필터입니다. 옵션이 없는 패킷도 잡혔는지 확인할 때는 이 필터를 해제하세요. 필드 이름은 Wireshark 3.0.0–4.6.10 공식 문서에서 확인했습니다. 아래 실습은 Wireshark 실행 없이 정리된 기록으로 진행합니다.

## 4. 오프라인 실습 · 가상 트랜잭션 다섯 건 비교하기

실행 권한이 있는 환경에서 Python 3와 <a href="{{ '/assets/labs/dhcpv4-relay-option-82/relay-observations.csv' | relative_url }}" download>relay-observations.csv</a>를 사용하세요. 실제 패킷과 페이로드를 넣지 않은 가상 자료입니다. 한 짧은 관측 구간에서 센서 위치와 트랜잭션 문맥을 바탕으로 단계를 미리 정리했습니다. 빈 `option82` 칸은 패킷 전체를 읽었으나 옵션이 없다는 뜻입니다. 행 자체가 없으면 해당 단계가 관측되지 않았다는 뜻입니다. 스크립트는 각 그룹에 접속망 요청 한 건과 나머지 단계별 최대 한 건을 기대합니다. 실환경에서는 원본 시간을 맞추고 재전송을 보존한 뒤, 어느 교환에 속하는지 확인하고 나서 이 형식으로 줄이세요.

아래 코드를 CSV와 같은 폴더에 `review_relay.py`로 저장하고 `python3 review_relay.py relay-observations.csv`를 실행하세요.

```python
import csv
import sys
from collections import defaultdict

transactions = defaultdict(dict)
with open(sys.argv[1], newline="", encoding="utf-8") as file:
    for row in csv.DictReader(file):
        key = (row["scope"], row["client"], row["xid"])
        stages = transactions[key]
        if row["stage"] in stages:
            raise SystemExit(f"Ambiguous repeated stage: {key}")
        stages[row["stage"]] = row

for (scope, client, xid), stages in sorted(transactions.items()):
    access = stages["access-request"]
    request = stages.get("server-request")
    reply = stages.get("server-ack")
    delivered = stages.get("access-ack")

    if scope == "local":
        result = "direct-ack-seen" if delivered else "direct-ack-not-seen"
    elif access["option82"] and access["giaddr"] == "0.0.0.0":
        result = "check-ingress-trust-and-counters"
    elif not request or not reply:
        result = "server-side-pair-incomplete"
    elif not request["option82"] or request["option82"] != reply["option82"]:
        result = "check-server-side-option82"
    elif not delivered:
        result = "ack-not-seen-on-access"
    elif delivered["option82"]:
        result = "check-removal-point"
    else:
        result = "relay-flow-seen"
    print(scope, client, xid, result)
```

| 범위와 클라이언트 | 기대 출력 | 결과에서 확인할 것 |
|---|---|---|
| A 지점 VLAN 110, 장치 1 | `relay-flow-seen` | 서버 쪽 요청과 응답의 옵션이 같고 접속망 응답에는 없습니다. 두 관측 지점을 기록합니다. |
| B 지점 VLAN 110, 장치 1 | `ack-not-seen-on-access` | 서버 쪽 요청과 ACK는 있습니다. 돌아오는 경로, 릴레이 카운터와 센서가 보는 범위를 확인합니다. |
| A 지점 VLAN 120, 장치 2 | `check-server-side-option82` | 접속망 ACK는 있지만 서버 쪽 ACK에 옵션이 없습니다. 서버 지원 여부, 응답 공간과 실제 응답 서버를 확인합니다. |
| A 지점 VLAN 120, 장치 3 | `check-ingress-trust-and-counters` | 옵션을 넣은 위치, 유입 포트의 신뢰 여부, 오류 횟수를 확인합니다. 자료만으로 장비가 요청을 버렸는지는 알 수 없습니다. |
| 로컬 링크, 장치 4 | `direct-ack-seen` | 릴레이가 필요 없는 구성입니다. `giaddr`가 0인 직접 응답은 정상일 수 있습니다. |

두 VLAN 110 사례가 합쳐지면 그룹 기준에 지점과 VLAN을 다시 포함하세요. 중복 단계가 감지되면 두 행을 모두 보존하고 타임스탬프와 원본 프레임을 대조하세요. CSV 복사본에 데이터 행 하나를 그대로 추가해 이 동작을 확인할 수 있습니다. 결과 라벨을 출력하기 전에 `Ambiguous repeated stage` 오류와 함께 0이 아닌 종료 상태가 나와야 합니다. 이 CSV와 중복 대조군은 Python으로 오프라인 실행했고, Wireshark 필터와 릴레이·서버 동작은 공식 문서에서 확인했습니다.

## 5. 확인 문제와 완료 기준

1. **양쪽 센서에서 ACK를 봤는데 접속망 ACK에는 Option 82가 없습니다. 어디서 없어졌을까요?** 서버 쪽 요청의 값과 응답의 값을 대조한 뒤 옵션을 넣은 장비가 경로 어디에 있는지 확인하세요. 이 예시에서는 해당 장비가 클라이언트로 보내기 전에 제거합니다.
2. **서버에 ACK 기록이 있고 접속망 캡처에는 없습니다. 릴레이 장애라고 봐도 될까요?** 서버에서는 그 응답을 기록했고 접속망 캡처에서는 응답을 관측하지 못했습니다. 서버 쪽 프레임, 릴레이 카운터, 접속망 수집 범위를 더 확인해야 원인을 좁힐 수 있습니다.
3. **두 지점의 회선 이름과 트랜잭션 ID가 같습니다. 같은 장치라고 봐도 될까요?** 각각의 릴레이와 네트워크 범위를 먼저 확인하세요. 시각과 클라이언트 식별 필드를 대조하고, 접속 장치를 확인하려면 포워딩 또는 접속 기록도 확인합니다.

요청과 ACK를 각 구간에서 어떻게 보는지 네 지점으로 설명하고, 실습의 라벨 다섯 개와 중복 행 오류를 재현하세요. 패킷 폐기를 보고하기 전에 어떤 추가 증거가 필요한지 하나 이상 설명할 수 있으면 완료입니다.

## 공식 참고자료

2026년 12월 2일 검토했습니다. RFC는 발행 시점, 제품 문서는 해당 버전 범위를 함께 표시했습니다.

- DHCPv4 헤더, 응답 경로와 갱신 절차, 1997년 3월. [RFC 2131 2·4절](https://www.rfc-editor.org/rfc/rfc2131.html)
- Option 82 삽입·반환·제거와 신뢰 가정, 2001년 1월. [RFC 3046 2–3·5절](https://www.rfc-editor.org/rfc/rfc3046.html)
- 주소를 할당할 링크와 응답을 보낼 주소의 분리, 2003년 4월. [RFC 3527](https://www.rfc-editor.org/rfc/rfc3527.html)
- Cisco NCS 560 IOS XR 24.1.x–24.4.x의 DHCPv4 Option 82 설명. 실제 적용 여부는 운영 장비와 현재 설정을 확인하세요. [Cisco DHCP 구성 가이드](https://www.cisco.com/c/en/us/td/docs/iosxr/ncs560/ipaddress/24xx/b-ip-addresses-cg-24xx-ncs560/implementing-dhcp-relay.html)
- Wireshark 릴리스별 표시 필드. [Wireshark DHCP 표시 필터 문서](https://www.wireshark.org/docs/dfref/d/dhcp.html)
