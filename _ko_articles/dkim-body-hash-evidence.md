---
title: "DKIM 본문 해시 · 전달 과정에서 바뀐 바이트 확인하기"
description: "DKIM 본문 해시를 다시 계산하고, 무시되는 공백과 실제 본문 변경을 구분하며, 해시 일치의 의미를 확인합니다."
category: network
tags: [DKIM, SMTP, Email Security, Canonicalization, Blue Team, DFIR]
level: Beginner
updated: "2026-12-03"
translation_url: /wiki/dkim-body-hash-evidence/
---

메일링 리스트를 거친 메시지에서 수신 서버가 DKIM 본문 해시 불일치를 보고했습니다. 화면에서는 익숙한 메일처럼 보입니다. DKIM은 정해진 규칙에 따라 원본 바이트를 검사하므로 화면에 표시된 본문만으로는 원인을 찾기 어렵습니다. 전체 인증 흐름은 [이메일 발신자 인증과 피싱 조사]({{ '/ko/wiki/mail-auth-evidence/' | relative_url }})에서 먼저 살펴보세요.

## 1. 본문 해시와 서명을 따로 읽으세요

**정규화**는 바이트 표현의 일부 차이를 같은 값으로 처리하는 규칙입니다. DKIM의 `c=`에는 헤더 방식과 본문 방식이 순서대로 나옵니다. `c=relaxed/simple`이면 본문에는 simple 규칙을 적용합니다. `c=`가 없으면 둘 다 simple입니다. CRLF는 캐리지 리턴과 라인 피드 두 바이트를 합친 인터넷 메일의 줄바꿈입니다.

| 항목 | 의미 | 판단 한계 |
|---|---|---|
| Simple 본문 방식 | 끝의 빈 줄을 제외하고 본문 바이트를 유지합니다. 비어 있지 않은 결과 끝에는 CRLF가 붙습니다. 빈 본문은 CRLF 하나를 해시합니다. | 줄 내부 공백을 바꾸면 해시에 반영됩니다. |
| Relaxed 본문 방식 | 각 줄 끝의 공백·탭을 없애고 줄 안의 연속 공백·탭을 공백 하나로 줄인 뒤 끝의 빈 줄을 제거합니다. 비어 있지 않은 결과에는 CRLF가 붙습니다. | 끝의 빈 줄이나 공백만 있는 줄은 사라질 수 있습니다. 새 문구, 배너, MIME 인코딩 변경은 해시에 반영될 수 있습니다. 빈 결과는 0바이트를 해시합니다. |
| `bh=`와 선택 항목 `l=` | 본문 다이제스트를 Base64로 기록합니다. `l=`가 있으면 정규화한 뒤 지정된 바이트 수까지만 해시합니다. | 범위가 본문보다 짧으면 일치해도 뒷부분은 검사 범위 밖입니다. 제한이 없으면 정규화한 전체 본문을 해시합니다. |
| `b=`, `h=`, `d=`, `s=` | 서명, 서명에 포함되는 헤더 이름, 서명 도메인, 공개키 선택자입니다. | 전체 검증은 본문 해시와 DNS 공개키를 이용한 서명 검사를 모두 수행합니다. 본문 일치만으로 서명자의 신원을 확인할 수 없습니다. |

본문은 헤더와 본문을 나누는 구분선 뒤에서 시작합니다. 그 이후의 MIME 인코딩된 바이트를 사용하세요. quoted-printable을 풀거나 HTML을 렌더링하거나 줄바꿈을 바꾼 뒤에 계산하면 원래 비교가 달라집니다. SMTP 전송 과정의 점 이스케이프 같은 프레이밍은 DKIM이 해시하는 저장 메시지 본문에 포함되지 않습니다.

## 2. 정상 비교와 전달 중 변경을 따라가세요

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/dkim-body-hash-evidence-ko.svg' | relative_url }}" width="360" height="328" alt="원본 본문에 본문 정규화 규칙을 적용합니다. 선택적인 길이 제한이 있으면 정규화 후 바이트 수를 적용하고 해시를 계산해 bh와 대조합니다. 헤더 서명은 별도로 검증합니다.">
  <figcaption>일치하는 본문 해시는 전체 DKIM 검증에 필요한 증거 중 하나입니다.</figcaption>
</figure>

가상 발송자가 `Report ready`와 CRLF를 relaxed 방식으로 해시했습니다. 수신한 원본에서는 두 단어 사이에 공백과 탭이 연달아 있고 끝에 빈 줄이 하나 더 있습니다. Relaxed 규칙을 적용하면 처음과 같은 바이트가 되어 해시가 일치합니다. 같은 기준 해시를 simple 방식으로 확인하면 줄 안의 공백이 남아 불일치합니다. 메일링 리스트가 안내 문구를 붙이면 전체 relaxed 본문의 해시도 달라집니다. 수신 게이트웨이에서 본 변경은 정상적인 전달 처리일 수 있습니다. 불일치만으로 누가 바꿨는지, 악의적인 변경이었는지는 알 수 없습니다.

## 3. 블루팀 수집·탐지·대응

1. **원본이 보이는 지점부터 기록합니다.** 신뢰하는 수신 게이트웨이나 승인된 내보내기에서 원본 메시지를 확보합니다. 수집 지점, 큐 ID 또는 이에 해당하는 식별자, 시각과 메시지 식별 정보를 기록하세요. 바이트를 보존하고 내보내기 과정에 줄바꿈 변경이 있었는지 확인합니다. 가능하면 전달 구간 양쪽의 사본을 대조하세요. Message-ID만으로 동일한 원본이라고 확정할 수 없습니다.
2. **어느 서명을 확인하는지 좁힙니다.** 한 메시지에 서명이 여러 개일 수 있습니다. 선택한 서명의 `d=`, `s=`, `a=`, `c=`, `h=`, 해당되는 `l=` 및 신뢰할 수 있는 수신 서버의 결과를 기록하세요. `Authentication-Results`는 검증된 신뢰 경계 안에 있는 결과만 해석합니다. 발신자가 첨부한 인증 결과는 수신 서버의 관측을 보여 주지 않습니다. 해시가 일치하면 서명한 헤더 변경, 공개키 조회, 서명 검증 실패를 따로 확인하세요. 지금 조회한 키가 수신 당시의 키와 다를 수 있으므로 당시 리졸버·게이트웨이·키 배포 기록이 있으면 대조합니다.
3. **반복되는 변화를 찾아 대응합니다.** 같은 게이트웨이, 리스트 또는 템플릿 버전을 거친 뒤 일치에서 불일치로 바뀌는 사례가 반복되는지 확인합니다. 정상 대조 메시지, 전달 규칙과 큐 기록을 비교하세요. 서명이 보호하는 범위 밖은 별도로 확인하고 설명되지 않는 변경을 조사합니다. 승인된 발송자가 유해한 메일을 보낼 수도 있고, 유사 도메인이 자기 이름으로 유효한 서명을 붙일 수도 있습니다. 정렬 여부, 콘텐츠, 실제 배달 증거를 각각 보세요. 메일 담당자와 서명 순서나 전달 설정을 복구하고 정상 대조 메시지로 확인하세요. [ARC와 전달 메일]({{ '/ko/wiki/arc-forwarding-evidence/' | relative_url }})

RFC 8301은 이전 RSA-SHA1과 짧은 키 관련 규정을 강화했습니다. RSA 서명 키는 최소 1024비트가 필요하고 2048비트 이상을 권고합니다. RFC 8463은 Ed25519-SHA256을 정의합니다. 발신 서비스와 수신 서비스의 지원 여부는 각각 확인하세요. 예를 들어 Gmail의 발신자 안내는 지원되는 환경에서 2048비트 DKIM 키를 권장합니다.

## 4. 오프라인 실습 · 본문 해시 일곱 건

사용 권한이 있는 Python 3 환경에서 <a href="{{ '/assets/labs/dkim-body-hash-evidence/body-hashes.json' | relative_url }}" download>body-hashes.json</a>을 받으세요. ASCII 본문과 기준 해시는 가상입니다. JSON을 열면 `\r\n`은 CRLF, `\t`는 탭으로 해석됩니다. 코드는 SHA-256 본문 해시만 비교합니다. 전체 이메일 해석, DNS 조회 및 `b=` 검증은 하지 않습니다. 민감한 메시지를 온라인 검사기에 제출하는 대신 승인된 환경에서 처리하세요.

아래 코드를 JSON 옆에 `review_body.py`로 저장하고 `python3 review_body.py body-hashes.json`을 실행하세요.

```python
import base64
import hashlib
import json
import re
import sys


def canonicalize(body, mode):
    if mode not in {"simple", "relaxed"}:
        raise ValueError("unknown body mode")
    if re.search(rb"\r(?!\n)|(?<!\r)\n", body):
        raise ValueError("expected CRLF line endings")
    lines = body.split(b"\r\n")
    if mode == "relaxed":
        lines = [re.sub(rb"[ \t]+", b" ", line.rstrip(b" \t"))
                 for line in lines]
    while lines and lines[-1] == b"":
        lines.pop()
    if lines:
        return b"\r\n".join(lines) + b"\r\n"
    return b"\r\n" if mode == "simple" else b""


def compare(row):
    body = canonicalize(row["body"].encode("ascii"), row["mode"])
    limit = row["length"]
    if limit is not None and (type(limit) is not int or not 0 <= limit <= len(body)):
        raise ValueError("invalid body length")
    covered = body if limit is None else body[:limit]
    digest = base64.b64encode(hashlib.sha256(covered).digest()).decode("ascii")
    if digest != row["bh"]:
        return "body-hash-mismatch"
    if len(covered) < len(body):
        return "body-hash-match-prefix-only"
    return "body-hash-match"


with open(sys.argv[1], encoding="utf-8") as file:
    results = [(row["case"], compare(row)) for row in json.load(file)]
for name, result in results:
    print(name, result)
```

| 사례 | 기대 결과 | 이유 |
|---|---|---|
| relaxed-space | 일치 | 공백·탭이 하나로 줄고 끝 빈 줄이 빠집니다. |
| simple-space | 불일치 | 줄 안 공백은 그대로 남습니다. |
| forward-footer | 불일치 | 전체 본문을 해시하면 추가한 문구가 포함됩니다. |
| relaxed-empty | 일치 | 정규화한 입력은 0바이트입니다. |
| simple-empty | 일치 | 정규화한 입력은 CRLF 하나입니다. |
| limited-coverage | 앞부분만 일치 | 마지막 줄은 가상 14바이트 제한 밖입니다. |
| simple-extra-blank | 일치 | 끝 빈 줄은 simple 정규화 결과를 바꾸지 않습니다. |

두 빈 본문이 같은 해시를 쓴다면 모드별 규칙을 확인하세요. 대조군을 만들려면 JSON 복사본에서 첫 본문의 CRLF 이스케이프를 LF 이스케이프만 남도록 바꿉니다. 결과를 출력하기 전에 오류가 나야 합니다. 가상 자료와 대조군은 오프라인에서 실행했고, 게이트웨이와 DNS 동작은 공식 문서로 검토했습니다.

## 5. 확인 문제와 완료 기준

1. **전달한 뒤 relaxed 해시가 일치했습니다. 모든 바이트가 그대로인가요?** 정규화와 범위 적용 후의 해시가 일치합니다. 규칙이 무시한 형식 차이와 길이 제한 뒤의 데이터는 이 비교에 반영되지 않습니다.
2. **본문은 일치하는데 수신 서버는 DKIM 실패를 보고했습니다. 다음에 무엇을 볼까요?** 원본을 유지한 상태에서 해당 서명, 서명한 헤더, DNS 키와 검증 실패 이유를 확인하세요.
3. **푸터 때문에 해시가 달라졌습니다. 악성이라고 볼 수 있나요?** 처음 달라진 지점과 승인된 전달 과정이 일치하는지 확인한 뒤 의도를 판단하세요.

일곱 사례와 잘못된 줄바꿈 오류를 재현하세요. 본문 해시 일치만으로 수신기의 전체 DKIM 결과를 대신할 수 없는 이유를 설명할 수 있으면 완료입니다.

## 공식 참고자료

2026년 12월 3일 검토했습니다. 아래 날짜는 표준 발행일 또는 공급자 안내의 시행 시점입니다.

- DKIM 서명 구조, 본문 방식과 길이 제한, 2011년 9월. [RFC 6376 3.4–3.5·5.3·8.2절](https://www.rfc-editor.org/rfc/rfc6376.html)
- 알고리즘과 키 크기 개정, 2018년 1월·9월. [RFC 8301](https://www.rfc-editor.org/rfc/rfc8301.html), [RFC 8463](https://www.rfc-editor.org/rfc/rfc8463.html)
- 수신 인증 결과와 신뢰 경계, 2019년 5월. [RFC 8601](https://www.rfc-editor.org/rfc/rfc8601.html)
- 2024년 2월부터 적용된 개인 Gmail 발신자 안내. [Google 발신자 가이드](https://support.google.com/mail/answer/81126?hl=en-GB)

## 수신 서버가 사용한 공개키 확인하기

[DKIM 선택자 교체]({{ '/ko/wiki/dkim-selector-rotation-evidence/' | relative_url }})
