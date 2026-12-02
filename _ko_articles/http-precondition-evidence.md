---
title: "HTTP 사전조건 · 304, 412, 428 구분하기"
description: "ETag로 캐시 재검증과 조건부 쓰기를 구분하고 격리된 루프백 서버에서 응답 여덟 건을 검증합니다."
category: network
tags: [HTTP, ETag, Conditional Requests, Web Security, Blue Team]
level: Beginner
updated: "2026-12-02"
translation_url: /wiki/http-precondition-evidence/
---

두 운영자가 설정 문서의 버전 1을 읽었습니다. 한 운영자가 버전 2를 저장했지만 다른 운영자의 화면에는 여전히 버전 1이 열려 있습니다. 조건부 쓰기를 사용하면 서버가 나중에 온 저장 요청이 앞선 변경을 덮어쓰는지 검사하고 거절할 수 있습니다. 같은 계열의 요청 헤더를 읽기에 사용하면 이미 받은 사본을 다시 써도 되는지 확인할 수 있습니다.

## 1. 표현과 조건을 구분하기

**자원**은 URI가 가리키는 대상입니다. **표현**은 자원에 대해 선택한 콘텐츠와 메타데이터입니다. 예를 들어 같은 URI에서도 한글과 영문 표현이 따로 있을 수 있습니다. **ETag**는 서버가 발급하는 불투명한 검증자입니다. 따옴표와 `W/` 접두어까지 보존하세요. 강한 태그는 엄격 비교에 필요한 표현 데이터를 식별할 수 있습니다. 약한 태그는 서버가 재검증에서 동등하게 취급하는 표현에 쓰입니다. 파일 무결성을 독립적으로 검증하거나 요청한 사람의 신원을 확인하려면 별도의 근거가 필요합니다.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/http-precondition-evidence-ko.svg' | relative_url }}" width="360" height="375" alt="조건부 GET은 약한 비교에서 일치하면 304를 반환할 수 있습니다. 조건이 필수인 쓰기는 조건이 없으면 428, 태그가 다르면 412, 강한 비교에서 일치하면 쓰기를 진행합니다." />
  <figcaption>메서드와 조건이 상태 코드의 의미를 결정합니다. 실제 자원 상태는 따로 확인합니다.</figcaption>
</figure>

| 조건 | 비교 방법 | 읽기·쓰기에서의 의미 |
| --- | --- | --- |
| `If-None-Match: "v1"` | 약한 비교에서는 `W/"v1"`도 일치 가능 | 일치하면 GET·HEAD는 304, 그 외 메서드는 412입니다. |
| `If-Match: "v1"` | 강한 비교에서는 약한 태그가 일치할 수 없음 | 쓰기 시 기존 버전을 확인합니다. 거짓이면 보통 412이며, 이미 요청한 변경이 성공했음을 원본이 검증할 수 있는 경우는 예외입니다. |
| `If-None-Match: *` | 현재 표현이 없는지 검사 | 제품이 지원하면 새로 만들기 전용 요청에 쓸 수 있습니다. 제품에서 ‘현재’가 무엇을 뜻하는지 확인합니다. |
| 날짜 검증자 | 표현의 수정 시각을 비교 | `If-Unmodified-Since`는 `If-Match`가 없을 때 사용합니다. GET·HEAD에서 `If-Modified-Since`는 `If-None-Match`가 없을 때 고려합니다. 시각의 정밀도가 낮으면 빠른 변경을 구분하기 어렵습니다. |
| 필수 조건 누락 | 원본 서버의 앱 정책으로 판단 | 서버가 조건부 요청을 요구하면 428을 반환할 수 있습니다. 캐시는 428 응답을 저장하면 안 됩니다. |

라우팅, 권한, 메서드 등 일반 검사도 적용됩니다. 예를 들어 권한 검사의 오류가 조건 평가에 앞설 수 있습니다. 조건 헤더가 여러 개라면 RFC 9110 § 13.2.2의 우선순위를 확인하세요. 아래 루프백 실습은 요청당 태그 하나를 처리합니다.

## 2. 정상 읽기와 동시에 진행한 두 편집 따라가기

가상의 API에서 두 운영자는 같은 문서를 GET해 `200`과 `ETag: "v1"`을 받습니다. 나중에 `If-None-Match: "v1"`으로 GET하면 메시지 본문이 없는 **304 Not Modified**를 받을 수 있습니다. 캐시는 저장된 응답의 메타데이터를 갱신하고 저장된 표현을 다시 사용할 수 있습니다. RFC 9111에서는 중간 캐시가 상류의 304를 받은 뒤 저장된 콘텐츠를 하류에 200으로 응답할 수 있습니다. 요청을 연결해 어느 구간에서 어떤 상태 코드가 나왔는지 따로 기록하세요.

첫 운영자가 PUT에 `If-Match: "v1"`을 붙입니다. 이 사례에서 검사와 저장이 성공하면 앱이 204를 응답하고 이후 GET은 `"v2"`를 반환합니다. 다른 운영자가 이전 태그 `"v1"`으로 PUT하면 **412 Precondition Failed**를 받습니다. 현재 버전을 읽고 변경을 비교하거나 병합한 뒤 다시 저장할지 판단합니다. 필수 헤더를 빼면 실습 서버는 **428 Precondition Required**를 응답합니다. 서비스별로 누락이나 충돌의 응답 규칙은 다를 수 있습니다. 예를 들어 S3 문서는 ETag 불일치에 412, 삭제가 경합하는 일부 상황에 409 또는 404를 명시합니다. 이 실습은 S3를 호출하지 않습니다.

## 3. 블루팀 수집·탐지·대응

1. UTC 시각, 경로나 승인된 자원 식별자, HTTP 메서드, 구간별 요청 ID와 응답 상태, 원본·캐시·게이트웨이를 수집합니다. 허용된 범위에서 요청 검증자, 응답 ETag, `Vary` 지정 헤더 값 등 표현을 선택한 정보도 확인합니다. 자격 증명과 민감한 전체 URL·본문은 수집 범위에서 뺍니다. 태그 원문을 저장할 수 없다면 같은 키로 만든 태그 다이제스트와 강한지 약한지 나타내는 표시를 남겨 제한된 범위에서 비교할 수 있습니다.
2. 쓰기 분쟁에서는 클라이언트가 보낸 태그, **서버의 판정 시점**에 적용된 검증자, 인증 주체, 최종 리비전이나 감사 트랜잭션을 대조합니다. 서비스는 조건 검사와 쓰기를 하나의 원자적 작업으로 처리해야 합니다. 2xx 한 건이나 잇따른 412만으로 누가 기록을 바꿨는지 설명하기 어렵습니다. 원본의 304와 클라이언트의 200이 함께 나오는 것은 정상일 수 있습니다.
3. 경로, 클라이언트 빌드, 배포 구간별 발생률을 비교합니다. 배포 뒤 428이 늘면 필수 조건을 누락한 호출이 있는지 확인합니다. 412가 늘면 정상적인 동시 작업이나 이전 상태로 재시도한 흔적을 살핍니다. 조건이 필수인 경로에서 조건이 없거나 오래됐는데도 쓰기가 반영됐다면 조건 검사와 쓰기가 원자적으로 동작하는지 조사합니다. 악의적 변경을 판단하기 전에 인증·권한 증거를 대조하세요.
4. 승인된 읽기와 앱 감사 기록으로 실제 반영 결과를 확인합니다. 예상치 못한 덮어쓰기가 있다면 전후 리비전을 보존하고 승인된 복구 절차를 진행합니다. 태그 일치는 해당 조건을 통과했다는 근거입니다. 누가 태그를 보냈는지, 사용자가 응답을 봤는지, 다른 서비스에서도 변경이 반영됐는지는 별도로 확인합니다.

## 4. 루프백에서 요청 여덟 건 검증하기

본인 소유 또는 사용 승인을 받은 폴더에서 Python 3.9 이상을 사용합니다. <a href="{{ '/assets/labs/http-precondition-evidence/precondition-cases.csv' | relative_url }}" download="precondition-cases.csv">precondition-cases.csv</a>를 내려받고 아래 코드를 같은 폴더의 `review_preconditions.py`로 저장한 뒤 `python3 review_preconditions.py`를 실행하세요. 서버는 `127.0.0.1`의 운영체제가 지정한 포트에서만 열립니다. 데이터와 리비전은 메모리에 있으며 검사가 끝나면 서버를 종료합니다. 실행 범위는 태그 하나를 쓰는 실습 사례입니다. 태그 목록, 와일드카드, 날짜, HEAD, 실제 캐시, TLS, 권한 검사는 다루지 않습니다.

```python
import csv
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys
from threading import Lock, Thread


class Demo(BaseHTTPRequestHandler):
    lock = Lock()
    value = b"initial"
    revision = 1

    def log_message(self, *_):
        pass

    def finish_response(self, status, body=b"", etag=None):
        self.send_response(status)
        if etag is not None:
            self.send_header("ETag", etag)
        self.send_header("Cache-Control", "no-store")
        if status not in {204, 304}:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        if self.path != "/item":
            return self.finish_response(404)
        with self.lock:
            tag = f'"v{Demo.revision}"'
            offered = self.headers.get("If-None-Match", "")
            if offered.removeprefix("W/") == tag:
                return self.finish_response(304, etag=tag)
            return self.finish_response(200, Demo.value, etag=tag)

    def do_PUT(self):
        if self.path != "/item":
            return self.finish_response(404)
        supplied = self.headers.get("If-Match")
        with self.lock:
            if supplied is None:
                return self.finish_response(428, b"Send the current ETag in If-Match.")
            if supplied != f'"v{Demo.revision}"':
                return self.finish_response(412)
            Demo.value = self.rfile.read(int(self.headers["Content-Length"]))
            Demo.revision += 1
            return self.finish_response(204)


def run(fixture, port):
    with fixture.open(newline="", encoding="utf-8") as stream:
        for row in csv.DictReader(stream):
            headers = {row["header"]: row["value"]} if row["header"] else {}
            client = HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                client.request(row["method"], "/item", row["body"], headers)
                response = client.getresponse()
                observed = (
                    response.status, response.getheader("ETag", ""),
                    response.read().decode("utf-8"),
                )
            finally:
                client.close()
            expected = (int(row["status"]), row["etag"], row["text"])
            if observed != expected:
                raise SystemExit(f'{row["case"]}: expected {expected}, observed {observed}')
            print(f'{row["case"]}: {observed}')


if __name__ == "__main__":
    fixture = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("precondition-cases.csv")
    with ThreadingHTTPServer(("127.0.0.1", 0), Demo) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            run(fixture, server.server_port)
        finally:
            server.shutdown()
            worker.join()
```

| 단계 | 기대 결과 |
| --- | --- |
| 최초 읽기와 약한 태그 재검증 | `200`으로 최초 본문과 `"v1"`을 받고, 다시 읽으면 현재 검증자가 붙은 본문 없는 `304`를 받습니다. |
| 쓰기 조건 실패 | 조건 누락은 `428`, 약한 태그를 `If-Match`에 사용한 경우는 `412`입니다. |
| 쓰기 성공과 이전 태그 재시도 | 강한 태그가 일치한 요청은 `204`, 이전 태그를 재사용한 쓰기는 `412`입니다. |
| 최종 읽기 | 이전 캐시 검증자로 GET하면 `200`, `"v2"`, `approved`를 받습니다. 현재 검증자를 보내면 본문 없는 `304`입니다. |

검사가 실패하면 사례 이름과 기대값·관측값이 출력됩니다. CSV를 열지 못하면 내려받은 폴더에서 실행하거나 CSV 경로를 전달하세요. CSV 사본에서 `stale-write`의 기대 상태를 `204`로 바꿔 실행하면 관측값 412와 함께 0이 아닌 종료 코드가 나옵니다. HTTP 교환은 루프백에서 실행했고 캐시와 S3 동작은 공식 문서로 확인했습니다.

## 5. 확인 문제와 완료 기준

1. **상류의 304와 하류의 200은 모순인가요?** 캐시가 재사용 가능한 저장 응답을 사용했는지 확인하세요. 재검증 구간과 클라이언트 구간의 상태는 다를 수 있습니다.
2. **왜 약한 태그는 GET 재검증을 통과하고 PUT 조건에는 실패할 수 있나요?** `If-None-Match`는 약하게 비교하고 `If-Match`는 강한 비교를 요구합니다.
3. **412는 다른 운영자도 변경을 저장하지 않았다는 증거인가요?** 이 요청의 조건이 실패했다는 근거입니다. 현재 버전을 다시 읽고 원본의 감사 이력을 확인합니다.

메서드, 검증자, 상태 코드로 설명할 수 있는 범위를 밝히고, 쓰기 반영을 확인하는 데 필요한 추가 증거를 설명할 수 있다면 학습을 마쳤습니다.

## 공식 참고자료

검토일은 **2026-12-02**입니다. 2022년 6월 RFC 9110·9111의 HTTP 의미와 캐시 규칙을 확인했습니다. 각각 이전의 RFC 7232·7234에 해당하는 규칙을 대체합니다. 428은 2012년 4월 RFC 6585에 정의돼 있습니다. S3의 서비스별 응답은 검토 시점의 AWS 공식 문서를 사용했습니다.

- [IETF · RFC 9110, §§ 8.8, 13 and 15](https://www.rfc-editor.org/rfc/rfc9110.html#section-13)
- [IETF · RFC 9111, § 4.3](https://www.rfc-editor.org/rfc/rfc9111.html#section-4.3)
- [IETF · RFC 6585, § 3](https://www.rfc-editor.org/rfc/rfc6585.html#section-3)
- [AWS S3 · 조건부 쓰기](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html)

[이전 · HTTP 증거]({{ '/ko/wiki/http-evidence/' | relative_url }}) · [다음 · HTTP 캐시 조사]({{ '/ko/wiki/http-cache-evidence/' | relative_url }}) · [프록시 응답 출처 조사]({{ '/ko/wiki/http-proxy-response-evidence/' | relative_url }})
