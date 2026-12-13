---
title: "Kerberos 티켓 갱신 · 만료 시각과 KDC 증거 읽기"
description: "티켓 만료와 갱신 한계를 구분하고, 캐시 스냅샷을 도메인 컨트롤러 기록과 대조합니다."
category: active-directory
tags: [Kerberos, Ticket Renewal, Active Directory, Windows Security Events, Blue Team, DFIR]
level: Beginner
updated: "2026-12-02"
translation_url: /wiki/kerberos-ticket-renewal-evidence/
---

워크스테이션에 18:00 UTC에 만료되는 Kerberos 티켓이 있습니다. 갱신 한계는 최초 로그인에서 일주일 뒤로 표시됩니다. 18:30에도 이 티켓을 쓸 수 있을까요? 두 시각은 서로 다른 판단에 쓰입니다. 이를 구분하면 오래 실행된 작업이 갑자기 실패하는 이유, 디렉터리에서 계정을 변경한 뒤에도 서비스 기록에 그 계정이 나타나는 이유, 갱신 이벤트가 실제 사용자 로그인 없이도 발생하는 이유를 설명할 수 있습니다. 티켓을 처음 받는 흐름은 [Kerberos 인증 가이드]({{ '/ko/wiki/kerberos-authentication/' | relative_url }})에서 먼저 살펴보세요.

## 1. 두 가지 시각 읽기

**TGT**(티켓 발급용 티켓)는 클라이언트가 **KDC**(키 배포 센터)에 서비스 티켓을 요청할 때 사용합니다. **서비스 티켓**은 대상 서비스에 제시합니다. **캐시**는 특정 클라이언트 주체의 자격 증명을 로그인 또는 캐시 문맥별로 보관합니다. 갱신은 최초 인증을 매번 반복하지 않으면서 연결을 이어 가기 위한 기능입니다. KDC는 기존 티켓을 바탕으로 새 티켓을 발급하면서도 갱신이 이어질 수 있는 최대 시점을 제한합니다.

| 증거 | 무엇을 결정하나요? | 어떻게 해석하나요? |
|---|---|---|
| `starttime`과 `endtime` | 현재 티켓 한 장의 유효 구간입니다. 프로토콜에서 `starttime`이 없으면 `authtime`을 사용합니다. | 티켓을 검사한 쪽의 시각과 허용 시계 오차를 대조하세요. 현재 티켓의 수명에는 끝이 있습니다. |
| `RENEWABLE`과 `renew-till` | 갱신 가능 표시와 그 티켓에서 이어지는 갱신의 최종 한계입니다. | 미래의 한계 시각이 이미 만료된 티켓을 되살려 주지는 않습니다. 필요한 필드가 비어 있으면 판단을 보류하세요. |
| 요청의 `RENEW` 옵션 | TGS 교환으로 KDC에 갱신을 요청합니다. | 요청과 성공 응답은 별개입니다. 실제 결과와 적용 정책을 확인하세요. |
| 새로운 최초 인증 | AS 교환으로 당시 정책에 따라 새 TGT를 받을 수 있습니다. | 새 시각이 찍힌 티켓을 봤다면 갱신인지 새 AS 교환인지 추가 증거로 구분하세요. |

일반적인 갱신 요청은 현재 티켓이 만료되기 전, 그리고 갱신 한계가 오기 전에 보냅니다. RFC에서 갱신에 성공했을 때 새 만료 시각은 기존 갱신 한계와 ‘새 시작 시각 + 이전 티켓 수명’ 중 더 이른 값입니다. 갱신 한계가 미래라는 사실만으로 현재 티켓의 수명이 늘어나지 않습니다. MIT Kerberos 문서는 시계 오차 허용 범위 때문에 클라이언트가 방금 만료됐다고 표시한 티켓을 KDC가 받아들일 때도 있다고 설명합니다. 경계에 가까운 사례는 양쪽 시계를 대조한 뒤 판단하세요.

## 2. 정상 갱신 한 건 따라가기

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/kerberos-ticket-renewal-evidence-ko.svg' | relative_url }}" width="360" height="326" alt="08:00부터 18:00까지 유효한 Kerberos 티켓을 17:00에 KDC에 제시합니다. 새 티켓은 다음 날 03:00에 만료되며 두 티켓의 갱신 한계는 같습니다.">
  <figcaption>UTC로 표시한 가상 사례입니다. 새로 받은 티켓은 자체 만료 시각을 가지지만 기존 갱신 한계를 넘을 수 없습니다.</figcaption>
</figure>

가상 계정이 12월 2일 08:00 UTC에 갱신 가능한 TGT를 받았습니다. 현재 티켓은 18:00에 만료되며 갱신 한계는 12월 9일 08:00 UTC입니다. 12월 2일 17:00에 갱신을 요청하면 KDC가 제시된 티켓, 요청과 정책을 확인합니다. 예시에서는 갱신에 성공해 17:00부터 유효한 새 티켓과 새 세션 키를 받습니다. 10시간 뒤인 12월 3일 03:00은 12월 9일 08:00보다 이르므로 재발급된 티켓은 12월 3일 03:00에 만료됩니다. 클라이언트는 캐시에 이 티켓을 보관했다가 나중에 서비스 티켓을 요청할 수 있습니다. 그 요청과 실제 서비스 접속은 각각 별도 단계입니다.

한계 시각이 다가오면 새 티켓의 수명이 짧아질 수 있습니다. 이전 티켓이 12월 8일 19:00부터 12월 9일 05:00까지 유효했다면 04:00에 갱신할 때 10시간 뒤는 14:00입니다. 하지만 12월 9일 08:00이라는 갱신 한계를 넘을 수 없어 새 티켓도 08:00에 끝납니다. 예시에서는 동기화된 시계와 단순한 시각을 사용했습니다. Microsoft가 문서화한 그룹 정책 기본값은 TGT 수명 10시간, 갱신 범위 7일입니다. 실제 티켓의 값과 현재 계정 정책을 확인하세요. 지원되는 AD 환경에서는 Protected Users 같은 예외도 있습니다.

## 3. 블루팀 수집·탐지·대응

1. **시각과 캐시 문맥부터 기록합니다.** 관측 UTC와 원래 시간대 오프셋, 엔드포인트, 계정과 렐름(인증 영역), 티켓 대상, 플래그와 세 시각, Windows 로그인 ID 또는 MIT 캐시 문맥을 기록하세요. 지원되는 Windows에서 조사 대상의 승인된 로그인 문맥으로 `klist tickets`를 실행하고 해당 렐름의 `krbtgt` 항목을 찾습니다. MIT Kerberos 호스트의 `klist -f`는 선택된 캐시와 플래그를 표시하며 `R`은 갱신 가능 표시입니다. 비어 있으면 캐시 소유자와 선택 상태를 먼저 확인하세요. 승인된 메타데이터만 보존하고, 자격 증명 캐시, 인코딩된 티켓이나 키는 내보내지 않습니다. 시계가 다르면 [NTP 시간 동기화 증거]({{ '/ko/wiki/ntp-clock-evidence/' | relative_url }})를 참고하세요.
2. **KDC와 서비스의 기록을 차례로 확인합니다.** Windows AD의 **4770**은 도메인 컨트롤러에서 **Audit Kerberos Service Ticket Operations** 범주로 남는 성공 이벤트입니다. 이벤트 건수나 누락을 해석하기 전에 관련 DC의 성공 감사 정책과 수집 범위를 확인하세요. DC, 이벤트 시각, 가능한 경우 요청 계정과 렐름, `ServiceName`, `ServiceSid`, `IpAddress`와 원본 이벤트를 보존합니다. Microsoft의 예시에는 `ServiceName=krbtgt`가 있습니다. TGT 관련 기록으로 해석하기 전에 해당 도메인에서 실제 서비스 주체를 확인하세요. 이벤트 제목과 서비스 계정 필드만으로 전체 SPN이나 티켓 수명을 알 수 없습니다. Kerberos Authentication Service 성공 감사를 통해 수집한 최초 TGT 발급의 성공 4768 기록, 다른 서비스 티켓 활동, 엔드포인트 스냅샷을 함께 대조하세요. 갱신 성공은 KDC가 요청을 처리했다는 증거입니다. 실제 애플리케이션 접속이나 영향은 서비스 쪽 자료에서 확인합니다.
3. **평소와 달라진 문맥을 조사합니다.** 낯선 엔드포인트에서 갱신이 보이거나 계정 변경 뒤에 갱신 기록이 있으면 유효한 캐시 자격 증명의 오용 가능성을 살펴볼 수 있습니다. 서비스 계정과 장시간 유지되는 세션은 평소 활동을 기준으로 비교하세요. IPv4 매핑 IPv6 주소는 형태를 통일하고 주소 공유나 변환 여부도 확인합니다. 별도로 관측한 장치·로그인 식별 정보와 서비스 동작을 연결하세요. KDC의 출발지 주소만으로 사용자나 장치를 확정할 수 없습니다. 갱신 기록이 없으면 DC 수집 범위, 만료된 캐시, 새로운 최초 인증, 로그 누락도 살펴봅니다.
4. **영향받은 경계에서 대응합니다.** 세션을 바꾸기 전에 로그와 캐시 메타데이터를 보존하세요. 자격 증명 오용이 의심되면 계정 담당자와 접근 제한을 조율하고 서비스 담당자와 영향받은 세션을 확인합니다. 계정 변경 시각은 DC 복제 상황과 수집 범위를 고려해 해석하세요. 디렉터리 변경은 이후 KDC 판단에 영향을 줄 수 있지만, 이미 발급된 티켓과 유지 중인 서비스 세션은 각각 따로 확인해야 합니다. 예약 작업이 실패했다면 갱신 설정을 바꾸기 전에 유효 정책과 시계 상태를 대조하세요. [AD 계정 수명 주기 조사]({{ '/ko/wiki/ad-user-account-lifecycle-evidence/' | relative_url }})

위 명령은 해당 클라이언트에서 상태를 읽기만 합니다. 현재 스냅샷 한 장으로 몇 시간 전의 티켓을 증명할 수는 없습니다. 선택 실습으로 승인된 테스트 계정의 정상 갱신 앞뒤에 같은 캐시와 렐름을 두 번 확인하고, 티켓 내용은 공유하지 않은 상태에서 KDC나 서비스 기록을 대조해 보세요. 아래 실습에는 가상 메타데이터만 있습니다.

## 4. 오프라인 실습 · 가상 스냅샷 일곱 건

사용 권한이 있는 Python 3 환경에서 <a href="{{ '/assets/labs/kerberos-ticket-renewal-evidence/ticket-windows.csv' | relative_url }}" download>ticket-windows.csv</a>를 받으세요. 각 행은 가상으로 만든 캐시 관측 한 건이며 UTC 오프셋이 필수입니다. 실습은 시작을 포함하고 끝을 제외하는 시간 구간과 동기화된 시계를 사용합니다. 정책 예외와 허용 오차는 모델에서 제외했습니다. 시간 조건이 맞으면 새 만료 시각을 계산합니다. 계산 결과만으로 실제 갱신 요청이 전송되거나 승인됐는지는 알 수 없습니다.

아래 코드를 CSV 옆에 `review_ticket_windows.py`로 저장한 뒤 `python3 review_ticket_windows.py ticket-windows.csv`를 실행하세요.

```python
import csv
import sys
from datetime import datetime, timezone


def utc(value):
    instant = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if instant.tzinfo is None:
        raise ValueError("timestamp needs a UTC offset")
    return instant.astimezone(timezone.utc)


def assess(row):
    start, end, now = (utc(row[name])
                       for name in ("start", "end", "observed_at"))
    if end <= start:
        raise ValueError("end must follow start")
    if row["renewable"] == "no":
        return "nonrenewable"
    if row["renewable"] != "yes" or not row["renew_until"]:
        return "renewal-evidence-incomplete"
    limit = utc(row["renew_until"])
    if limit < end:
        raise ValueError("renewal limit precedes end")
    if now < start:
        return "check-clock-or-start"
    if now >= limit:
        return "renewal-limit-reached"
    if now >= end:
        return "ticket-lifetime-ended"
    projected = min(limit, now + (end - start))
    return "window-open " + projected.isoformat().replace("+00:00", "Z")


with open(sys.argv[1], newline="", encoding="utf-8") as file:
    results = [(row["case"], assess(row)) for row in csv.DictReader(file)]
for name, result in results:
    print(name, result)
```

| 사례 | 기대 결과 | 해석 |
|---|---|---|
| regular | `window-open 2026-12-03T03:00:00Z` | 이전 티켓 수명을 그대로 적용해도 갱신 한계를 넘지 않습니다. |
| capped | `window-open 2026-12-09T08:00:00Z` | 갱신 한계에서 새 만료 시각이 잘립니다. |
| expired | `ticket-lifetime-ended` | 갱신 한계가 미래라도 현재 티켓은 이미 끝났습니다. |
| past-limit | `renewal-limit-reached` | 갱신 한계를 넘어서 기존 티켓의 갱신을 이어 갈 수 없습니다. |
| no-flag | `nonrenewable` | 갱신 가능 플래그가 없음을 확인했습니다. |
| no-deadline | `renewal-evidence-incomplete` | 누락된 한계 시각을 확인한 뒤 판단합니다. |
| bad-clock | `check-clock-or-start` | 원본 시계와 시간대, 티켓 시작부터 확인합니다. |

한계가 적용되지 않았다면 두 시각 중 더 이른 값을 골랐는지 확인하세요. 오프셋 오류가 나오면 현지 시각에 `Z`를 붙이기 전에 원래 시간대를 확인하세요. 대조군을 만들려면 CSV 복사본에서 첫 데이터 행의 관측 시각 끝에 있는 `Z`를 제거하세요. 라벨을 출력하기 전에 0이 아닌 상태로 종료돼야 합니다. 공개 CSV와 이 대조군은 Python에서 실행했고, Windows·MIT 명령과 이벤트 구조 및 프로토콜 동작은 공식 문서로 검토했습니다.

## 5. 확인 문제와 완료 기준

1. **티켓은 18:00에 끝나고 갱신 한계는 다음 주입니다. 18:30에 무엇을 알 수 있나요?** 예시 조건에서는 해당 티켓의 수명이 끝났습니다. 미래의 갱신 한계가 티켓을 다시 유효하게 만들지는 않습니다. 새로 발급됐거나 미리 갱신된 티켓이 있는지 확인하세요.
2. **4770에 `krbtgt`가 있습니다. 사용자가 파일을 열었다고 볼 수 있나요?** DC는 해당 서비스 주체와 관련된 티켓 갱신을 기록했습니다. 서비스 주체가 맞는지 확인하고 실제 파일 접근 증거는 파일 서버에서 찾으세요.
3. **캐시에서 만료 시각이 뒤로 바뀌었습니다. 갱신이라고 봐도 될까요?** 갱신과 새 발급 모두 가능한 설명입니다. 캐시 문맥, 두 한계 시각, DC 기록과 관측한 요청 유형을 대조하세요.

일곱 사례와 잘못된 시각 오류를 재현하세요. 티켓의 유효 시간, KDC의 처리 여부, 서비스의 실제 접속을 각각 어떤 자료에서 확인하는지 설명할 수 있으면 완료입니다.

## 공식 참고자료

2026년 12월 2일 검토했습니다. 사양의 기본값과 과거 이벤트 예시는 유효 정책과 현장 원본 이벤트에 대조하세요.

- 2005년 7월 Kerberos V5 사양 중 갱신과 티켓 시각. [RFC 4120 2.3·3.3.3·5.3절](https://www.rfc-editor.org/rfc/rfc4120.html)
- 2024년 4월 문서의 Windows 그룹 정책 기본값과 계정별 제한. [MS-GPSB Kerberos 정책](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpsb/0fce5b92-bcc1-4b96-9c2b-56397c3f144f), [Microsoft Protected Users 지침](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/how-to-configure-protected-accounts)
- Windows 4770 버전 0 원본 필드와 감사 범주. 이벤트 예시 문서는 2021년 9월 갱신. [이벤트 4770](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4770), [Kerberos 서비스 티켓 작업 감사](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-kerberos-service-ticket-operations)
- 최초 TGT 감사. Windows Server 2016 이상에서 2025년 1월 보안 업데이트를 적용한 환경의 개정 필드도 포함합니다. [이벤트 4768](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768)
- Windows Server 2016–2025·Windows 10–11의 캐시 조회와 MIT Kerberos 릴리스 문서. [Windows klist](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/klist), [MIT klist](https://web.mit.edu/kerberos/krb5-latest/doc/user/user_commands/klist.html), [MIT kinit 갱신 설명](https://web.mit.edu/kerberos/krb5-latest/doc/user/user_commands/kinit.html)

## Kerberos 티켓 해시로 발급 기록 연결하기

[Windows 이벤트 4768과 4769의 티켓 해시]({{ '/ko/wiki/kerberos-ticket-hash-evidence/' | relative_url }})에서 KDC의 발급과 제시를 연결하고 서비스 측 기록과 구분하는 방법을 실습합니다.
