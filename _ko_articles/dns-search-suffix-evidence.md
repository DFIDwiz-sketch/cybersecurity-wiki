---
title: "DNS 검색 접미사 · 여러 질의와 NXDOMAIN의 원인 구분하기"
description: "애플리케이션이 요청한 이름과 실제 DNS 질의를 연결하고, 검색 접미사 확장을 재시도와 업스트림 질의에서 구분합니다."
category: network
tags: [DNS, Linux, Kubernetes, Network Security, Blue Team, DFIR]
level: Intermediate
updated: "2026-12-03"
translation_url: /wiki/dns-search-suffix-evidence/
---

앱에는 `inventory.ops`가 입력됐지만 DNS 로그에는 더 긴 이름들이 보입니다. 그중 일부가 NXDOMAIN이어도 앱은 연결에 성공할 수 있습니다. 누가 이름을 확장했고 어느 질의가 성공했는지, 실패는 어디에서 관측됐는지 확인해 봅시다. 이 장은 Linux glibc 방식의 검색을 다룹니다. 다른 DNS 라이브러리, 로컬 이름 서비스 모듈, 브라우저의 리졸버는 다르게 동작할 수 있습니다.

## 1. 입력 이름과 DNS 질의 이름 구분하기

**검색 접미사**는 클라이언트가 입력받은 이름 뒤에 붙여 볼 도메인입니다. **스텁 리졸버**는 클라이언트 쪽에서 재귀 리졸버에 답을 요청합니다. **QNAME**은 실제 DNS 질의에 들어간 이름입니다. **절대 이름**은 DNS 루트에서 끝나는 이름입니다. DNS 텍스트 표기의 마지막 점은 루트를 명시합니다. glibc 방식의 DNS 검색에서 `web.test.`는 접미사를 붙이지 않고 해당 이름을 질의합니다. 로그는 표시할 때 마지막 점을 생략할 수 있습니다.

Linux glibc의 `ndots`는 **처음에** 절대 이름으로 시도할지 결정하는 기준입니다. 기본값은 1입니다. 점 개수가 기준 미만이면 일반적으로 검색 목록을 먼저 시도합니다. 기준 이상이면 보통 입력된 이름을 먼저 절대 이름으로 묻습니다. 그 응답이 실패일 때 리졸버 규칙에 따라 접미사를 붙여 다시 시도할 수 있습니다. 성공하면 검색이 중단될 수 있습니다. hosts 파일, 프로세스별 설정, 캐시와 리졸버 종류에 따라 패킷 자체가 나타나지 않을 수도 있습니다.

| 증거 | 설명하는 대상 | 추가 확인 |
| --- | --- | --- |
| 앱의 호스트명 | 이름 해석에 넘긴 입력 | 소켓·DNS 라이브러리, 환경, 워크로드, 입력 시각 |
| 앞부분이 같은 여러 QNAME | 서로 다른 접미사를 붙인 후보일 수 있음 | 순서와 클라이언트에 실제로 적용된 검색 목록 |
| 같은 QNAME이 반복됨 | 재시도, 별도 요청, 다른 출처의 트래픽일 수 있음 | 클라이언트, QTYPE, 시각, 전송 방식과 응답 |
| 재귀 리졸버의 업스트림 질의 | 클라이언트 질의를 받은 뒤 재귀 리졸버가 보낸 질문 | 캐시, 위임, 전달, [QNAME 최소화]({{ '/ko/wiki/dns-qname-minimisation-evidence/' | relative_url }}) |

## 2. 정상 Kubernetes 조회 따라가기

가상의 `billing` 네임스페이스에 있는 Pod가 검색 도메인 `billing.svc.cluster.local`, `svc.cluster.local`, `cluster.local`과 `ndots:5`를 사용합니다. glibc 방식으로 `inventory.ops`의 A 레코드를 요청합니다. 점이 한 개라 먼저 `inventory.ops.billing.svc.cluster.local`을 묻습니다. 이 질의가 NXDOMAIN을 받았다고 가정합니다. 다음 후보 `inventory.ops.svc.cluster.local`은 `ops` 네임스페이스의 일반 ClusterIP Service인 `inventory`의 주소를 반환합니다. 이 예에서는 그 자리에서 검색이 끝나므로 `inventory.ops.` 질의는 필요하지 않습니다.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/dns-search-suffix-ko.svg' | relative_url }}" alt="앱이 inventory.ops를 요청합니다. billing 네임스페이스 접미사를 붙인 첫 질의는 NXDOMAIN이고, ops 서비스 이름을 묻는 다음 질의는 A 레코드를 받습니다.">
  <figcaption>한 가지 QTYPE만 놓고 본 클라이언트 질의 예입니다. 첫 실패와 뒤의 성공은 서로 다른 질문에 대한 응답입니다.</figcaption>
</figure>

AAAA 질의, IPv4·IPv6 조회 정책, 재시도에 따라 로그 건수는 달라질 수 있습니다. 클러스터 도메인, Pod DNS 정책, 호스트 네트워크, 사용자 지정 `dnsConfig`에 따라 실제 검색 목록도 바뀝니다. Pod에 실제로 적용된 설정부터 확인하세요. 예상 밖 접미사나 범위가 잘못된 DNS 영역 때문에 다른 응답이 먼저 선택됐다면 그 이름의 신뢰 경계를 확인합니다. 정상적인 이름 충돌, 오래된 설정, 의도하지 않은 전달에서도 발생할 수 있습니다. 접미사 설정이나 영역 데이터에 영향을 줄 수 있는 공격자가 상대 이름의 조회 결과를 바꿀 수 있지만, 접미사 질의가 몰렸다는 사실만으로 그런 일이 실제로 있었다고 판단할 수 없습니다.

## 3. 블루팀의 수집·탐지·대응

1. **클라이언트의 문맥을 확보합니다.** 원래 입력 이름과 리졸버 라이브러리, 시각, Pod UID 또는 프로세스 식별자, 네트워크 위치를 기록합니다. 대상 컨테이너에 `cat`이 있고 Pod의 exec 하위 리소스 권한이 있다면 `kubectl exec POD -n NAMESPACE -c CONTAINER -- cat /etc/resolv.conf`로 컨테이너 안에서 파일을 읽습니다. `dnsPolicy`, `dnsConfig`, 클러스터 도메인과 확인 가능한 앱 설정을 대조하세요. glibc는 프로세스 환경의 `LOCALDOMAIN`과 `RES_OPTIONS`를 반영할 수 있습니다. 관련 설정만 보존하고 내부 이름을 보호합니다.
2. **두 관측 지점을 구분합니다.** 클라이언트를 직접 받는 리졸버에서 UTC 시각, 발신 주소, QNAME, QTYPE, 응답 코드, 반환 레코드와 지연 시간을 확보합니다. 승인에 따라 이미 켜진 CoreDNS의 `log` 플러그인은 표준 출력에 질의를 남깁니다. NAT나 NodeLocal DNSCache가 있으면 실제 발신 워크로드를 별도로 연결하세요. 업스트림 재귀·권한 서버 로그에는 캐시 미스나 전달된 일부 질의만 나타날 수 있고 질문 이름도 다를 수 있습니다. 트랜잭션 ID 하나를 모든 리졸버 구간에서 공통 식별자로 쓰기 어렵습니다.
3. **시간순으로 비교한 뒤 비율을 봅니다.** 클라이언트나 워크로드, 시간과 확장된 접미사별로 묶은 다음 후보 질의의 QTYPE과 전체 흐름을 대조합니다. 실제 검색 목록과 같은 순서로 여러 후보가 나오고 성공 이후 멈추는 구간이 있는지 봅니다. 정상 앱·배포 활동과 비교하고 마지막까지 해결되지 않은 입력이나 승인되지 않은 접미사에서의 응답도 확인하세요. 앱 입력을 확보했다면 원래 조회 건수와 개별 DNS 질의 건수를 따로 집계합니다. 앱 요청이 성공해도 접미사 NXDOMAIN이 DNS에 부하를 줄 수 있습니다.
4. **설정을 바꾸기 전에 영향부터 확인합니다.** 승인된 환경에서 같은 앱과 리졸버로 재현해 반환 주소와 질의 순서를 기록합니다. 앱이 지원한다면 절대 DNS 이름도 비교합니다. 일반적인 `dig` 실행으로 시스템이나 앱의 검색 동작이 그대로 재현된다고 가정하기 어렵습니다. 앱 URL에 마지막 점을 붙였을 때 TLS 이름, 오리진과 앱 동작에 어떤 영향이 있는지는 별도로 확인해야 합니다. 의도하지 않은 확장이나 유출의 증거가 있다면 실제 접미사, 전달 범위와 승인된 DNS 변경 내역을 점검하고 변경 후 내부 이름과 앱 동작을 재확인합니다.

NXDOMAIN은 부정 응답에 들어 있는 질문 이름에 대한 결과입니다. 앱이 처음 요청한 이름에 대한 결과인지 확인하고, 악성코드 판단에는 독립된 증거를 더 확보하세요. NODATA, SERVFAIL, 타임아웃도 각각 다른 결과입니다. 아래 실습은 일부 A 질의에 대한 성공과 NXDOMAIN만 다룹니다. 캐시 수명은 [DNS 부정 캐시]({{ '/ko/wiki/dns-negative-cache-evidence/' | relative_url }})를 참고하세요.

## 4. 승인된 루프백 실습 · 실제 질의 순서 확인

<a href="{{ '/assets/labs/dns_search_lab.py' | relative_url }}" download>dns_search_lab.py</a>를 내려받으세요. glibc Linux, Python 3, `cc` 명령으로 실행할 수 있는 C 컴파일러와 glibc 개발 헤더가 필요합니다. 본인 작업 디렉터리에서 일반 사용자로 실행하세요. 임시 C 프로그램을 컴파일하고 `127.0.0.1`의 임시 UDP 포트만 사용합니다. 시스템이나 클러스터의 DNS 설정은 바꾸지 않습니다. `res_nsearch`를 직접 호출하므로 NSS, Kubernetes나 브라우저의 DNS 경로를 테스트하는 실습은 아닙니다.

~~~bash
python3 dns_search_lab.py
~~~

| 입력과 설정 | 예상 질의 순서 |
| --- | --- |
| `web.test`, `ndots:5` | `web.test.dev.lab.test` → `web.test.lab.test` → `web.test` |
| `web.test`, `ndots:1` | `web.test` |
| `web.test.`, `ndots:5` | `web.test` |
| `api`, `ndots:5` | `api.dev.lab.test` → `api.lab.test` |
| `api.lab`, `ndots:1` | `api.lab` → `api.lab.dev.lab.test` → `api.lab.lab.test` |

마지막에 `5 query-order controls passed.`가 나옵니다. 마지막 사례에서는 절대 이름을 먼저 물은 뒤에도 접미사 검색이 이어집니다. 컴파일 오류가 나면 컴파일러와 개발 헤더를, 소켓이나 질의에서 실패하면 로컬 UDP 루프백 정책과 glibc 지원 여부를 확인하세요. 컴파일과 질의에는 시간 제한이 있습니다. Debian glibc 2.41과 Python 3.12.16에서 예상 순서 다섯 가지를 모두 관측했습니다. DNS 응답은 가상이며 Kubernetes와 CoreDNS 동작은 공식 문서로 검토했습니다.

## 5. 확인 문제와 완료 기준

- **NXDOMAIN이 두 건인데 Pod의 HTTPS 요청이 성공할 수 있나요?** 두 후보가 실패하고 다른 후보가 성공할 수 있습니다. 실제 질문과 앱의 결과를 확인하세요.
- **`ndots:1`이면 점이 있는 이름은 검색하지 않나요?** 마지막 실습에서 절대 이름 조회 실패 뒤에도 접미사를 붙인 후보가 이어지는 것을 볼 수 있습니다.
- **업스트림 로그만으로 스텁의 전체 질의 순서를 알 수 있나요?** 클라이언트 쪽 패킷이나 로그를 확인하고 전달, 캐시, QNAME 최소화의 영향을 고려해야 합니다.
- **언제 예상 밖 접미사를 조치 대상으로 삼나요?** 실제 클라이언트 설정, 같은 시각의 질의·응답과 함께 접미사 또는 반환 대상이 승인 범위 밖이라는 근거를 확보합니다.

**완료 기준.** 실습 다섯 가지를 재현하고, 가상 타임라인에 앱 입력, 실제 질문과 최종 선택된 응답을 표시합니다. 이름 확장을 특정 워크로드에 연결하려면 어떤 관측이 꼭 필요한지 한 가지 적어 보세요.

[이전 · DNS 조사]({{ '/ko/wiki/dns-investigation/' | relative_url }}) · [다음 · DNS 부정 캐시]({{ '/ko/wiki/dns-negative-cache-evidence/' | relative_url }})

## 공식 참고자료

2026년 12월 3일 검토했습니다.

- Linux man-pages의 [resolv.conf(5)](https://man7.org/linux/man-pages/man5/resolv.conf.5.html)와 [resolver(3)](https://man7.org/linux/man-pages/man3/resolver.3.html). 검토 시점의 glibc 검색 동작과 인터페이스 설명입니다.
- Kubernetes의 [Service와 Pod DNS](https://kubernetes.io/docs/concepts/services-networking/dns-pod-service/)와 [DNS 해석 문제 해결](https://kubernetes.io/docs/tasks/administer-cluster/dns-debugging-resolution/). 검토 시점의 문서이며 실제 배포의 도메인, 정책, 버전을 대조하세요.
- CoreDNS의 [log 플러그인](https://coredns.io/plugins/log/). 검토 시점 기준이며 질의 로깅에는 구성이 필요하고 부하가 생길 수 있습니다.
- IETF의 [RFC 9499](https://www.rfc-editor.org/rfc/rfc9499.html)(2024년 3월). 절대 이름과 루트 레이블을 포함한 DNS 용어를 설명합니다.
