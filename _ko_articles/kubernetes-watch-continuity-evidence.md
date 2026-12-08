---
title: "Kubernetes API watch · 연결이 끊긴 뒤 관측 연속성 확인하기"
description: "스냅샷, watch 체크포인트, 복원할 수 없는 관측 공백을 오프라인 사례 여덟 건으로 구분합니다."
category: cloud
tags: [Kubernetes, Cloud Security, Audit Logs, Blue Team, DFIR]
level: Beginner
updated: "2026-12-08"
translation_url: /wiki/kubernetes-watch-continuity-evidence/
---

**학습 순서** · [Kubernetes API 감사 로그]({{ '/ko/wiki/kubernetes-audit-evidence/' | relative_url }}) → watch 연속성 → [EndpointSlice 라우팅 증거]({{ '/ko/wiki/kubernetes-endpointslice-routing-evidence/' | relative_url }}).

보안 수집기가 연결 장애 전후에 같은 EndpointSlice 백엔드를 봤습니다. 장애 중에도 백엔드가 계속 같았을까요? 수집기가 저장해 둔 위치에서 watch를 재개해 그 사이에 발생한 이벤트를 실제로 처리했는지 확인해야 합니다. 두 스냅샷이 같아도 그사이에 백엔드가 추가됐다가 사라졌을 수 있습니다.

## 스냅샷을 읽고 변경을 이어서 봅니다

- **List**는 특정 시점의 리소스 목록을 반환합니다. 페이지가 여러 개라면 같은 스냅샷에 속한 페이지를 모두 읽어야 기준 상태가 완성됩니다. watch를 시작할 때는 **목록 자체의** `metadata.resourceVersion`을 사용합니다. 개별 항목의 버전과 값이 다를 수 있습니다.
- **Watch**는 지정한 API 리소스와 요청 범위의 변경을 스트림으로 받는 방식입니다. 일반적인 list-then-watch에서는 클러스터, 리소스, 네임스페이스 범위, 선택자를 동일하게 유지합니다. 저장한 `resourceVersion`은 수정하지 않고 API에 커서로 되돌려 보냅니다. 이 값은 UTC 시각이나 수집한 이벤트 수를 뜻하지 않습니다. Kubernetes v1.35부터 kube-apiserver가 제공하는 동일 리소스 유형 내 버전에는 순서 비교 요건이 적용됩니다. 숫자 차이로 누락을 세거나 서로 다른 리소스 유형·클러스터의 버전을 비교할 수는 없습니다.
- **체크포인트**는 수집기가 안전하게 다시 시작할 수 있는 마지막 위치입니다. 그 위치까지의 이벤트를 반영했거나 수집기의 보장 범위에 맞게 영속 저장한 뒤 체크포인트를 기록하세요. 작업보다 위치를 먼저 저장하면 저장하지 못한 이벤트를 새 watch가 건너뛸 수 있습니다.

<figure>
  <img src="{{ '/assets/diagrams/kubernetes-watch-continuity-ko.svg' | relative_url }}" alt="목록으로 스냅샷을 확보하고 watch로 변경을 반영합니다. 연결이 끊기면 저장한 위치로 재개를 시도합니다. 410이면 새 목록으로 기준 상태를 만들고 이전 관측 공백을 표시합니다.">
  <figcaption>새 목록은 이후 감시를 위한 기준 상태를 복구합니다. 복원할 수 없는 구간의 이벤트는 독립된 자료로 확인해야 합니다.</figcaption>
</figure>

| 관측한 증거 | 알 수 있는 것 | 다음 확인 항목 |
|---|---|---|
| 목록 자체의 버전 | 요청 범위 내 특정 시점의 목록 | 모든 페이지를 읽었는지, watch 범위가 같은지 |
| `ADDED`, `MODIFIED`, `DELETED` | 객체가 watch 결과에 들어왔거나, 바뀌었거나, 결과에서 빠졌음 | 객체 UID와 선택자. 필터가 있는 watch에서는 선택자 조건을 벗어나도 객체 자체는 남을 수 있습니다. |
| `BOOKMARK` | 서버가 해당 watch 범위의 변경을 표시된 버전까지 전송했음 | 수집기가 앞선 이벤트를 처리한 뒤 체크포인트를 기록했는지. 북마크 자체는 객체 변경을 뜻하지 않습니다. |
| 스트림 종료 또는 타임아웃 | 연결이 끊겼음 | 다음 요청에 사용한 커서와 서버 수락 여부. 끊김만으로 누락을 확정할 수 없습니다. |
| 만료된 커서에 대한 HTTP 410 또는 상태 코드가 410인 watch `ERROR` | 요청한 watch 위치를 서버가 제공할 수 없음 | 기존 기준 상태를 무효로 표시하고 공백을 기록한 뒤 다시 목록을 읽습니다. 페이지 토큰 만료에도 410이 발생할 수 있으므로 요청 종류를 기록하세요. |

일반 북마크는 `allowWatchBookmarks=true`로 요청해도 도착이 보장되지 않으며 전송 간격도 정해져 있지 않습니다. 별도의 **스트리밍 목록** 방식에서는 `sendInitialEvents=true`와 `resourceVersionMatch=NotOlderThan`으로 요청하면 초기 상태가 합성 `ADDED` 이벤트로 전달됩니다. 이 방식을 쓸 때는 초기 이벤트 종료를 표시하는 북마크로 초기 동기화와 이후 변경을 구분합니다. 설치한 버전의 기능과 클라이언트 동작을 확인하세요. 아래 예시는 일반적인 list-then-watch입니다.

## 정상 재개와 기준 상태 복구를 구분합니다

가상의 보안 수집기가 Service 하나의 EndpointSlice를 관찰한다고 가정합니다. 목록 버전 `501`에서 시작해 `508`의 변경을 반영하고, `520`의 북마크를 처리했습니다. 일반 연결 종료 후 `520`으로 watch를 요청하고 서버가 수락하면, 새 스트림에서 그 위치 이후의 변경을 받을 수 있습니다. 변경을 실제로 처리했는지는 수집기 기록으로 확인합니다. API 감사 로그의 `ResponseStarted`와 상태 200은 헤더를 보냈다는 기록입니다. `ResponseComplete`가 있어도 수집기가 데이터를 저장했는지는 알 수 없습니다.

반면 `520`에서 재개하려는데 보존 기간이 지나 410이 발생했다면, 같은 범위에서 목록을 다시 읽어 `560`의 현재 상태를 확보합니다. 수집기는 `560`부터 새로 볼 수 있지만 이전 구간에는 관측 공백을 남겨야 합니다. `560`의 결과가 그대로여도 그사이에 일어난 추가·삭제를 배제할 수 없습니다. `520`과 `560`의 숫자 차이로 변경 횟수나 시각을 알아낼 수도 없습니다.

## 블루팀 수집·탐지·대응

1. **범위와 시간대를 보존합니다.** 클러스터와 API 리소스, 수집기 신원·버전, 네임스페이스, 선택자, 요청·응답 UTC 시각, 요청한 커서와 수락된 위치, 마지막 적용 이벤트와 목록 갱신 완료 시각을 남깁니다. HTTP 응답 코드와 스트림 본문의 오류 코드를 구분합니다. 확인 가능한 경우 감사 ID와 감사 정책의 수집 범위를 기록하고, 시계 오차나 상관관계의 불확실성도 남깁니다. 민감한 객체 본문과 인증 정보는 조사 메모에 복사하지 않습니다.
2. **수집 경로를 대조합니다.** API 감사 기록으로 요청 주체·watch 범위·응답 단계를 확인하고, 수집기 기록으로 재연결과 변경 반영을 확인합니다. 타임아웃이나 연결 초기화는 API 서버나 프록시 기록으로 대조합니다. 해당 요청과 단계가 감사 정책 및 백엔드에 포함돼야 관련 레코드를 볼 수 있습니다. 기록이 없으면 정책이나 전송 문제부터 확인하고, 요청 로그로 watch 본문을 재구성할 수 있다고 가정하지 않습니다.
3. **운영 장애와 권한 오용 가능성을 살핍니다.** 공백이 반복되거나 목록 갱신이 느려지거나 수집기가 같은 커서에서 멈추면, 네트워크, 컨트롤러 재시작, 처리 적체, API 서버 상태를 함께 확인합니다. 예상 밖의 주체나 네임스페이스 접근은 승인된 설정과 RBAC에 대조합니다. Secrets에는 `list`와 `watch`만으로도 내용이 노출될 수 있으므로 쓰기 요청이 없어도 과도한 읽기 권한을 검토합니다. `403`은 권한을 살펴볼 신호이며 이력 만료와 구분합니다.
4. **관측을 복구하고 결론의 범위를 남깁니다.** 동일한 범위에서 기준 상태를 새로 만들고 변경이 다시 적용되는지 확인합니다. 공백 중 승인되지 않은 라우팅 변경이 의심되면 수집 범위에 포함된 API 변경 기록, 객체 UID, 배포·조정 이력, 프록시나 흐름 증거를 대조합니다. 재구성할 수 없는 구간과 빠진 자료를 보고합니다. EndpointSlice는 조회 당시 API 상태를 보여 주므로 실제 전달 여부는 별도로 확인하세요.

## 오프라인 실습 · 가상 사례 여덟 건

[review-watch.py]({{ '/assets/labs/kubernetes-watch-continuity-evidence/review-watch.py' | relative_url }}){: download="review-watch.py"}를 학습 디렉터리에 내려받고 Python 3.8 이상에서 실행합니다. 실습은 완료된 목록을 `LIST`, 수락된 watch를 `OPEN`, 수집기에 반영한 변경을 `APPLIED`, 확인된 커서 만료를 `GONE`으로 표현합니다. 자격 증명을 읽거나 네트워크에 연결하지 않습니다.

```sh
python3 review-watch.py
```

| 사례 | 기대 결과 |
|---|---|
| `normal-change`, `progress-only` | 둘 다 체크포인트를 기록하지만 첫 사례만 객체 변경을 반영합니다. |
| `ordinary-close`, `resume-confirmed`, `resume-unverified` | 재개 후보가 있는 종료, 저장한 커서로 수락된 재개, 연속성이 확인되지 않은 재개를 구분합니다. |
| `history-unavailable`, `new-baseline-old-gap` | 이전 커서는 무효입니다. 새 기준 상태에서 감시를 다시 시작해도 이전 공백은 남습니다. |
| `access-denied` | 재시도 전에 요청 주체와 인가 정책을 확인합니다. |

파일을 둔 디렉터리에서 실행하세요. 사례 여덟 줄이 출력되고 종료 코드가 0이어야 합니다. 가상 값을 바꿨다면 기대값과 실제값을 담은 불일치 오류가 나타날 수 있습니다. 실패 대조군으로 복사본에서 `progress-only`의 기대 체크포인트를 `520`에서 `521`로 바꿔 종료 코드가 0이 아닌지 확인해 보세요. **실행 검증 범위** · 클라우드 Linux의 Python 3.12에서 실습을 실행했습니다. Kubernetes API 및 감사 수집 동작은 문서로 검토했으며, 실습에서는 클러스터나 watch 클라이언트를 실행하지 않았습니다.

## 확인 문제와 완료 기준

1. **목록 버전이 501이고 항목 하나의 버전이 470입니다. 어디서 watch를 시작하나요?** 해당 범위의 목록을 모두 읽고 501을 사용합니다.
2. **API 로그에 200이 있고 수집기의 마지막 기록이 북마크입니다. 그전 이벤트가 모두 색인됐나요?** 서버의 전송 진행과 수집기의 영속 처리는 다른 증거입니다. 색인 기록이나 처리 확인이 필요합니다.
3. **410 후 다시 읽은 목록에서 객체가 그대로입니다. 이전 공백을 닫아도 되나요?** 공백을 남기고 별도로 수집한 변경 기록과 런타임 증거를 확인합니다.

재개 커서의 출처와 범위를 설명하고, 여덟 사례의 결과를 해석하며, 확인된 공백 전후 시점과 증거 한계를 한 문장으로 적으면 실습을 완료한 것입니다.

## 공식 참고자료

**2026-12-08**에 Kubernetes v1.37 공식 문서(2026년 말 릴리스 계열)를 검토했습니다. 예시는 일반적인 list/watch를 사용합니다. 스트리밍 목록 지원과 클라이언트별 복구 동작은 설치된 서버·클라이언트 버전에 맞춰 확인하세요.

- [Kubernetes API 개념 · watch와 북마크](https://kubernetes.io/docs/reference/using-api/api-concepts/#efficient-detection-of-changes)
- [Kubernetes API 개념 · 리소스 버전](https://kubernetes.io/docs/reference/using-api/api-concepts/#resource-versions)
- [Kubernetes 감사 · 단계와 정책](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)
- [Kubernetes RBAC 권고 · Secrets 목록 권한](https://kubernetes.io/docs/concepts/security/rbac-good-practices/#listing-secrets)
- [Kubernetes client-go RetryWatcher · 스트림 내부 Status 처리 예시](https://github.com/kubernetes/client-go/blob/master/tools/watch/retrywatcher.go)

리더가 바뀌는 상황이라면 [Kubernetes Lease 리더 교체 조사]({{ '/ko/wiki/kubernetes-lease-election-evidence/' | relative_url }})에서 API 응답과 보유자 변경, 실제 업무 처리 기록을 대조해 보세요.
