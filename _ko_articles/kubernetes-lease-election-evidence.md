---
title: "Kubernetes Lease · 리더 교체 증거 읽기"
description: "리더 선출 Lease의 필드를 읽고 API 감사와 워크로드 기록을 대조하며 가상 사례 10건을 조사합니다."
category: cloud
tags: [Kubernetes, Cloud Security, Audit Logs, RBAC, Blue Team, DFIR]
level: Beginner
updated: "2026-12-08"
translation_url: /wiki/kubernetes-lease-election-evidence/
---

**학습 순서** · [Kubernetes API 감사 로그]({{ '/ko/wiki/kubernetes-audit-evidence/' | relative_url }}) → Lease와 리더 교체 → [Kubernetes API watch 연속성]({{ '/ko/wiki/kubernetes-watch-continuity-evidence/' | relative_url }}).

청구서를 처리하는 컨트롤러가 약 20초 동안 일을 멈췄습니다. 지금 Lease에는 복제본 B가 표시되고, API 호출 한 건이 HTTP 409를 반환했습니다. 이 상황을 조사할 때는 세 가지를 물어보세요. 누가 Lease에 썼나요? API가 어느 복제본을 보유자로 기록했나요? 각 복제본은 언제 실제 작업을 했나요?

## 1. 컨트롤러에 Lease가 필요한 이유

**컨트롤러**는 원하는 상태와 실제 상태를 반복해서 비교하고 차이가 있으면 조치합니다. 장애에 대비해 여러 복제본을 실행하면서 일부 업무는 리더 한 곳에 맡길 수 있습니다. **Lease**는 참여자가 공유하는 기록으로, 네임스페이스에 속한 `coordination.k8s.io/v1` API 객체입니다. Kubernetes는 노드 하트비트와 API 서버 식별에도 Lease를 사용합니다. 조사에 앞서 해당 네임스페이스와 이름을 어느 구성 요소가 어떤 목적으로 쓰는지 확인하세요.

이 장은 Kubernetes 1.36 문서와 client-go 0.36.x 구현 예를 기준으로 일반적인 Lease 기반 리더 선출을 다룹니다. 애플리케이션마다 대기 시간, 종료 시 처리, 잠금에 쓰는 식별자가 다를 수 있습니다. 협력형 리더 선출(Coordinated Leader Election)이나 다른 용도의 Lease를 조사할 때는 먼저 실제 구성 요소와 설정을 확인하세요.

<figure>
  <img src="{{ '/assets/diagrams/kubernetes-lease-election-ko.svg' | relative_url }}" alt="Lease 사고를 조사할 때 API 호출 주체와 응답, 객체 UID와 보유자, 복제본 로그와 업무 처리 결과를 차례로 확인합니다." width="490" height="400">
  <figcaption>그림 1. API 응답, Lease 상태, 실제 업무 결과는 서로 다른 질문에 답합니다. 확보한 자료를 같은 타임라인에 놓고 대조하세요.</figcaption>
</figure>

| 증거 | 읽을 수 있는 내용 | 대조할 자료 |
| --- | --- | --- |
| `metadata.uid`와 `resourceVersion` | UID는 객체 인스턴스를 식별하고, 버전은 관측한 객체의 개정 상태를 가리킵니다. | 이름이 같아도 UID가 달라지면 별개의 이력입니다. 버전 값은 내부 의미를 해석하지 않고 토큰 그대로 사용합니다. |
| `spec.holderIdentity` | 참여 클라이언트가 Lease에 기록한 보유자 식별자입니다. | 배포·복제본 기록과 매핑합니다. API 쓰기 주체는 감사 로그에서 확인합니다. |
| `acquireTime`과 `renewTime` | Lease에 기록된 획득 시각과 마지막 갱신 시각입니다. | API 시각과 복제본 로그를 함께 봅니다. client-go는 기록의 변화를 관찰하고 관찰자 쪽에서 경과 시간을 잽니다. |
| `leaseDurationSeconds`와 `leaseTransitions` | 새 리더가 되기 위한 대기 시간과 클라이언트가 관리하는 전환 횟수입니다. | 해당 구성 요소의 설정 및 같은 UID의 이전 값과 비교합니다. 횟수 차이만으로 중간 보유자를 식별할 수 없습니다. |
| 감사 이벤트의 `user`, `impersonatedUser`, 응답과 단계 | 원래 호출자, 가장(impersonation)한 경우의 유효 신원, API 처리 결과를 보여 줍니다. | 여러 복제본이 서비스 계정을 공유할 수 있으므로 실제 프로세스를 식별하려면 실행 기록도 봅니다. |

## 2. 정상적인 리더 교체 흐름

1. 복제본 A가 보유권을 기록하고 주기적으로 갱신합니다. 복제본 B는 Lease를 읽으며 내용의 변화를 관찰합니다. 갱신 중에는 객체 버전과 `renewTime`이 바뀌어도 보유자와 전환 횟수가 유지될 수 있습니다.
2. A가 갱신을 멈춥니다. 일반적인 client-go 방식에서 후보는 기록의 변화가 마지막으로 관측된 뒤 경과한 로컬 시간을 기준으로 인수 시점을 판단합니다. 기존 리더의 갱신 마감 시간, Lease 유지 시간, 재시도 주기는 각각 용도가 다릅니다. Lease가 만료돼도 API가 객체를 자동 삭제하지는 않습니다.
3. B가 Lease를 갱신합니다. 여러 후보가 같은 이전 버전으로 갱신하면 API가 한 건을 수락하고 오래된 버전을 사용한 요청에 409 Conflict를 반환할 수 있습니다. B의 쓰기가 성공했다면 같은 UID의 변경 전후 값을 대조해 보유자가 바뀌었는지 확인합니다.
4. B가 업무를 시작합니다. 같은 업무 ID 체계를 기준으로 A가 마지막으로 완료한 작업과 B가 처음 완료한 작업을 비교하세요. Lease를 공유하는 client-go 리더 선출에는 펜싱(fencing) 보장이 없습니다. 펜싱은 과거 리더의 요청을 후속 시스템이 거부하는 장치입니다. 작업이 겹쳤는지는 애플리케이션 로그와 후속 시스템의 트랜잭션으로 조사합니다.

**가상 타임라인(UTC).** 10:00:00에 `lab-ops/invoice-reconciler`의 보유자와 전환 횟수는 A와 2입니다. 롤아웃으로 A가 종료됩니다. 10:00:20에 같은 UID에 대한 쓰기가 성공하고 보유자 B와 횟수 3이 기록됩니다. 비슷한 시각에 다른 후보의 갱신은 409를 반환합니다. A의 마지막 청구서 트랜잭션은 10:00:01, B의 첫 트랜잭션은 10:00:23에 커밋됩니다. Lease와 감사 로그로 교체를 확인하고, 업무 기록으로 관측된 처리 공백의 범위를 좁힐 수 있습니다. 중복 처리를 판단하려면 트랜잭션 ID와 업무 로그의 수집 범위를 확인하세요.

## 3. 예상 밖의 변경과 갱신 실패 조사

컨트롤러의 서비스 계정에는 보통 리더 선출 기록을 쓸 권한이 있습니다. 권한이 지나치게 넓거나 쓰기가 허용된 신원이 탈취된 경우 다른 주체도 이 기록을 바꿀 수 있습니다. 작업이 지연되거나 평소와 다른 보유자가 기록되거나 복제본 간 업무가 겹칠 수 있습니다. 롤링 재시작, API 연결 장애와 지연, RBAC 설정 오류에서도 일부 징후가 비슷하게 나타납니다.

| 확인할 징후 | 추가 수집과 대응 |
| --- | --- |
| 예상 밖의 신원으로 쓰기 성공. 신원 가장 포함 | 감사 이벤트와 객체 사본, 관련 RoleBinding 변경 이력을 보존합니다. 원래 신원과 유효 신원을 배포·승인 기록과 대조합니다. 영향 범위를 확인하고 승인되지 않은 권한 회수 또는 탈취된 자격 증명 교체를 진행합니다. |
| 정상 쓰기 주체에 403이 반복되거나 갱신 간격이 늘어남 | 인가 세부 정보, 최근 역할 변경, Pod 재시작, API 지연을 확인합니다. 기록이 비어 있다면 수집기 상태와 수집 범위도 먼저 점검합니다. |
| 교체 시점의 409 | 성공한 갱신을 찾고 각 복제본 로그를 연결합니다. 기준선 밖에서 반복되는 충돌은 여러 구성 요소가 같은 잠금을 공유하는지, 복제본과 API에 문제가 있는지 확인합니다. |
| 삭제 또는 같은 이름에 새 UID 등장 | 두 객체의 이력을 보존하고 배포·제거·복구 작업을 확인합니다. 이전 복제본이 업무를 수행할 수 있는 상태라면 조사 중 Lease 초기화를 피하고 후속 시스템 상태를 컨트롤러 담당자와 함께 확인합니다. |

감사 수집은 관련 네임스페이스에서 API 그룹 `coordination.k8s.io`의 `leases` 리소스에 대한 `create`, `update`, `patch`, `delete`, `deletecollection` 및 `ResponseComplete` 단계의 `Metadata`부터 적용합니다. UTC 시각, `auditID`, `objectRef`, `requestURI`, 호출 주체와 응답 코드를 보존하세요. 객체 이름이 빠질 수 있는 생성이나 컬렉션 삭제는 범위를 좁힌 1차 수집에서 포함합니다. 같은 요청은 클러스터별로 한 번 집계합니다. 서버 dry-run은 `requestURI`에서 확인합니다. 반환된 Lease 필드가 필요하면 허용되는 범위로 `RequestResponse`를 좁혀 적용하고, 본문을 수집할 수 없다면 시각을 붙인 Lease 응답과 구성 요소 로그를 보관합니다. 패치 요청 본문에는 변경 시도만 담길 수 있고, 삭제 응답 후에도 객체가 잠시 남을 수 있습니다. 로그 공백을 해석하기 전에 관리형 서비스 지원 여부, 감사 규칙 적용 순서, 보존 기간, 전달 상태를 점검하세요.

승인된 환경에서 `kubectl -n lab-ops get lease invoice-reconciler -o yaml`로 읽기 전용 스냅샷을 수집할 수 있습니다. 실제 환경의 네임스페이스와 Lease 이름을 넣고, 올바른 context와 지정 Lease에 대한 `get` 권한을 확인하세요. 응답에 수집 시각과 UID를 함께 보관합니다. 스냅샷은 관측한 한 시점의 상태이므로 중간 공백은 다음 watch 연속성 장의 방법으로 판단하세요.

## 4. 오프라인 가상 증거 실습

[kubernetes-lease-evidence.py 다운로드]({{ '/assets/labs/kubernetes-lease-evidence.py' | relative_url }}){: download="kubernetes-lease-evidence.py"}. 본인 실습용 작업 공간에서 Python 3.8 이상을 사용하세요. 스크립트는 내부 가상 자료만 읽으며 패키지 설치, 네트워크 접속, 클러스터 접근이 필요 없습니다.

```bash
python3 kubernetes-lease-evidence.py
```

실행 전에 409 응답, 성공한 Metadata 수준의 쓰기, 이름은 같지만 UID가 바뀐 객체를 각각 어떻게 분류할지 적어 보세요. 결과는 `PASS 10/10 synthetic audit cases`입니다. 03번과 09번은 둘 다 응답에 새로운 보유자를 담습니다. 요청 URI를 보고 dry-run 응답만으로 저장 여부를 판단할 수 없는 이유를 설명해 보세요. 06번의 원래 호출자는 정상 계정이지만 가장한 신원이 예상과 다릅니다. 실제로 어떤 워크로드가 동작했는지 밝히려면 독립적인 자료로 무엇을 확보해야 할까요?

파일을 열 수 없다면 터미널의 현재 위치와 다운로드 파일의 `.py` 확장자를 확인하세요. 기대한 분류와 다르다면 해당 사례의 단계, 응답 코드, 요청 URI, 유효 신원, UID, 보유자 순서로 비교하세요. 이 스크립트는 직전 객체가 주어진 단일 Lease를 대상으로 한 학습용입니다. 운영 탐지에는 승인된 Lease별 기준선, 누락 필드 처리, 비교 시간 범위와 수집 상태 점검이 필요합니다.

**검증 범위.** Python 3.12에서 오프라인 실습을 실행했습니다. 클러스터 사례는 가상 자료이며 kubectl 명령은 공식 문서로 검토했습니다. 실제 Kubernetes 클러스터, 관리형 감사 백엔드, 컨트롤러 장애 전환은 실행 검증 대상에서 제외했습니다.

## 5. 확인 문제와 완료 기준

1. **같은 UID의 보유자가 바뀌었고 쓰기도 성공했습니다. Dry-run도 아니었습니다. B가 청구서를 처리했다고 할 수 있을까요?** API에 B가 기록됐다는 증거는 있습니다. B의 처리 로그와 청구서 트랜잭션을 찾아 실제 업무를 확인하세요.
2. **1초 안에 409와 성공 응답이 하나씩 나왔습니다. 409를 받은 후보가 인수했다는 근거가 있나요?** 409는 경합으로 인한 충돌을 기록합니다. 성공한 응답과 직전 객체를 비교한 뒤 워크로드 로그를 대조하세요.
3. **같은 이름의 새 UID에서 전환 횟수가 3에서 0으로 떨어졌습니다. 이전 객체의 상태가 되돌아간 걸까요?** 이름이 새 객체를 가리키고 있습니다. 삭제와 생성을 따로 재구성하고 승인 내역을 확인하세요.

가상 기록 10건을 분류하고, 쓰기 주체와 보유자를 구분하고, UID와 이름으로 재생성과 갱신을 가려낼 수 있으면 이 장을 완료한 것입니다. 실제 업무 공백이나 중복을 확인할 증거까지 설명해 보세요.

## 공식 참고자료

검토일은 2026-12-08입니다. Kubernetes 1.36과 client-go 0.36.x 구현 사례를 기준으로 설명합니다. 조사하는 구성 요소의 버전과 설정에 맞는 자료를 확인하세요.

- [Kubernetes 1.36 · Lease 용도와 리더 선출](https://v1-36.docs.kubernetes.io/docs/concepts/architecture/leases/)
- [Kubernetes API · Lease v1 필드와 동작](https://kubernetes.io/docs/reference/kubernetes-api/coordination/lease-v1/)
- [Kubernetes API 개념 · 갱신 충돌과 dry-run](https://kubernetes.io/docs/reference/using-api/api-concepts/)
- [Kubernetes client-go v0.36.0 · 리더 선출 구현](https://github.com/kubernetes/client-go/blob/v0.36.0/tools/leaderelection/leaderelection.go)
- [Kubernetes · 감사 정책, 단계와 수준](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)
