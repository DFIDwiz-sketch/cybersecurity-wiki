---
title: "Kubernetes Deployment 롤아웃 · 배포 리비전과 요청을 처리한 Pod 확인하기"
description: "Pod 템플릿에서 ReplicaSet, 세대별 상태, 실제 요청까지 따라가며 기존 Pod의 가용성과 새 배포의 완료를 구분합니다."
category: cloud
tags: [Kubernetes, Kubernetes Deployments, Cloud Security, Audit Logs, Blue Team, DFIR]
level: Beginner
updated: "2026-12-16"
translation_url: /wiki/kubernetes-deployment-rollout-evidence/
---

배포 파이프라인은 업데이트에 성공했고 Deployment에는 Available이 표시됩니다. 그런데 일부 사용자는 여전히 이전 버전의 응답을 받습니다. 실제로 무엇이 배포됐는지 확인하려면 순서대로 세 가지를 확인하세요. API가 의도한 템플릿을 받아들였는지, 컨트롤러가 해당 리비전의 롤아웃을 마쳤는지, 관측한 요청에 어느 Pod가 응답했는지 살펴봅니다.

Running, Ready, Available의 차이가 익숙하지 않다면 [Pod 준비 상태와 프로브]({{ '/ko/wiki/kubernetes-probe-evidence/' | relative_url }})부터 읽어 보세요.

## 1. 컨트롤러가 Pod를 만드는 과정을 따라가기

**Deployment**는 여러 복제본으로 운영하는 앱의 목표 상태를 기록합니다. Pod 템플릿(`.spec.template`)에 만들려는 Pod의 구성이 들어 있습니다. Deployment가 **ReplicaSet**을 관리하고, ReplicaSet이 Pod를 유지합니다. RollingUpdate 방식에서는 일반적으로 새 ReplicaSet의 복제본을 늘리면서 이전 ReplicaSet의 복제본을 단계적으로 줄입니다. `maxSurge`는 일시적으로 추가할 수 있는 복제본 수를, `maxUnavailable`은 업데이트 중 허용하는 가용 복제본의 감소 폭을 제한합니다. 전환 중에 두 리비전이 함께 보이는 것은 정상일 수 있습니다. 템플릿을 변경하면 롤아웃이 시작되지만 목표 복제본 수만 바꾸면 새 롤아웃이 생기지 않습니다.

**세대(generation)**는 컨트롤러가 관측할 Deployment 목표 상태의 버전을 나타냅니다. 같은 객체에서 `metadata.generation`과 `status.observedGeneration`을 비교하세요. 관측 세대가 빠져 있거나 뒤처져 있다면 그 상태로 현재 변경의 결과를 판단할 수 없습니다. **리비전(revision)**은 Pod 템플릿의 롤아웃 이력 번호입니다. 스케일 조정은 세대를 높일 수 있지만 새 리비전을 만들지는 않습니다. 롤백은 이전 Pod 템플릿을 목표 상태로 복원하는 작업이며, 복원 작업의 새 롤아웃에 더 큰 리비전 번호가 붙을 수 있습니다. 과거 ReplicaSet은 `revisionHistoryLimit` 정책에 따라 정리될 수 있으므로 리비전 번호만으로 앱 아티팩트를 식별할 수는 없습니다.

Deployment **UID**로 객체의 수명을 구분하세요. ReplicaSet의 컨트롤러 소유자 참조가 해당 Deployment UID를, Pod의 컨트롤러 소유자 참조가 해당 ReplicaSet UID를 가리키는지 확인합니다. 다시 생성한 Deployment는 이름과 네임스페이스가 같아도 UID가 달라집니다. 레이블은 후보를 찾는 데 쓰고 소유 관계와 런타임 이미지 식별자는 별도로 확인합니다.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/kubernetes-deployment-rollout-evidence-ko.svg' | relative_url }}" alt="API에서 템플릿 변경을 수락하면 컨트롤러가 새 세대를 관측하고 ReplicaSet과 Pod 상태를 갱신합니다. 준비된 엔드포인트와 요청 기록을 대조해 요청을 처리한 리비전을 확인합니다.">
  <figcaption>API 쓰기, 컨트롤러 결과, 트래픽을 받을 수 있는 엔드포인트, 실제 요청은 서로 다른 확인 지점입니다. 각 지점의 클러스터, 네임스페이스, UID와 시각을 남기세요.</figcaption>
</figure>

## 2. 상태 필드를 순서대로 읽기

| 증거 | 확인할 수 있는 사실 | 이어서 확인할 내용 |
| --- | --- | --- |
| Deployment 명세와 API 감사 | 목표 템플릿과, 필요한 필드를 수집했다면 수락된 쓰기 요청 | 객체 UID, 템플릿 또는 다이제스트, 승인 기록 |
| 관측 세대 | 상태가 현재 스냅숏의 목표 세대를 반영하는지 여부 | 리비전과 복제본 수 |
| 업데이트 및 가용 복제본 | 업데이트 수는 목표 템플릿의 Pod를, 가용 수는 Deployment 전체에서 조건을 충족한 Pod를 셈 | 남은 이전 복제본과 새 ReplicaSet 소유 관계 |
| Progressing 조건 | 사유에 따라 진행 중, 완료, 기한 초과를 구분할 수 있음 | 관측 세대, 리비전, 조건 사유와 시각 |
| EndpointSlice와 요청 관측 | 시점별 백엔드 후보와 관측한 요청을 처리한 리비전 | 대상 UID, 시각과 확인한 요청 경로 |

가용 복제본은 최소 `minReadySeconds` 동안 Ready를 유지한 Pod입니다. 업데이트 중에는 `availableReplicas`에 이전 Pod도 포함될 수 있습니다. `Available=True`는 배포 전략의 최소 가용 조건을 충족했다는 뜻입니다. `Progressing=True`는 롤아웃이 진행 중이거나 완료됐을 때 모두 나타날 수 있으므로 사유를 읽으세요. 현재 리비전에서 `NewReplicaSetAvailable`은 완료를 뜻하지만 나중에 가용성이 저하돼도 Progressing의 True가 남을 수 있습니다. 일시 정지되지 않고 목표 복제본이 하나 이상인 롤아웃의 완료를 확인할 때는 최신 관측 세대, 목표에 도달한 업데이트·가용 복제본 수, 이전 활성 복제본이 없는 상태를 함께 보세요. 종료 중인 이전 Pod는 별도로 남아 보일 수 있습니다. EndpointSlice에 표시된 후보와 실제 요청 경로 사이에는 갱신 지연이나 경로 차이가 있을 수 있습니다.

## 3. 정상 배포와 멈춘 배포를 시간순으로 따라가기

가상 예시의 `web` Deployment는 복제본 3개와 `maxSurge=1`, `maxUnavailable=0` 전략을 사용합니다. 리비전 8이 요청을 처리하던 중 11:02 UTC에 새 이미지 다이제스트를 요청하는 API 쓰기가 들어옵니다. 상태에 새 세대가 반영되기 전까지 기존 상태는 이전 상황을 보여 줍니다. 리비전 9가 진행 중일 때 활성 복제본 4개, 업데이트된 복제본 1개, 가용 복제본 3개가 보일 수 있습니다. 여기서 가용 복제본 3개는 모두 리비전 8일 수 있습니다. 11:05에는 컨트롤러 기준으로 활성·업데이트·가용 복제본이 모두 3개이며 리비전 8의 활성 복제본은 0개입니다. Pod의 이미지 식별자를 확인하고, 승인된 테스트 요청에 식별자를 붙여 Pod UID가 담긴 앱 로그와 대조하세요. 이 기록은 해당 요청의 증거입니다. 다른 가용 영역이나 클라이언트 경로까지 확인했는지는 따로 기록합니다.

롤아웃이 멈췄다면 할당량 초과로 새 Pod가 생성되지 않았거나, 생성된 Pod에서 스케줄링, 이미지 가져오기, 시작 또는 준비 상태 확인이 실패했을 수 있습니다. 새 ReplicaSet 이벤트를 먼저 보고, Pod가 있다면 조건과 컨테이너 상태를 확인해 처음 실패한 단계를 찾습니다. `ProgressDeadlineExceeded`는 진행 기한이 적용되는 롤아웃이 일정 시간 진전되지 않았다는 상태입니다. 기본 컨트롤러는 조건을 보고하고 계속 상태를 조정합니다. 자동 복구가 있었다면 별도 컨트롤러나 파이프라인을 확인하세요. 일시 정지 중에는 진행 기한을 검사하지 않습니다.

## 4. 증거를 수집하고 대응하기

1. **승인된 의도와 API 결과를 확인합니다.** 변경 승인 ID, 기대 이미지 다이제스트, 클러스터와 네임스페이스를 기록하세요. 감사 로그에서는 해당 시간대의 `apps/deployments` 생성, 수정, 패치 성공 기록을 찾아 시각, 감사 ID, 인증된 주체, 객체, 응답 상태를 대조합니다. 메타데이터만 수집하는 정책에서는 템플릿 변경 내용을 볼 수 없습니다. 신뢰할 수 있는 객체 스냅숏이나, 실제로 수집했고 열람 권한이 있는 감사 요청·응답 본문과 대조하세요. 필요한 필드만 수집하고 보존 및 접근 정책을 지킵니다.
2. **현재 롤아웃 상태를 추적합니다.** 세대, 관측 세대, 리비전, 전략, 일시 정지 여부, 복제본 수와 조건 시각을 남기세요. Deployment → ReplicaSet → Pod는 컨트롤러 소유자 UID로 연결합니다. 승인된 이미지 참조와 해당 컨테이너의 런타임 `imageID`를 비교하세요. 식별자 전체를 보존하고 런타임과 레지스트리 메타데이터의 의미를 확인합니다. 이미지를 가져오지 못했거나 배포가 진행 중인 상황은, 예상 밖의 버전이 실제 요청을 처리한 상황과 증거가 다릅니다.
3. **요청 경로를 확인합니다.** Service에 묶인 EndpointSlice들과 대상 Pod UID를 보존하세요. 앱·프록시·서비스 메시 기록에서 가능하면 요청 ID, 시각, Pod 신원을 대조합니다. API 승인이나 이미지 참조만으로는 어느 Pod에 트래픽이 들어갔는지 판단할 수 없습니다. 영향받는 경로를 점검하고 확인이 끝난 경로와 시험하지 않은 경로를 구분합니다.
4. **변경을 분류하고 복구합니다.** 예상치 못한 템플릿 변경이 성공했다면 승인된 자동화, 기대 이미지 다이제스트, 이후 실행 증거와 대조하세요. 동시에 일어난 HPA 스케일 조정과 컨트롤러 상태 쓰기는 별개 작업입니다. 롤백 전 명세와 상태를 보존한 뒤, 필요한 경우 승인된 배포 절차로 목표 템플릿을 복원합니다. 결과 리비전, 이전·신규 Pod 개체군, 승인된 기능 테스트를 다시 확인하세요. Deployment 템플릿을 되돌려도 데이터베이스 변경이나 다른 객체까지 되돌아가지는 않습니다.

### 승인된 네임스페이스의 선택적 읽기 전용 수집

아래 예시는 현재 컨텍스트가 승인된 클러스터이고 `demo`의 Deployment와 Service 이름이 `web`이라고 가정합니다. 실제 확인한 대상과 리비전 번호로 바꾸세요. 객체별 get/list 권한과 마지막 명령에 필요한 Deployment watch 권한이 있어야 합니다. API 조회 여러 건이 하나의 원자적 스냅숏이 되는 것은 아니므로 각각의 시각을 기록하세요. 명령은 Kubernetes 공식 문서를 기준으로 검토했으며 이 장을 위해 실제 클러스터에서 실행하지 않았습니다.

```sh
kubectl config current-context
kubectl -n demo get deployment web -o json
kubectl -n demo get rs,pods -o json
kubectl -n demo get endpointslices -l kubernetes.io/service-name=web -o json
kubectl -n demo rollout status deployment/web --revision=9 --timeout=90s
```

기본 `rollout status`는 대기 중 새 롤아웃이 시작되면 최신 리비전을 따라갑니다. 리비전을 고정하면 다른 리비전으로 바뀌었을 때 그 사실을 알 수 있습니다. watch 오류, 대기 시간 초과, RBAC 권한 부족은 Deployment가 기록한 진행 기한 초과와 별도로 해석하세요. 큰 네임스페이스에서는 조회 셀렉터로 후보를 좁힌 뒤 UID로 소유 관계를 확인합니다.

## 5. 오프라인 실습 · 증거 스냅숏 아홉 건 읽기

<a href="{{ '/assets/labs/kubernetes-deployment-rollout-review.py' | relative_url }}" download>Python 실습 파일 다운로드</a>

Python 3.10 이상에서 `python3 kubernetes-deployment-rollout-review.py`를 실행하세요. 파일에 들어 있는 자료는 정규화한 가상 기록입니다. 클러스터 연결, 자격 증명, 외부 패키지는 필요하지 않습니다. `PASS` 아홉 줄과 종료 코드 0을 기대합니다. `healthy-old-capacity`에는 Available인 Deployment에 이전 복제본이 남아 있습니다. `only-endpoint`에서는 컨트롤러 완료와 백엔드 후보는 보여도 실제 요청 처리는 확인되지 않습니다. `matching-request`는 앱의 이 요청을 처리한 Pod를 목표 ReplicaSet UID까지 연결합니다. 결과가 다르면 먼저 UID·세대·리비전을 확인하고, 이전 복제본·가용성·관측된 요청 유무를 대조하세요. 이 교육용 분류기는 목표 복제본이 하나 이상인 롤링 업데이트의 일부 확인 절차를 모델링합니다. Kubernetes 컨트롤러 구현과 Kubernetes JSON 파싱은 범위 밖입니다.

## 6. 확인 문제와 완료 기준

- **세대가 높아졌는데 리비전은 같습니다. 모순인가요?** 아닙니다. 스케일 조정은 Pod 템플릿을 그대로 두고 목표 상태를 바꿀 수 있습니다.
- **이전 Pod 3개가 준비됐고 업데이트된 Pod는 한 개뿐인데 Available이 True입니다. 새 버전 배포가 끝났나요?** 이전 Pod도 최소 가용 조건을 충족할 수 있습니다. 관측 세대, 리비전, 새 템플릿의 복제본 수를 확인해야 합니다.
- **고정한 리비전의 롤아웃은 완료됐고 EndpointSlice만 확보했습니다. 사용자 요청에 응답한 Pod를 특정할 수 있나요?** 그 판단에는 요청 단위 증거가 필요합니다. EndpointSlice는 컨트롤 플레인이 파악한 백엔드 후보를 보여 줍니다.

대상 객체의 수명을 구분하고 각 단계의 증거가 무엇을 보이는지 설명할 수 있어야 합니다. 실습 아홉 건을 재현하고 아직 검증하지 않은 요청 경로까지 명시했다면 이 장을 마친 것입니다. 서비스 라우팅은 [EndpointSlice 백엔드와 포트 조사]({{ '/ko/wiki/kubernetes-endpointslice-routing-evidence/' | relative_url }})에서 이어집니다.

## 공식 참고자료

검토일은 2026-12-16입니다. 범위는 현행 Kubernetes `apps/v1`, kubectl 생성 레퍼런스, 명시적으로 설정한 API 감사 문서입니다. 제품 동작은 문서로 검토했고 가상 사례는 오프라인으로 실행했습니다.

- [Deployment](https://kubernetes.io/docs/concepts/workloads/controllers/deployment/)는 템플릿 변경과 가용성, 진행 기한, 배포 이력을 설명합니다.
- [Deployment apps/v1 API](https://kubernetes.io/docs/reference/kubernetes-api/apps/deployment-v1/)는 이 장에 쓰인 상태 필드를 정의합니다.
- [kubectl rollout status](https://kubernetes.io/docs/reference/kubectl/generated/kubectl_rollout/kubectl_rollout_status/)는 기본 추적 방식과 리비전 고정, 대기 시간 동작을 설명합니다.
- [API 감사](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)와 [객체 이름과 UID](https://kubernetes.io/docs/concepts/overview/working-with-objects/names/)에서 API 증거로 어떤 정보를 식별할 수 있는지 확인하세요.
