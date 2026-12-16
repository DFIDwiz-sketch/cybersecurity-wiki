---
title: "Kubernetes HPA · 확장 결정에서 준비된 Pod까지 추적하기"
description: "자동 확장기의 추천 수치, API의 복제본 변경, 실제 가용 Pod를 구분하고 어느 단계에서 용량이 부족해졌는지 조사합니다."
category: cloud
tags: [Kubernetes, Autoscaling, Audit Logs, Cloud Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-14"
translation_url: /wiki/kubernetes-hpa-scale-evidence/
---

Deployment의 목표는 6개인데 가용 복제본은 3개뿐입니다. HorizontalPodAutoscaler(HPA)는 목표 수를 올리는 데 성공했지만, 이후 Pod 생성이나 스케줄링, 시작이 실패했을 수 있습니다. 배포 파이프라인이 HPA가 설정한 목표를 다시 덮어썼을 수도 있습니다. 조사 타임라인에는 지표를 바탕으로 한 계산, 실제로 목표를 바꾼 API 쓰기, 최종적으로 가용해진 용량을 각각 기록해야 합니다.

이 장은 Deployment를 대상으로 하는 `autoscaling/v2` HPA를 다룹니다. HPA는 설정된 지표와 대상의 복제본 규모를 주기적으로 확인하고, 필요하면 `scale` 하위 리소스로 목표를 변경하는 제어 루프입니다. Deployment와 ReplicaSet 컨트롤러는 그 목표에 맞게 Pod 수를 조정합니다. Pod가 서비스를 제공하려면 먼저 생성이 승인되고, 노드에 배치되어 시작한 뒤 준비 상태에 도달해야 합니다.

<figure>
  <img src="{{ '/assets/diagrams/kubernetes-hpa-scale-ko.svg' | relative_url }}" width="640" height="420" alt="지표를 바탕으로 HPA가 복제본 수를 계산하고 정책과 제한을 적용합니다. 이어 scale 요청으로 Deployment의 목표가 바뀌고, Pod 생성과 스케줄링, 준비 상태 확인이 뒤따릅니다. 감사 로그에는 규모 변경을 요청한 주체가 별도로 남습니다.">
  <figcaption>용량 공백을 자동 확장기 문제라고 판단하기 전에 어느 단계까지 완료됐는지 확인하세요.</figcaption>
</figure>

## 숫자마다 어디서 읽은 값인지 구분하기

| 자료 | 무엇을 알려 주나요? | 무엇과 대조하나요? |
| --- | --- | --- |
| HPA 설정과 `status.currentMetrics` | 목표 지표와 HPA가 마지막으로 보고한 관측값입니다. 백분율로 지정한 CPU 사용률의 분모는 CPU 요청량입니다. | 지표 유형, 관측 시각, 누락 여부, 어댑터 상태, 관련 리소스 요청을 확인합니다. |
| HPA `status.desiredReplicas`와 `status.currentReplicas` | 자동 확장기가 마지막으로 계산한 목표 수와 마지막으로 본 대상의 규모입니다. | 대상의 현재 요청 수와 변경 이력을 비교합니다. 두 필드 모두 실제 서비스하는 Pod의 수를 나타내지는 않습니다. |
| HPA `status.conditions` | `AbleToScale`은 대상의 규모를 조회·변경할 수 있는지와 지연 요인을, `ScalingActive`는 확장 계산이 가능한지와 활성 여부를, `ScalingLimited`는 계산한 수에 제약이 적용됐는지를 보여 줍니다. | `reason`, `message`와 시각을 읽습니다. `status.observedGeneration`이 있으면 `metadata.generation`과 비교합니다. 상태 전환 시각은 복제본 쓰기 이력을 대체하지 않습니다. |
| Deployment `spec.replicas` 또는 Scale `spec.replicas` | 조회 시점에 요청된 복제본 수입니다. | API 감사의 쓰기 기록이나 보존된 객체 버전을 보고 변경 주체를 확인합니다. |
| Deployment `status.readyReplicas`와 `status.availableReplicas` | 준비된 Pod 수와 Deployment의 가용 조건을 충족한 Pod 수입니다. 설정되어 있으면 `minReadySeconds`도 가용 판단에 적용됩니다. | ReplicaSet과 Pod 상태를 봅니다. 준비된 Pod 수만으로 실제 사용자 요청이 정상 처리됐는지는 알 수 없습니다. |

## 정상 확장과 뒤따르는 용량 공백 비교하기

대상의 복제본은 3개이고 HPA의 CPU 목표는 요청량 대비 60%라고 합시다. 가상 예에서 계산에 들어가는 각 Pod는 CPU를 100m 요청하고 120m를 사용하므로 관측 사용률은 120%입니다. 지표가 모두 있고 별도 제약이 없다면 기본 계산은 `ceil(3 × 120 ÷ 60) = 6`입니다. `maxReplicas`가 5라면 이 계산으로 목표 수를 5보다 높일 수 없습니다. 실제 컨트롤러는 허용 오차, 지표가 없거나 아직 준비되지 않은 Pod, 확장 정책과 안정화 구간도 고려합니다. 계산식 하나로 모든 동작을 예측할 수는 없습니다.

지표를 둘 이상 사용하면서 한 지표를 읽지 못했고 읽을 수 있는 지표들이 축소를 제안한다면, Kubernetes 문서의 규칙에 따라 그 축소를 건너뜁니다. 읽을 수 있는 지표 중 확장을 권하는 것이 있다면 정상 규칙과 제한 안에서 확장할 수 있습니다. 지표 누락을 부하 0으로 해석하면 안 됩니다. 필요한 CPU 요청값을 설정하지 않은 Pod는 백분율 사용률이 정의되지 않을 수 있습니다.

1. 09:00 UTC에 가상 HPA가 목표 복제본 6개를 보고합니다. 감사 로그에는 설정된 컨트롤러 자격 증명으로 Deployment의 `scale` 하위 리소스에 쓰기가 성공했다고 남습니다. 보존된 응답이나 객체 관측에서 `spec.replicas=6`을 확인하면 목표가 바뀐 근거가 됩니다.
2. 09:01에 Deployment에는 준비된 Pod가 3개뿐입니다. ReplicaSet에는 Pod 생성 오류가 있고, 클러스터 감사 기록 및 Event에서 생성 요청이 리소스 할당량으로 거부된 것을 확인합니다. 승인 정책의 제약과 사용량을 조사해야 합니다. HPA의 상한을 올려도 거부된 Pod가 생성되지는 않습니다.
3. 별도의 예에서 자동화 자격 증명으로 Deployment 자체에 쓰기가 성공한 뒤 목표 수가 다시 3개가 됐습니다. `spec.replicas`를 포함한 매니페스트 적용이나 수동 규모 변경이 자동 확장과 충돌할 수 있습니다. 변경 주체와 본문, 시각, 워크로드 식별자를 대조하세요. 마지막 HPA 스냅샷으로 다른 주체의 쓰기까지 설명할 수 없습니다.

## 수집·탐지·대응에 적용하기

승인된 클러스터 컨텍스트와 네임스페이스에 맞는 읽기 권한을 사용합니다. 아래 명령은 현재 객체와 최근 Event를 확인하는 예입니다. 과거 API 감사 기록은 별도 수집 대상입니다. 마지막에서 두 번째 명령에는 `deployments/scale`에 대한 별도의 `get` 권한도 필요합니다.

```bash
kubectl -n demo get hpa report-hpa -o yaml
kubectl -n demo describe hpa report-hpa
kubectl -n demo get deployment reports -o yaml
kubectl -n demo get --raw /apis/apps/v1/namespaces/demo/deployments/reports/scale
kubectl -n demo get events --sort-by=.metadata.creationTimestamp
```

1. **대상과 관측 시점을 맞춥니다.** 클러스터, 네임스페이스, 워크로드 이름과 UID, HPA의 `scaleTargetRef`, UTC 관측 시각을 남깁니다. Deployment에서 ReplicaSet으로, ReplicaSet에서 Pod로 소유 관계를 대조합니다. 롤아웃 중에는 이전과 새 ReplicaSet의 Pod가 공존할 수 있습니다. UID가 다른 객체를 이름만으로 합치거나 별도로 조회한 상태를 같은 순간의 스냅샷으로 취급하지 마세요.
2. **지표와 제어 루프 근거를 확인합니다.** 지표 유형, 목표, 마지막 값과 시각, 관련 리소스 요청량, HPA 상하한과 동작 정책, 상태 사유와 API 읽기 오류를 보존합니다. 리소스 지표라면 배포된 `metrics.k8s.io` API를 확인하고, 사용자 정의·외부 지표라면 해당 어댑터를 확인합니다. 정상 부하와 리소스 요청에 맞는 값인지 비교하세요. 지표나 목표가 바뀌면 결정에 영향을 줄 수 있지만 이상값 하나로 조작을 단정할 수 없습니다.
3. **두 API 경로에서 쓰기 주체를 확인합니다.** API 감사가 활성화돼 기록이 남았다면 `deployments/scale`과 `deployments`의 성공한 `update`·`patch` 요청을 모두 봅니다. `objectRef`, `user`, 가장 정보가 있다면 해당 항목, 감사 단계, `auditID`와 `responseStatus.code`를 대조합니다. `ResponseComplete`가 기록된 경우 요청을 받았다는 사실과 응답 완료를 구분하세요. `Metadata` 수준은 요청과 처리 결과를 보여 줄 수 있지만, 본문이 없으면 복제본 값을 알 수 없습니다. 요청 본문에는 적절한 `Request` 또는 `RequestResponse` 범위가 필요합니다. 승인된 객체 버전 이력과 배포 로그가 있으면 함께 대조합니다. 감사 로그의 신원은 컨트롤러나 배포 자동화에 부여된 자격 증명일 수 있습니다.
4. **목표 수 이후의 용량을 추적합니다.** 목표가 올랐다면 Deployment·ReplicaSet 조건과 Pod 생성, 스케줄러 판단, 이미지 가져오기, 준비 상태를 순서대로 확인합니다. Event는 만료되거나 묶여 기록될 수 있습니다. 이상이 확인되면 감사와 지표 근거를 보존하고 실패 지점에 따라 워크로드, 지표 또는 승인 정책 담당자와 조치합니다. [ResourceQuota]({{ '/ko/wiki/kubernetes-quota-evidence/' | relative_url }})와 [프로브 조사]({{ '/ko/wiki/kubernetes-probe-evidence/' | relative_url }})에서 자주 문제되는 두 경계를 더 자세히 다룹니다.

감사 정책과 단계, 인가와 최종 처리 결과의 차이는 [Kubernetes API 감사 로그]({{ '/ko/wiki/kubernetes-audit-evidence/' | relative_url }})에서 이어서 확인할 수 있습니다.

## 오프라인 증거 판독 실습

자가 소유 또는 명시적으로 승인된 환경에서 Python 3.9 이상을 사용합니다. [Python 실습 파일 다운로드]({{ '/assets/labs/kubernetes-hpa-scale-evidence.py' | relative_url }})로 저장한 폴더에서 실행하세요.

```bash
python3 kubernetes-hpa-scale-evidence.py
```

`PASS` 10줄과 `10 synthetic cases passed.`가 예상 결과입니다. 기본 계산과 상한, 누락 지표가 규모 조정 방향에 미치는 영향, 과거 또는 미보고 세대 번호, 충돌하는 쓰기, 목표와 가용 수의 차이를 확인합니다. 가상 관측과 단순화한 계산 모델을 사용하며, HPA 전체를 모사하거나 클러스터에 접속하거나 `kubectl`을 실행하지 않습니다. 실제 컨트롤러와 감사 동작은 공식 문서를 검토했습니다.

결과가 예상과 다르면 현재 수, 지표 단위와 목표가 양수인지 확인한 뒤 상태의 세대 번호, 출처, 시각을 확인하세요. 용량을 비교할 때는 목표 수와 가용 수를 같은 워크로드 스냅샷에서 확인해야 합니다. 감사 본문이 비어 있다고 복제본 수가 0인 것은 아닙니다.

## 확인 문제와 해설

1. **목표 복제본이 6개면 실제 가용 Pod가 6개라고 볼 수 있나요?** Pod 생성과 스케줄링, 시작, 가용 상태를 별도로 확인해야 합니다.
2. **읽은 지표는 축소를 권하고 나머지 지표 중 하나를 읽지 못했습니다. 더 낮은 수가 적용될까요?** Kubernetes 문서의 다중 지표 규칙에 따라 해당 축소는 생략됩니다.
3. **`deployments/scale` 요청이 성공하면 어떤 사람이 수를 바꿨는지 알 수 있나요?** 로그는 자격 증명과 기록된 가장 정보를 보여 줍니다. 컨트롤러, 서비스 계정, 배포 파이프라인이면 각각의 기록으로 연결해 사람의 관여를 확인합니다.
4. **HPA가 관측한 세대 번호가 현재보다 오래됐습니다. 무슨 뜻인가요?** 이전 사양에 대한 조정 결과입니다. 새 정책을 설명하려면 현 세대와 대조해야 합니다.

열 가지 검사를 재현하고 HPA 계산 결과, API 설정 변경, 실제 가용 용량의 근거를 구분한 타임라인을 작성할 수 있으면 학습을 마친 것입니다.

## 공식 참고자료

검토일은 2026-12-14입니다. `autoscaling/v2`와 현재 Kubernetes 업스트림의 HPA, Deployment, 감사 문서를 참고했습니다. 관리형 배포판의 설정과 감사 범위는 다를 수 있습니다.

- 제어 루프, 지표 처리, 제한, 매니페스트 적용 시 동작. [Kubernetes HPA 개념](https://kubernetes.io/docs/concepts/workloads/autoscaling/horizontal-pod-autoscale/)
- 상태 조건의 의미. [HPA 실습 문서](https://kubernetes.io/docs/tasks/run-application/horizontal-pod-autoscale-walkthrough/)
- Deployment와 준비 상태. [Kubernetes Deployment](https://kubernetes.io/docs/concepts/workloads/controllers/deployment/)
- 감사 단계와 수준. [Kubernetes API 감사](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)

## 복제본 수에서 새 버전 배포 조사로 이어가기

[Deployment 롤아웃 리비전과 요청을 처리한 Pod 확인하기]({{ '/ko/wiki/kubernetes-deployment-rollout-evidence/' | relative_url }}).
