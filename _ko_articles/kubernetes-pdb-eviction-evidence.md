---
title: "Kubernetes PodDisruptionBudget · 막힌 퇴거 요청 조사하기"
description: "Pod 퇴거 허용, 종료, 서비스 회복을 나누어 확인하고, 가상 증거로 예산에 따른 거부와 다른 HTTP 429 응답을 구분합니다."
category: cloud
tags: [Kubernetes, PodDisruptionBudget, Audit Logs, Availability, Blue Team, DFIR]
level: Beginner
updated: "2026-12-04"
translation_url: /wiki/kubernetes-pdb-eviction-evidence/
---

노드 업그레이드 중 첫 번째 Pod가 퇴거된 뒤 작업이 멈췄습니다. 두 번째 퇴거 요청에는 HTTP 429가 돌아왔습니다. 대체 Pod를 기다려야 할까요, API 과부하를 조사해야 할까요, 아니면 승인 목록에 없는 점검 작업을 멈춰야 할까요? 응답이 기록한 원인, 예산 컨트롤러가 어디까지 상태를 확인했는지, 서비스가 실제로 회복 중인지를 차례대로 살펴보세요.

## 1. 예산이 지키는 범위

**Pod**는 Kubernetes가 노드에 배치하고 실행하는 단위입니다. **복제본(replica)**은 같은 애플리케이션 워크로드의 인스턴스 하나입니다. **노드 드레인(drain)**은 업그레이드 같은 작업을 위해 노드에 새 Pod가 배치되지 않도록 하고, 대상 Pod를 규칙에 따라 비우는 절차입니다. 드레인이 **Eviction API**를 사용하면 API 서버는 정책이 허용하는 경우 Pod의 정상 종료를 시작합니다. 감사 이벤트에서는 보통 코어 API 그룹의 `pods/eviction` 하위 리소스에 대한 `create`로 보입니다. 요청 본문은 `policy/v1`의 Eviction 종류를 사용합니다.

**PodDisruptionBudget(PDB, Pod 중단 예산)**은 네임스페이스 단위의 정책입니다. 레이블 선택자로 같은 네임스페이스의 대상 Pod를 고릅니다. 우연히 같은 레이블을 쓰는 워크로드도 있으니 선택 결과와 소유자 참조를 같이 확인하세요. `minAvailable`은 계속 정상이어야 할 Pod 수를, `maxUnavailable`은 원하는 복제본 수에서 허용할 비가용 Pod 수를 지정합니다. 둘 중 하나를 쓰며, `maxUnavailable`을 쓸 때는 지원되는 컨트롤러와 선택자 구성이 필요합니다. 백분율은 올림합니다. 복제본이 하나라면 `maxUnavailable: "30%"`도 그 하나를 모두 잃는 중단을 허용할 수 있습니다. 먼저 애플리케이션이 필요한 처리 용량 또는 정족수를 확인한 뒤 예산을 설계하세요.

| 이벤트나 작업 | 예산이 적용되는 방식 | 조사할 증거 |
|---|---|---|
| 계획된 점검 중 API 퇴거 | API가 대상 Pod에 적용되는 예산을 검사합니다. | 퇴거 감사 결과와 원인, 선택된 Pod, 예산 상태 |
| Pod 또는 워크로드 직접 삭제 | 예산과 별도로 진행될 수 있는 경로입니다. | 삭제 감사 기록, 대상 UID와 소유자 참조, 변경 승인 |
| 컨트롤러의 롤링 업데이트 | 비가용 Pod는 예산 계산에 포함됩니다. 업데이트 자체는 워크로드의 배포 전략을 따릅니다. | 워크로드 리비전·전략, 소유 관계, 복제본 준비 상태 |
| 노드 장애 또는 자원 부족 | PDB로 예방할 수 없습니다. 이미 비가용인 Pod는 이후 퇴거 여유를 줄입니다. | 노드 상태, kubelet 또는 공급자 기록, 영향받은 UID와 준비 상태 |

## 2. 정상 점검 흐름 따라가기

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/kubernetes-pdb-eviction-evidence-ko.svg' | relative_url }}" width="336" height="316" alt="API 서버가 퇴거 요청을 받습니다. 예산 관련 429가 반환되면 응답 원인과 예산 상태를 확인합니다. 요청을 허용하면 기존 Pod UID와 대체 Pod의 준비 상태, 서비스 지표를 확인합니다.">
  <figcaption>API 응답, Pod의 생명주기, 서비스 회복을 각각 추적하세요.</figcaption>
</figure>

가상 사례입니다. `store` 네임스페이스에 있는 `checkout` Deployment에는 Ready 상태의 복제본이 세 개 있고 PDB의 `minAvailable`은 2입니다. 중단 컨트롤러가 선택된 Pod와 상태를 보고 `expectedPods: 3`, `currentHealthy: 3`, `desiredHealthy: 2`, `disruptionsAllowed: 1`을 기록합니다. 정상 Pod 하나에 대한 실제 퇴거 요청이 HTTP 200을 받으면 기존 Pod에 삭제 표시가 붙고 kubelet이 종료를 시작합니다. `status.disruptedPods`에 항목이 있으면 API에서 처리한 퇴거를 예산 컨트롤러가 아직 삭제 표시로 관측하지 못했을 수 있습니다. 이 항목의 키는 이름이므로 Pod UID는 별도로 대조하세요.

Ready 복제본이 둘뿐일 때 다른 정상 Pod를 퇴거하려 하면 거부될 수 있습니다. 대체 Pod가 Ready가 되고 컨트롤러가 예산을 갱신하면 다음 퇴거를 허용할 여유가 생길 수 있습니다. 이전 Pod와 대체 Pod의 이름이 같아도 UID는 구분하세요. 같은 시간대 EndpointSlice의 준비 상태와 서비스 성공률을 확인해 회복을 판단합니다. 첫 요청의 HTTP 200은 API의 결정을 보여 줍니다. Dry run이 성공해도 저장된 상태에는 변화가 없습니다. 어느 쪽의 성공 응답도 종료 완료, 대체 Pod 배치, 엔드포인트 반영, 서비스 회복까지 입증하지는 못합니다.

## 3. 429 응답과 상태의 최신성 읽기

- **API 응답부터 확인하세요.** 업스트림 Kubernetes v1.36.0에서는 구조화된 Status의 `details.causes[].reason`에 `DisruptionBudget`이 나타날 수 있습니다. 원인 메시지와 응답 시각도 보존합니다. 예산을 아직 계산 중인 경우와 계산 결과 정상 Pod가 부족한 경우 모두 이 원인이 나올 수 있습니다. API 요청 제한으로도 429가 나올 수 있습니다. 원인이 빠져 있으면 429의 출처를 미확정으로 두고 제어 영역이나 게이트웨이 지표를 확인하세요.
- **요청 당시 적용되던 예산을 찾으세요.** Pod의 네임스페이스와 레이블을 모든 후보 PDB의 선택자와 대조합니다. `disruptionsAllowed`을 읽기 전에 `status.observedGeneration`과 `metadata.generation`을 비교하고 `DisruptionAllowed` 조건과 수집 시각도 확인하세요. 두 세대 값이 같으면 컨트롤러가 해당 명세 세대를 관측한 것입니다. 스냅샷 뒤에 Pod 상태가 바뀔 수 있고, 동기화 실패 시 정상 Pod 수치도 신뢰하기 어렵습니다. 하나의 Pod에 여러 예산이 겹치면 HTTP 500이 발생할 수 있으므로 코드만 보고 단정하지 말고 실제 선택 결과를 확인하세요.
- **대상 Pod의 상태와 비정상 Pod 정책을 확인하세요.** `Running`이면서 `Ready=True`가 아닌 Pod의 처리에는 `unhealthyPodEvictionPolicy`가 적용됩니다. 기본값인 `IfHealthyBudget`에서는 애플리케이션이 정상 Pod 목표치를 충족하면 이 Pod를 퇴거할 수 있습니다. `AlwaysAllow`는 목표치가 채워지지 않았어도 이 비정상 실행 Pod의 퇴거를 허용합니다. 어떤 정책이 적절한지는 애플리케이션 담당자와 검토하세요. 한 시점의 `disruptionsAllowed: 0`만으로 모든 퇴거 판정을 예측할 수는 없습니다.
- **대체 Pod를 추적하세요.** 배치 실패, readiness probe 실패, 긴 종료 유예 시간, 노드 여유 용량 부족 때문에 예산이 회복되지 않을 수 있습니다. 스케줄러·kubelet의 자료를 이전·새 Pod UID와 워크로드 리비전에 연결하세요. [Pod 프로브 조사]({{ '/ko/wiki/kubernetes-probe-evidence/' | relative_url }})와 [EndpointSlice 라우팅 조사]({{ '/ko/wiki/kubernetes-endpointslice-routing-evidence/' | relative_url }})에서 관련 증거를 더 볼 수 있습니다.

과거 자료에서는 버전도 확인하세요. `policy/v1beta1` PDB는 v1.25부터 제공되지 않습니다. 빈 선택자 `{}`는 `policy/v1`에서 네임스페이스의 모든 Pod를 선택하지만 `v1beta1`에서는 하나도 선택하지 않았습니다. 선택자 필드 자체가 없는 경우에는 두 버전 모두 일치하는 Pod가 없습니다.

## 4. 증거 수집과 대응

1. 확보할 수 있다면 `ResponseComplete` 감사 원본을 보존하세요. 클러스터·네임스페이스, 감사 ID, 서버 시각, 호출자 및 대리 신원, 요청 URI, 동작, 리소스와 하위 리소스, 응답 코드와 구조화된 원인, dry run 단서를 기록합니다. 승인받은 감사 담당자는 코어 그룹의 `pods/eviction`이 `pods`와 별도로 수집되는지, 관련 예산과 워크로드 변경도 감사 정책에 포함되는지 확인해야 합니다. Metadata 레벨은 전체 응답 본문을 남기지 않습니다. 업스트림 감사 이벤트는 `responseStatus`에 구조화된 Status를 담을 수 있지만 관리형 내보내기에서 상세 정보가 빠질 수 있습니다. Dry run은 요청 본문에 표시될 수도 있으므로 이런 경우에는 승인된 클라이언트 또는 API 응답 자료를 확인하세요. [Kubernetes API 감사 로그]({{ '/ko/wiki/kubernetes-audit-evidence/' | relative_url }})에서 감사 단계를 복습할 수 있습니다.
2. 반복 거부를 클러스터, 네임스페이스, 워크로드, 점검 주체와 시간대로 묶으세요. 변경 티켓과 대조한 뒤 재시도 사이에 준비 상태가 회복됐는지 확인하세요. 예상 밖의 호출 주체나 직접 삭제를 발견하면 같은 시각의 예산 편집, 레이블 변경, 배포 갱신, 서비스 저하도 조사합니다. 정상 자격 증명도 서비스 가용성을 떨어뜨리는 데 오용될 수 있고, 잘못된 선택자는 악의가 없어도 다른 워크로드의 점검을 지연시킬 수 있습니다. 출발지 IP, User-Agent, 이례적인 시각, HTTP 코드 중 하나만으로 침해를 확정하지 마세요.
3. 복제본이 계속 줄거나 작업 출처가 불명확하면 워크로드·플랫폼 담당자와 조율해 작업을 일시 중지하세요. 정책을 변경하기 전에 감사 기록과 상태 스냅샷을 먼저 보존합니다. Ready Pod, 엔드포인트 상태, 서비스 지표로 회복을 확인하고, 승인된 점검 조건이 충족된 뒤 다시 진행합니다. 퇴거 생성, Pod 삭제, 예산 정책 변경 권한이 각각 누구에게 있는지도 검토하세요. 종료가 접수된 Pod가 계속 보이면 [Finalizer 조사]({{ '/ko/wiki/kubernetes-finalizer-deletion-evidence/' | relative_url }})에서 추가 확인 지점을 찾아보세요.

## 5. 승인된 오프라인 실습

[pdb-eviction-cases.json]({{ '/assets/labs/kubernetes-pdb-eviction-evidence/pdb-eviction-cases.json' | relative_url }})과 [review-pdb-evictions.py]({{ '/assets/labs/kubernetes-pdb-eviction-evidence/review-pdb-evictions.py' | relative_url }})를 같은 폴더에 내려받으세요. Python 3.9 이상이 필요합니다. JSON은 서로 독립된 **가상 감사 기록 발췌와 정규화한 상태 스냅샷**입니다. 예시에서 dry run은 URI의 쿼리 매개변수로 표시합니다. 운영 조사에서는 요청 본문과 승인된 클라이언트 기록도 같이 살펴보세요. 스크립트는 로컬 파일만 읽으며 클러스터에 연결하거나 Kubernetes 서버 동작을 모사하지 않습니다.

~~~sh
python3 review-pdb-evictions.py pdb-eviction-cases.json
~~~

실행하기 전에 각 사례의 API 결과, 예산 스냅샷으로 판단할 수 있는 범위, 별도 확인이 필요한 사실을 적어 보세요.

| 사례 | 기대 API 분류 | 증거로 말할 수 있는 범위 |
|---|---|---|
| A | `accepted` | 실제 퇴거 요청이 허용됐습니다. 기존 Pod 종료 중이며 대체 Pod가 준비되지 않아 회복은 확인되지 않았습니다. |
| B | `pdb-rejected` | 응답에 예산 거부 원인이 있습니다. 관측된 세대에서 예산 여유도 0입니다. |
| C | `429-unresolved` | 응답 상세가 없습니다. 요청 제한 지표나 보존된 API 응답을 찾아야 합니다. |
| D | `pdb-rejected` | 응답에 예산 거부 원인이 있습니다. 세대가 다르므로 스냅샷 수치를 현재 예산으로 해석할 수 없습니다. |
| E | `dry-run-accepted` | Dry run이 허용됐습니다. 이 요청으로 저장된 상태가 바뀌지는 않습니다. |
| F | `direct-delete` | 별도의 직접 삭제 경로입니다. 워크로드 상태와 인가 자료를 확인하세요. |
| G | `api-error` | 500만으로 선택자 중복을 확정할 수 없습니다. 정책과 응답 상세를 확보하세요. |
| H | `outcome-unobserved` | RequestReceived는 결과를 보여 주지 않습니다. 완료 단계나 다른 출처를 찾아야 합니다. |

제공된 자료는 Python 3.12으로 실행 검증했습니다. 출력에 서로 다른 사례 ID 8개와 표의 분류가 나오는지 확인하세요. 입력 파일을 찾지 못하면 두 파일이 같은 폴더에 있는지와 이름이 맞는지 확인하세요. JSON 대신 HTML을 저장했다면 다시 내려받고 파일이 `[`로 시작하는지 확인하세요. 실제 클러스터, 관리형 감사 수집, 워크로드 회복은 실행 검증 범위에 포함하지 않았습니다.

## 6. 확인 문제와 해설

1. **몇 분 간격으로 발생한 429 두 건의 원인은 같을까요?** 각 요청의 구조화된 응답과 시각을 확인해야 합니다. 코드가 같아도 다른 원인이 있을 수 있습니다.
2. **PDB에 현재 정상 Pod 2개, 목표 2개, 퇴거 여유 1개로 표시되지만 관측 세대가 객체 세대보다 뒤처집니다. 여유 1개를 믿어도 될까요?** 같은 세대로 갱신된 스냅샷을 확보하고, 당시 요청의 실제 결과는 별도로 확인하세요.
3. **허용된 실제 퇴거의 대상 Pod가 종료 중입니다. 서비스가 기존 용량을 회복했을까요?** 대체 Pod UID와 Ready 조건, EndpointSlice, 서비스 성공률이나 지연을 확인해야 합니다. 종료 중이라는 상태만으로는 회복을 알 수 없습니다.

**완료 기준.** 8개 사례를 분류하고 C와 H에 추가로 필요한 증거를 말할 수 있어야 합니다. D는 확인된 API 결과와 예산 스냅샷을 갱신해야 하는 이유를 두 문장으로 인계해 보세요.

## 공식 참고자료

2026-12-04 검토. 업스트림 `policy/v1`을 기준으로 설명했으며, 구조화된 Status 원인과 감사 직렬화는 Kubernetes v1.36.0 구현을 확인했습니다. 운영 조사에서는 클러스터 버전과 공급자의 동작을 확인하세요.

- [Kubernetes API 기반 퇴거](https://kubernetes.io/docs/concepts/scheduling-eviction/api-eviction/) · 퇴거 응답 코드와 종료 순서.
- [Kubernetes 중단](https://kubernetes.io/docs/concepts/workloads/pods/disruptions/) 및 [PDB 설정](https://kubernetes.io/docs/tasks/run-application/configure-pdb/) · 적용 범위, 선택자, 백분율 올림과 비정상 Pod 정책.
- [PDB v1 API 명세](https://kubernetes.io/docs/reference/kubernetes-api/policy/pod-disruption-budget-v1/) 및 [v1.25 마이그레이션 안내](https://kubernetes.io/docs/reference/using-api/deprecation-guide/#poddisruptionbudget-v125) · 상태 필드와 과거 선택자 동작.
- [v1.36.0 퇴거 구현](https://github.com/kubernetes/kubernetes/blob/v1.36.0/pkg/registry/core/pod/storage/eviction.go#L413-L456), [v1.36.0 감사 구현](https://github.com/kubernetes/kubernetes/blob/v1.36.0/staging/src/k8s.io/apiserver/pkg/audit/request.go), [Kubernetes 감사](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/) · 응답 필드와 수집 조건.

## 무엇이 종료됐는지 확인하기

[Kubernetes 컨테이너 종료 조사]({{ '/ko/wiki/kubernetes-container-termination-evidence/' | relative_url }})에서 이어서 확인하세요. 컨테이너 종료와 노드 자원 압박에 따른 퇴거를 구분하고 새 Pod UID가 생겼는지 확인합니다.
