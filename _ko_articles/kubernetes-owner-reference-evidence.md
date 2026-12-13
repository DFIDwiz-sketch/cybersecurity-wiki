---
title: "Kubernetes 소유자 참조 · 연쇄 삭제 조사하기"
description: "소유자 UID와 삭제 전파 정책, 종속 객체의 시점별 상태를 대조해 연쇄 삭제, 고아화, 교체, 관측 누락을 구분합니다."
category: cloud
tags: [Kubernetes, Cloud Security, Garbage Collection, Audit Logs, Blue Team, DFIR]
level: Beginner
updated: "2026-12-13"
translation_url: /wiki/kubernetes-owner-reference-evidence/
---

Deployment가 API에서 사라졌는데 ReplicaSet과 Pod는 여전히 보입니다. 이를 비정상 잔존이나 정리 실패로 판단하기 전에 종속 객체가 어느 Deployment UID를 가리켰는지, 어떤 삭제 정책을 요청했는지, 조사에 필요한 리소스 종류를 모두 볼 수 있었는지 확인하세요.

먼저 [Kubernetes API 감사 로그]({{ '/ko/wiki/kubernetes-audit-evidence/' | relative_url }})에서 요청을 확인하는 방법을 익히세요. 이 장에서는 Kubernetes 객체 사이의 소유 관계를 추적합니다. 정리가 멈췄거나 외부 자원이 남은 경우에는 [Kubernetes Finalizer]({{ '/ko/wiki/kubernetes-finalizer-deletion-evidence/' | relative_url }}) 장으로 이어집니다.

## 1. 참조는 종속 객체에서 읽습니다

**소유자 참조(owner reference)**는 종속 객체의 메타데이터에 들어 있습니다. 소유자의 API 버전, 종류, 이름, UID를 기록합니다. Kubernetes의 **UID**는 같은 클러스터에서 한 번 생성된 특정 객체를 식별합니다. Deployment를 같은 이름으로 다시 만들면 새 UID가 부여되고, 이전 ReplicaSet에는 여전히 원래 UID가 남을 수 있습니다.

**컨트롤러**는 객체가 원하는 상태에 가까워지게 조정합니다. **가비지 컬렉터**는 소유 관계를 확인해 정리 대상이 되는 Kubernetes 객체를 판단합니다. **레이블 선택자**는 관련 객체를 찾는 데 유용하며, 소유 관계는 `metadata.ownerReferences`에 명시됩니다. 일반적인 Deployment에서는 ReplicaSet이 Deployment를, Pod가 ReplicaSet을 참조합니다. 삭제의 영향을 받은 Pod를 찾으려면 두 참조를 모두 따라가고 각 객체의 UID를 남기세요. 종속 객체에 소유자가 여러 개일 수 있으므로 참조 목록 전체를 확인합니다.

<figure>
  <img src="{{ '/assets/diagrams/kubernetes-owner-reference-evidence-ko.svg' | relative_url }}" alt="Pod는 ReplicaSet UID를 참조합니다. ReplicaSet은 원래 Deployment UID d1을 가리킵니다. 이름이 같아도 새 UID d2를 가진 Deployment는 별도 객체입니다." width="640" height="402">
  <figcaption>화살표는 종속 객체에서 소유자 방향으로 읽습니다. 이름이 같아도 객체의 UID는 달라질 수 있습니다.</figcaption>
</figure>

| 증거 | 의미 | 다음 확인 |
| --- | --- | --- |
| `ownerReferences[].uid`, `name`, `kind`, `apiVersion` | 참조 대상인 소유자를 식별합니다. | 대상 종류의 범위를 파악하고 같은 클러스터에서 실제 객체 UID를 확인합니다. |
| `ownerReferences[].controller` | 참이면 이 참조가 관리 컨트롤러를 가리킵니다. | 다른 참조도 읽으세요. 이 값으로 지금 소유자 삭제가 막히는지를 판단할 수 없습니다. |
| `ownerReferences[].blockOwnerDeletion` | 종속 객체가 포그라운드 소유자 삭제를 지연시킬 수 있게 하는 값입니다. | 소유자가 포그라운드 삭제 중인지, 가비지 컬렉터가 해당 객체를 추적하는지 확인합니다. |
| `metadata.deletionTimestamp`와 `finalizers` | 관측한 객체의 삭제 시각과 남은 삭제 조건을 보여 줍니다. | 소유자와 종속 객체의 값을 각각 남기고, 남은 키를 처리할 컨트롤러를 확인합니다. |
| DELETE 감사 로그의 `requestObject.propagationPolicy` | 감사 정책과 기록 단계에서 본문을 보존했다면 요청한 전파 정책을 보여 줍니다. | `dryRun`과 응답, 이후 객체 상태를 확인합니다. 본문이 없으면 적용된 정책을 이 로그만으로 알 수 없습니다. |

네임스페이스에 속한 종속 객체는 클러스터 범위 소유자 또는 같은 네임스페이스 안의 소유자를 참조할 수 있습니다. 소유자 참조 자체에는 네임스페이스 필드가 없습니다. 네임스페이스 범위 종속 객체의 참조가 다른 네임스페이스에 있는 객체만 가리키면, 가비지 컬렉터는 그 소유자가 없는 것으로 취급합니다. 모든 소유자가 없다고 확인되면 그 종속 객체는 정리 대상이 될 수 있습니다. 클러스터 범위 종속 객체는 클러스터 범위의 소유자만 참조할 수 있습니다. v1.20부터 클러스터 범위 종속 객체가 네임스페이스 범위 종류를 참조하면 대상 확인이 불가능해 해당 종속 객체를 가비지 컬렉션으로 삭제할 수 없습니다. 가비지 컬렉터가 두 유형의 잘못된 참조를 감지하면 종속 객체에 `OwnerRefInvalidNamespace` 경고 Event를 기록할 수 있습니다. Event 수집 범위와 보존 기간에 따라 조회 결과가 달라집니다.

## 2. 소유자 삭제 정책 세 가지 비교하기

| 정책 | 예상 흐름 | 남는 확인 사항 |
| --- | --- | --- |
| `Foreground` | API가 소유자에 삭제 시각과 `foregroundDeletion` finalizer를 설정합니다. 가비지 컬렉터가 추적 중이며 `blockOwnerDeletion=true`로 참조하는 종속 객체가 소유자의 최종 제거를 지연시킬 수 있습니다. | 종류의 LIST·WATCH가 실패하는 등 컨트롤러 캐시에 종속 객체가 없으면 포그라운드 대기 대상에서 빠질 수 있습니다. |
| `Background` | 소유자가 사라진 뒤에도 가비지 컬렉터가 종속 객체를 정리 중일 수 있습니다. Finalizer와 유예 기간이 각 단계의 시점에 영향을 줍니다. | 소유자 조회가 404여도 현재 종속 객체 목록은 별도로 확인해야 합니다. |
| `Orphan` | 이 연쇄 삭제에서 종속 객체를 제거하지 않습니다. 고아화 처리로 삭제된 소유자에 대한 참조가 종속 객체에서 제거됩니다. | 독립 컨트롤러, 다른 소유자, 후속 작업이 남은 객체를 바꿀 수 있으므로 이후 상태와 감사 기록을 확인합니다. |

Kubernetes 개념 문서에서 설명하는 일반적인 기본값은 Background입니다. DELETE 옵션이 생략되면 기존 finalizer와 리소스별 기본 정책에 따라 API가 결정합니다. 메타데이터 수준의 감사 로그만 확보했다면 정책을 미확인으로 기록합니다.

### 정상 포그라운드 삭제 따라가기

이 예제의 이름과 UID는 모두 가상입니다. 14:00 UTC에 변경 담당자가 `payments` 네임스페이스의 Deployment `pay-api`(UID `d1`)에 실제 `Foreground` DELETE를 요청합니다. API가 이를 수락합니다. 권한 있는 조회에서 `d1`에 삭제 시각과 `foregroundDeletion` finalizer가 보입니다. ReplicaSet `r1`에는 `d1`에 대한 `blockOwnerDeletion=true` 참조가 있고, 그 아래의 Pod `p1`도 종료 중입니다.

14:02 UTC의 조사 스냅샷에서는 `r1`과 `p1`이 보이지 않습니다. 롤아웃 뒤 `pay-api`를 다시 조회하니 UID `d2`가 반환됩니다. 이전 객체 `d1`은 해당 이름에서 더 이상 보이지 않고, 확인한 인벤토리의 범위에서 기존 종속 객체도 14:02에 관측되지 않았다고 기록하세요. 교체된 `d2`에는 새 소유 관계가 생깁니다. DELETE 응답이나 교체 객체의 조회만으로 종속 객체 상태를 판단할 수 없으며, Kubernetes 객체 조회로 디스크나 로드 밸런서가 제거됐는지도 알 수 없습니다.

## 3. 블루팀 수집·탐지·대응

1. **요청과 응답을 확보합니다.** API 감사 저장소에서 같은 클러스터와 `auditID`의 이벤트를 묶습니다. 요청자와 대리 사용자 정보가 있으면 함께 남기고, User-Agent, 동작, 객체 참조, 시각, 단계, 응답 상태를 보존하세요. 범위를 좁힌 `Request` 또는 `RequestResponse` 정책으로 해당 단계의 본문을 기록했다면 DELETE의 `DeleteOptions`와 UID 사전 조건을 확인합니다. 필드를 검색하기 전에 원본 감사 저장소에 본문이 있는지 검증합니다. 민감한 자원의 본문을 광범위하게 수집하지 말고 조직의 가림 처리·보존 기준을 적용합니다.
2. **UID 기준으로 인벤토리를 만듭니다.** 승인된 클러스터와 네임스페이스에서 읽기 전용 GET 또는 LIST를 사용합니다. 관측 시각, API 리소스, 네임스페이스, UID, 모든 참조, 삭제 메타데이터를 남기고 참조 UID를 실제 객체와 대조하세요. 403이면 상태를 확인할 권한이 부족한 것입니다. 권한과 API 엔드포인트, 네임스페이스가 맞는 404는 그 시각에 해당 이름의 객체가 없다는 근거가 됩니다. 권한 공백, 알 수 없는 리소스 종류, API 탐색 또는 WATCH 실패를 기록합니다.
3. **정상 컨트롤러 흐름과 비교합니다.** 관련 종류의 LIST·WATCH가 정상인지 확인하고, 가능하면 제어 평면과 컨트롤러 로그를 검토합니다. 남아 있는 UID의 첫·마지막 관측을 예상 조정 시간과 비교합니다. 종속 객체의 finalizer와 남은 소유자도 확인하세요. 관리형 Kubernetes에서 제어 평면 상태 자료를 볼 수 없다면 그 범위를 남깁니다. 경고 Event가 보이면 이름이 비슷한 객체와 혼동하지 않도록 종속 객체 UID를 대조합니다.
4. **예상 밖 변경을 조사하고 증거를 보존합니다.** 승인되지 않은 소유자 참조 수정이나 예상 밖 Orphan 정책은 정리 결과를 바꿀 수 있습니다. 원래 UID와 종속 객체의 CREATE·PATCH·UPDATE·DELETE 감사를 찾고, 요청자와 네임스페이스를 변경 계획과 대조하세요. 변경 전후 메타데이터도 보존합니다. 객체가 남는 데에는 정상적인 백그라운드 처리, 긴 유예 기간, 유효한 다른 소유자, 관측 공백 같은 이유도 있습니다. 확인한 원인에 맞춰 컨트롤러나 정책을 복구하고 상태를 다시 검증하며, 외부 자원 정리는 별도로 기록하세요.

다음은 이미 권한이 있는 읽기 전용 조사 예시입니다. 먼저 현재 kubeconfig 컨텍스트를 확인한 뒤 대상 리소스와 네임스페이스에서 `get` 또는 `list` 권한을 확인하세요. Event는 대상 네임스페이스에서 확인하고 객체의 원본 상태와 대조합니다. 명령은 공식 문서를 검토한 예시이며 운영 클러스터에서 실행하지 않았습니다.

~~~sh
kubectl get deployment pay-api -n payments -o json
kubectl get replicasets,pods -n payments -o json
kubectl get events -n payments --field-selector=reason=OwnerRefInvalidNamespace
~~~

## 4. 오프라인 방어 검증 실습

[Python 실습 파일]({{ '/assets/downloads/kubernetes-owner-reference-lab.py' | relative_url }})을 내려받아 본인이 관리하는 실습 디렉터리에서 Python 3.10 이상으로 실행하세요. 표준 라이브러리로 가상 스냅샷 9개를 분류합니다. Kubernetes 클라이언트와 네트워크 연결이 필요하지 않습니다.

~~~sh
python3 kubernetes-owner-reference-lab.py
~~~

포그라운드 대기, 컨트롤러 관측 범위 부족, 백그라운드 정리 지연, 고아화, 같은 이름의 교체, 유효한 다른 소유자, 다른 네임스페이스에 대한 잘못된 참조, 확인할 수 없는 범위 방향, 불완전한 인벤토리를 확인합니다. 마지막 줄은 `9/9 cases passed`입니다. 실습에서는 각 사례에 참·거짓·미확인 관측값을 지정했습니다. 운영 조사에서는 여러 출처에서 대조해야 할 수 있습니다. 이 실습은 스냅샷이 뒷받침하는 판단을 분류하며 실제 가비지 컬렉터를 모사하지 않습니다.

파일이 열리지 않으면 파일명과 작업 디렉터리를 확인합니다. 가상 사례를 수정한 후 분류가 예상과 다르면 원래 UID와 현재 UID, 네임스페이스, 참조 대상 종류의 범위, 나머지 소유자, 관측 시각, 조회 범위를 출력해 보세요. Python 실습은 가상 자료로 실행했고, Kubernetes API 서버와 컨트롤러, 감사 수집 동작은 클러스터를 띄우지 않고 공식 문서로 검토했습니다.

## 5. 확인 문제와 완료 기준

1. **같은 이름의 Deployment가 보이면 이전 객체가 돌아온 건가요?** UID를 비교하세요. UID가 다르면 별도 객체입니다.
2. **종속 객체가 남으면 고아화가 확실한가요?** 요청 정책과 삭제 뒤 참조를 확인합니다. 백그라운드 처리 지연이나 다른 소유자, 관측 범위의 공백도 가능한 설명입니다.
3. **`blockOwnerDeletion=true`이면 언제나 소유자 삭제를 지연시키나요?** 포그라운드 삭제이고 가비지 컬렉터 캐시에 종속 객체가 있어야 합니다. 가능한 한 가까운 시각의 소유자와 종속 객체 상태를 확보하세요.
4. **소유자 조회 404로 조사를 끝내도 될까요?** 그 조회의 결과만 확인한 상태입니다. 종속 객체의 UID와 필요한 외부 자원을 각각 확인합니다.

사례 9개를 재현하고 원래 소유자 UID, 요청했거나 확인되지 않은 삭제 정책, 남아 있는 종속 객체 UID, 아직 확인할 항목 한 가지를 조사 기록으로 작성하면 이 장을 마친 것입니다. 삭제 시각이 남고 정리가 진행되지 않으면 [Finalizer 증거]({{ '/ko/wiki/kubernetes-finalizer-deletion-evidence/' | relative_url }})를 이어서 읽으세요.

## 공식 참고자료

검토일은 2026-12-13입니다. 검토 당시의 Kubernetes 업스트림 문서를 기준으로 설명했습니다. 클러스터 범위 종속 객체의 잘못된 참조와 관련 경고는 v1.20 이상을 대상으로 합니다. 공급자별 감사 로그 보존과 컨트롤러 관측 범위, 실제 API 동작은 클러스터에서 확인해야 합니다.

- 객체 식별자, 범위, 소유자 참조 필드. [Names and IDs](https://kubernetes.io/docs/concepts/overview/working-with-objects/names/) · [Owners and dependents](https://kubernetes.io/docs/concepts/overview/working-with-objects/owners-dependents/) · [OwnerReference API](https://kubernetes.io/docs/reference/kubernetes-api/definitions/owner-reference-v1-meta/)
- 연쇄 삭제, 컨트롤러 캐시, 삭제 옵션. [Garbage collection](https://kubernetes.io/docs/concepts/architecture/garbage-collection/) · [Cascading deletion](https://kubernetes.io/docs/tasks/administer-cluster/use-cascading-deletion/) · [DeleteOptions API](https://kubernetes.io/docs/reference/kubernetes-api/definitions/delete-options-v1-meta/)
- 감사 단계, 정책 수준과 본문 수집 범위. [Kubernetes auditing](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)
