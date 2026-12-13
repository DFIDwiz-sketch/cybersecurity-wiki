---
title: "Kubernetes Finalizer · 삭제가 끝났는지 증거로 확인하기"
description: "DELETE 응답, 객체 UID, finalizer, 컨트롤러 동작과 외부 인벤토리를 대조해 정리 결과를 확인합니다."
category: cloud
tags: [Kubernetes, Finalizers, Audit Logs, Cloud Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-02"
translation_url: /wiki/kubernetes-finalizer-deletion-evidence/
---

운영자가 객체를 삭제하고 성공 응답을 받았는데 몇 분 뒤에도 Kubernetes에 객체가 보입니다. 나중에는 객체가 사라졌지만 연결된 외부 할당은 남아 있습니다. 각 관측은 서로 다른 질문에 답합니다. API가 요청을 받았는지, 기존 객체가 API에서 사라졌는지, 컨트롤러가 맡은 리소스 정리까지 끝냈는지 따로 확인하세요. 감사 단계가 처음이라면 [Kubernetes API 감사 로그]({{ '/ko/wiki/kubernetes-audit-evidence/' | relative_url }})를 먼저 읽어 보세요.

## 1. 무엇이 삭제를 기다리게 하나요?

**Finalizer**는 `metadata.finalizers`에 들어가는 키입니다. API가 객체를 제거하기 전에 컨트롤러가 정리할 시간을 줍니다. 키에는 실행할 코드 대신 완료할 작업의 이름이 들어갑니다. API 서버는 `metadata.deletionTimestamp`로 삭제 요청 상태를 기록합니다. 담당 컨트롤러가 정리를 수행하고 자기 키를 지웁니다. 키가 여러 개 있어도 API가 그 처리 순서를 정하지 않습니다. 삭제가 시작되면 기존 키는 제거할 수 있지만 새 키를 추가할 수 없습니다. 정상 종료를 지원하는 리소스의 유예 시간처럼 다른 조건 때문에 계속 보일 수도 있습니다.

| 증거 | 무엇을 보여 주나요? | 무엇을 더 확인하나요? |
|---|---|---|
| `DELETE`의 202 Accepted 등 | Finalizer 처리 경로에서 삭제 요청이 접수됐습니다. | Dry run인지, 같은 객체가 삭제 대상으로 표시됐는지 확인하세요. |
| 객체 UID, 삭제 타임스탬프, finalizer | 같은 객체가 여전히 보이고 삭제 대상으로 표시됐으며 미처리 키가 있습니다. | 각 키를 맡은 컨트롤러와 실제 정리 시도를 확인하세요. |
| `ownerReferences`와 삭제 전파 정책 | Kubernetes의 종속 객체와 소유자 관계, 가비지 컬렉션의 삭제 방식입니다. | 종속 객체를 별도로 확인하세요. 소유 관계만으로 클라우드 리소스의 삭제까지 입증할 수 없습니다. |
| 객체 조회와 외부 인벤토리 | 기존 객체의 관측 여부와 특정 외부 리소스가 남아 있는지를 보여 줍니다. | 클러스터, 네임스페이스, 리소스 유형, UID, 외부 ID와 시각을 대조하세요. 403 응답으로는 객체 상태를 알 수 없습니다. |

전경 연쇄 삭제에서는 해당되는 종속 객체를 처리하는 동안 Kubernetes가 `foregroundDeletion` finalizer를 추가합니다. 배경 연쇄 삭제에서는 다른 삭제 조건을 만족한 소유자가 먼저 사라진 뒤 종속 객체를 정리할 수 있습니다. 사용자 정의 finalizer의 정리 대상은 클라우드 주소처럼 Kubernetes 밖에 있을 수도 있습니다. 키가 없어진 사실을 외부 API 작업의 증거로 사용하려면 독립된 확인이 필요합니다.

## 2. 정상적인 정리 한 건 따라가기

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/kubernetes-finalizer-deletion-evidence-ko.svg' | relative_url }}" width="360" height="328" alt="삭제 요청이 접수되면 기존 UID의 객체에 삭제 시각이 기록됩니다. 담당 컨트롤러가 정리 후 finalizer를 제거합니다. 기존 객체가 사라졌는지와 외부 리소스가 정리됐는지를 각각 확인합니다.">
  <figcaption>객체 하나와 외부 할당 하나의 가상 사례입니다. Kubernetes에서는 UID, 공급자 인벤토리에서는 외부 할당 ID로 추적합니다.</figcaption>
</figure>

가상 네임스페이스의 사용자 정의 `Allocation` 객체 `example`의 UID는 `uid-a`입니다. 컨트롤러는 외부 할당 `alloc-17`을 만들고 `lab.example/allocation-cleanup`이라는 finalizer를 등록했습니다. 실제 DELETE 요청은 202를 반환합니다. 직후 조회에서는 UID `uid-a`와 삭제 타임스탬프, finalizer가 그대로 보입니다. 컨트롤러는 이 상태를 감지하고 `alloc-17`을 반환합니다. 공급자 쪽 작업 결과를 확인한 뒤 자기 키를 제거합니다. 이후 GET은 404를 반환합니다. 별도로 승인된 공급자 인벤토리 조회에서도 `alloc-17`이 사라졌음을 확인합니다. 같은 이름 `example`이 다시 만들어지면 UID는 다릅니다. 나중에 보인 객체를 이전 요청에 연결하기 전에 처음 UID를 적어 두세요.

소유하거나 조사 승인을 받은 클러스터에서 아래 읽기 전용 예시로 세 필드를 확인할 수 있습니다. 승인된 컨텍스트와 네임스페이스, 실제 등록된 리소스에 맞춰 바꿔 쓰세요. 예시는 네임스페이스 범위의 `allocations.lab.example`이 등록돼 있고 조회 신원에 GET 권한이 있다고 가정합니다. 실패를 빈 상태로 기록하지 말고 응답이나 오류를 보존하세요.

```sh
kubectl --context lab -n sandbox get allocations.lab.example example \
  -o jsonpath='{.metadata.uid}{"\n"}{.metadata.deletionTimestamp}{"\n"}{.metadata.finalizers}{"\n"}'
```

삭제 표시가 있는 스냅샷과 최초 부재 관측을 비교하면 제거된 시점을 일정 구간으로 좁힐 수 있습니다. 정확한 제거 시간이 필요하면 승인된 watch 수집의 연속성과 재시작 처리를 확인하세요.

## 3. 블루팀 수집·탐지·대응

1. **요청과 대상을 남깁니다.** 감사 ID, 요청 신원, 시각과 경로, 동사, 리소스, 네임스페이스, 단계, 응답 코드를 보존하세요. 같은 요청의 감사 단계는 감사 ID로 연결하고 컨트롤러의 갱신이나 패치는 별도 요청으로 찾습니다. `ResponseComplete`는 응답 전송의 완료를 뜻합니다. 요청 본문이나 응답 객체는 감사 수준과 백엔드가 수집하도록 설정돼 있어야 볼 수 있습니다. Metadata 수준이면 시각과 요청자는 볼 수 있어도 패치 내용은 확인할 수 없습니다. 기록된 범위에서 서버 측 dry-run 표시를 확인하고 수집 본문의 접근을 제한하세요.
2. **같은 객체와 담당 컨트롤러를 추적합니다.** UID, 삭제 시각, finalizer와 관련 소유자 참조를 여러 시각에 읽기 전용으로 남깁니다. 컨트롤러 준비 상태, 로그, 신원과 권한, 재시도, 공급자 오류를 확인합니다. 컨트롤러의 조정 동작을 기존 UID 및 외부 작업·할당 ID에 연결하세요. 전경 삭제를 막는 종속 객체가 있으면 해당 네임스페이스와 리소스 유형에서 확인합니다. 로그가 없다면 보존 기간, 필터나 감사 전달 누락도 살펴보세요.
3. **지연과 오용 가능성을 구분합니다.** 컨트롤러 오류, 부족한 권한, 공급자 장애로 키가 남을 수 있습니다. 반대로 키는 사라졌는데 정리 근거가 없고 예상 밖의 신원이 변경을 요청했으며 외부 리소스도 남아 있다면 조사 우선순위를 높이세요. 먼저 승인된 변경과 컨트롤러 신원을 확인합니다. 지연된 객체만으로 누군가 작업을 방해했다고 확정할 수 없습니다. 탐지 임계값을 정할 때는 삭제 요청 후 경과 시간과 키·컨트롤러별 평소 처리 시간을 비교하세요.
4. **안전한 정리 경로를 복구하고 결과를 확인합니다.** 컨트롤러, 권한 또는 공급자 경로를 복구해 정상 조정이 다시 진행되게 합니다. 정리가 끝나기 전에 운영자가 키만 제거하면 데이터나 인프라가 남을 수 있습니다. 스냅샷과 감사 기록을 보존하고 예외 적용은 담당자와 조율하세요. 이전 UID와 공급자 리소스를 각각 확인합니다. 컨트롤러의 요청이 거절됐다면 [Kubernetes 어드미션 증거]({{ '/ko/wiki/kubernetes-admission-webhook-evidence/' | relative_url }})를 이어서 보세요.

## 4. 오프라인 실습 · 가상 삭제 스냅샷 아홉 건

승인된 Python 3 환경에서 <a href="{{ '/assets/labs/kubernetes-finalizer-deletion-evidence/deletion-snapshots.csv' | relative_url }}" download>deletion-snapshots.csv</a>를 받으세요. 각 행은 한 사례의 가상 삭제 응답, 나중 조회, 별도 외부 확인을 담습니다. 404 사례는 기존 UID를 기록했고 정확한 클러스터·네임스페이스·리소스·이름으로 승인된 조회를 했다고 가정합니다. `external`은 알려진 외부 ID 하나의 상태이며, `unknown`에는 인벤토리 미수집, 범위 미확인, 조회 권한 없음이 포함됩니다. 실패한 조회에서 시각 필드가 비어 있어도 삭제 표시가 없었다는 뜻은 아닙니다.

코드를 CSV 옆에 `review_deletion.py`로 저장한 뒤 `python3 review_deletion.py deletion-snapshots.csv`를 실행하세요.

```python
import csv
import sys


def classify(row):
    delete, read = int(row["delete_code"]), int(row["get_code"])
    finalizers = int(row["finalizer_count"])
    if finalizers < 0 or row["dry_run"] not in {"yes", "no"}:
        raise ValueError("invalid snapshot")
    if delete not in {200, 202}:
        return "inspect-delete-response"
    if row["dry_run"] == "yes":
        return "dry-run-no-persisted-change"
    if read not in {200, 404}:
        return "object-read-inconclusive"
    if read == 404:
        return {
            "unknown": "api-absent-cleanup-unverified",
            "absent": "api-absent-and-cleanup-confirmed",
            "present": "api-absent-external-resource-remains",
        }[row["external"]]
    if not row["old_uid"] or not row["observed_uid"]:
        return "object-identity-inconclusive"
    if row["old_uid"] != row["observed_uid"]:
        return "same-name-different-object"
    if not row["deletion_timestamp"]:
        return "check-request-and-timing"
    if finalizers:
        return "waiting-on-finalizers"
    return "deletion-marked-check-other-gates"


with open(sys.argv[1], newline="", encoding="utf-8") as file:
    results = [(row["case"], classify(row)) for row in csv.DictReader(file)]
for case, result in results:
    print(case, result)
```

| 사례 | 기대 라벨 | 다음 확인 |
|---|---|---|
| blocked | `waiting-on-finalizers` | 담당 컨트롤러와 종속 리소스를 확인합니다. |
| grace | `deletion-marked-check-other-gates` | 유예 시간이나 관측 시점을 확인합니다. 자료만으로 어느 조건인지 알 수 없습니다. |
| gone-unverified | `api-absent-cleanup-unverified` | 외부 인벤토리를 확인합니다. |
| gone-verified | `api-absent-and-cleanup-confirmed` | 두 관측과 확인한 외부 ID를 보존합니다. |
| recreated | `same-name-different-object` | 대체 객체와 별도로 이전 UID의 정리를 추적합니다. |
| read-denied | `object-read-inconclusive` | 승인된 조회를 확보합니다. |
| preview | `dry-run-no-persisted-change` | 저장 상태의 변경을 주장하려면 실제 요청을 찾습니다. |
| delete-denied | `inspect-delete-response` | API 오류와 관련 감사 단계를 확인합니다. |
| gone-residue | `api-absent-external-resource-remains` | 외부 ID를 재확인하고 담당자에게 전달합니다. |

재생성된 객체를 기존 객체로 분류했다면 finalizer를 보기 전에 UID를 비교했는지 확인하세요. 대조군으로 복사한 CSV 첫 데이터 행의 finalizer 건수를 `-1`로 바꿉니다. 라벨을 출력하기 전에 오류로 종료해야 합니다. 아홉 행과 대조군을 Python으로 실행했고, Kubernetes와 kubectl 동작은 공식 문서로 검토했습니다.

## 5. 확인 문제와 완료 기준

1. **DELETE가 202였습니다. 객체가 없어졌나요?** 요청이 접수됐다는 증거입니다. 승인된 후속 조회에서 기존 UID를 기준으로 객체 상태를 확인하세요.
2. **같은 이름인데 새 UID가 보입니다. 삭제가 취소됐나요?** UID가 다르면 별개의 객체입니다. 이전 UID와 그에 연결된 외부 리소스를 따로 조사하세요.
3. **객체 조회는 404이고 공급자 조회는 거부됐습니다. 정리가 끝났나요?** Kubernetes에서의 부재와 공급자 조회 권한은 별개의 관측입니다. 외부 정리는 확인하지 못한 상태입니다.

아홉 사례의 라벨과 잘못된 입력 오류를 재현하세요. API 접수, 객체 식별, 외부 정리를 각각 확인할 수 있는 증거를 하나씩 설명할 수 있으면 완료입니다.

## 공식 참고자료

2026년 12월 2일 검토한 Kubernetes 업스트림 문서입니다. 공급자별 제어 플레인 수집 범위와 컨트롤러 동작은 설치 버전에 맞게 확인하세요.

- Finalizer 처리, `deletionTimestamp`, 202와 서버 측 dry run. [Finalizers](https://kubernetes.io/docs/concepts/overview/working-with-objects/finalizers/), [Kubernetes API 개념](https://kubernetes.io/docs/reference/using-api/api-concepts/)
- 소유자 참조와 전경·배경 삭제 전파 및 종속 객체. [가비지 컬렉션](https://kubernetes.io/docs/concepts/architecture/garbage-collection/)
- 요청 단계, 감사 수준, 수집 요건. [Kubernetes 감사](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)
- 객체 UID와 읽기 전용 JSONPath 출력. [객체 이름과 ID](https://kubernetes.io/docs/concepts/overview/working-with-objects/names/), [kubectl JSONPath](https://kubernetes.io/docs/reference/kubectl/jsonpath/)

## 삭제된 소유자와 종속 객체의 UID 대조하기

[Kubernetes 소유자 참조와 연쇄 삭제]({{ '/ko/wiki/kubernetes-owner-reference-evidence/' | relative_url }})에서 같은 이름의 교체, 포그라운드 대기, 백그라운드 정리, 고아화를 증거로 구분합니다.
