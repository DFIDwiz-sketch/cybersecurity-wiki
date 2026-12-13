---
title: "Kubernetes 컨테이너 종료 조사 · 종료 코드 137 읽기"
description: "Pod UID, 이전 컨테이너 상태와 노드 증거를 대조해 재시작, 메모리 부족 종료, 퇴거를 구분합니다."
category: cloud
tags: [Kubernetes, Cloud Security, Linux, Blue Team, DFIR]
level: Beginner
updated: "2026-12-13"
translation_url: /wiki/kubernetes-container-termination-evidence/
---

결제 워크로드에서 종료 코드 `137`이 보입니다. 복제본 하나는 다시 정상이고, 다른 하나는 사라졌습니다. 메모리 제한을 높이거나 침해사고로 분류하기 전에 프로세스 하나가 끝났는지, 컨테이너가 다시 실행됐는지, Pod 전체가 교체됐는지부터 확인하세요. 그다음 각 상황에 맞는 증거를 모아 원인을 좁힙니다.

## 1. 종료 코드보다 식별자를 먼저 확인하기

**Pod**는 Kubernetes가 노드 하나에 배치하는 단위입니다. 한 Pod에는 여러 **컨테이너**가 들어갈 수 있습니다. 노드 에이전트인 **kubelet**이 컨테이너를 시작하거나 중지하도록 **컨테이너 런타임**에 요청합니다. 기존 Pod 안에서 컨테이너가 다시 시작될 때도 실행 인스턴스의 ID는 바뀝니다. 워크로드 컨트롤러가 Pod 자체를 교체하면 이름을 다시 사용해도 새 객체에는 다른 **UID**가 부여됩니다.

**종료 코드**는 실행 종료 결과를 나타내는 숫자입니다. **시그널**은 운영체제나 다른 프로세스가 프로세스에 보내는 알림입니다. 정상 종료 절차에서는 보통 런타임이 `SIGTERM` 같은 종료 시그널을 보내 애플리케이션이 하던 작업을 마치고 정리할 시간을 줍니다. Pod의 정상 종료 유예 시간이 지나면 런타임은 남은 프로세스에 `SIGKILL`을 보낼 수 있습니다. Bash의 종료 상태 표기에서는 시그널 9로 끝난 경우 128 + 9, 즉 137이 됩니다. 프로그램이 명시적으로 137을 반환할 수도 있으므로 런타임이나 수집기가 무엇을 기록했는지부터 확인하세요.

<figure>
  <img src="{{ '/assets/diagrams/kubernetes-container-termination-ko.svg' | relative_url }}" alt="Pod UID를 먼저 비교합니다. UID가 같고 컨테이너 ID가 바뀌면 새 실행 인스턴스이며, UID가 다르면 다른 Pod입니다. 원인은 런타임, kubelet, 커널 또는 감사 기록으로 확인합니다." width="620" height="320">
  <figcaption>Pod 식별자로 변화의 범위를 확인하고, 종료 시점 전후의 기록으로 원인을 좁힙니다.</figcaption>
</figure>

| 관측 | 무엇을 알 수 있나요? | 무엇을 더 확인하나요? |
| --- | --- | --- |
| 같은 Pod UID와 컨테이너 이름, 다른 컨테이너 ID | 한 Pod 안에서 컨테이너가 새 인스턴스로 실행됐습니다. | 종료 시각, 새 시작 시각, 재시작 정책을 대조합니다. |
| 다른 Pod UID | 다른 Pod 객체가 관측됐습니다. | 소유자 참조, 컨트롤러 리비전과 이전 UID의 기록을 찾아봅니다. |
| `state.terminated` 또는 `lastState.terminated` | 각각 현재 종료 상태에 있는 인스턴스와 이전 인스턴스의 종료 세부 정보입니다. | `containerID`, `reason`, `exitCode`, 선택 필드인 `signal`, `startedAt`, `finishedAt`을 확인합니다. |
| Pod 단계는 `Running`, 컨테이너는 `CrashLoopBackOff` | Pod가 실행 단계인 동안 개별 컨테이너는 재시작 시도 사이에 대기할 수 있습니다. | 이전 종료 상태와 로그를 확인합니다. 백오프는 재시도 지연을 나타냅니다. |
| `restartCount` 증가 | kubelet이 해당 컨테이너의 재시작을 집계했습니다. | 같은 UID와 컨테이너 이름의 표본을 비교합니다. 일부 노드 재시작 등으로 상태가 유실되면 값이 초기화될 수 있습니다. |

일반 애플리케이션 컨테이너는 `status.containerStatuses`에서 찾습니다. 이름이 없다면 `initContainerStatuses`(재시작 가능한 init 컨테이너로 선언하는 네이티브 사이드카 포함)와 `ephemeralContainerStatuses`를 확인하세요. 아래는 Deployment의 일반 Linux 애플리케이션 컨테이너를 기준으로 설명합니다. 컨테이너별 재시작 규칙과 사용 가능 여부는 버전과 설정에 따라 달라집니다.

## 2. 정상적인 재시작과 Pod 교체 따라가기

아래는 **가상** UTC 기록입니다. 표의 ID는 줄여 썼고 실제 조사에서는 전체 값을 보존합니다.

| 시각 | 기록 | 해석 |
| --- | --- | --- |
| 02:14:04 | UID `u-a`의 `checkout` 인스턴스 `c-1`이 코드 1로 끝났고, 설정을 읽는 중 발생한 오류를 남겼습니다. | 해당 인스턴스의 애플리케이션 오류를 뒷받침합니다. |
| 02:14:17 | 같은 UID에서 `c-2`가 실행 중이고 `lastState.terminated.containerID=c-1`이 보입니다. | kubelet이 같은 Pod에서 인스턴스를 새로 시작했습니다. 정책이 `Always`라면 코드 0으로 끝나도 다시 시작할 수 있습니다. |
| 03:01:00 | 승인된 롤아웃의 감사 기록에 Deployment 변경이 남고 이전 Pod에 삭제 타임스탬프가 붙었습니다. 애플리케이션은 정상 종료 절차를 마쳤다고 기록했습니다. | 의도한 변경과 일치하는 정황입니다. API 요청과 종료는 각각의 기록으로 확인합니다. |
| 03:01:24 | 같은 Deployment 계열에 새 UID `u-b`가 생겼습니다. 백엔드는 정상이고 요청 오류율도 정상입니다. | 컨트롤러가 새 Pod를 만들었습니다. 서비스 상태는 트래픽 데이터로 뒷받침합니다. |

## 3. 메모리 부족, 프로브, 승인되지 않은 변경 구분하기

| 가설 | 가설을 뒷받침하는 증거 | 추가로 확인할 점 |
| --- | --- | --- |
| 커널의 메모리 부족(OOM) 종료 | 런타임이 `OOMKilled`를 보고합니다. 같은 시각 커널 기록에서 종료된 프로세스와 cgroup을 찾거나 정확히 범위를 잡은 cgroup v2에서 `oom_kill` 증가를 확인합니다. | 컨테이너나 상위 그룹의 제한, 노드 전체 메모리 부족은 각각 제약이 다릅니다. 카운터만으로 어느 프로세스가 종료됐는지 식별할 수 없습니다. |
| 노드 자원 압박으로 인한 kubelet 퇴거 | 이전 Pod가 `Failed`가 되고 Pod 상태 메시지와 kubelet 이벤트에서 메모리나 디스크 같은 퇴거 신호를 확인합니다. 당시 노드 조건과 자원 지표를 대조합니다. | 교체 Pod에는 새 UID가 부여될 수 있습니다. 새 Pod가 정상이어도 이전 퇴거의 원인은 따로 확인해야 합니다. |
| 프로브에 따른 재시작 또는 유예 시간 이후 종료 | 같은 인스턴스에 startup 또는 liveness 실패와 중지 기록이 이어집니다. 혹은 런타임이 중지 요청을 받고 나중에 강제 종료한 기록이 남습니다. | readiness 실패는 트래픽 수신 가능 여부와 관련됩니다. 그 실패만으로 재시작하지 않습니다. 프로브 실패 자체의 원인은 애플리케이션 로그에서 확인합니다. |
| 승인되지 않은 변경 | 실패 무렵 감사 로그에 예상 밖의 호출자나 설정 변경이 보입니다. 저장된 명세의 리비전, 롤아웃과 노드 증거를 대조하면 영향 받은 인스턴스를 찾을 수 있습니다. | 서비스 계정은 자격 증명이나 워크로드의 주체를 보여 줍니다. 누가 사용했는지는 추가 증거가 필요합니다. |

cgroup v2를 사용하는 Linux 노드에서 **cgroup**은 프로세스의 자원을 관리하는 커널 그룹입니다. `memory.events`는 보통 하위 그룹 이벤트도 포함합니다. `memory.events.local`은 해당 그룹의 이벤트만 집계합니다. `oom_kill`은 여러 종류의 OOM 종료를 집계할 수 있으므로 커널의 종료 기록, 당시의 그룹 경로와 제한을 확인하세요. 같은 cgroup이 살아 있는 동안의 카운터 증가량을 비교합니다. 컨테이너가 제거되면 경로나 카운터가 사라지거나 초기화될 수 있고, 메모리 수집 주기가 길면 짧은 사용량 급증을 놓칠 수 있습니다. 같은 시각의 `MemoryPressure`는 노드 단위로 조사할 근거이며 종료 주체는 별도로 찾아야 합니다.

권한을 가진 주체가 승인 없이 메모리 제한이나 프로브 설정을 바꾸면 일반 설정 오류와 비슷한 장애가 날 수 있습니다. 명세에서 실제로 바뀐 값과 감사 단계, 승인 기록을 비교한 뒤 새 명세가 해당 Pod에 적용된 경로를 확인하세요. kubelet은 Eviction API 요청 없이도 노드 자원 압박에 대응해 퇴거시킬 수 있습니다. 승인된 드레인이나 거절된 자발적 퇴거는 [PodDisruptionBudget 조사]({{ '/ko/wiki/kubernetes-pdb-eviction-evidence/' | relative_url }})에서 이어서 확인하세요.

## 4. 블루팀의 수집·탐지·대응

이전 Pod 객체와 로그를 먼저 확보합니다. 노드는 보통 이전 컨테이너 인스턴스 한 개의 로그를 유지합니다. 로그 회전, 추가 재시작, 퇴거 또는 Pod 삭제로 증거가 사라질 수 있습니다. 승인된 클러스터와 네임스페이스에서 `pods`, `pods/log`에 `get` 권한이 있는 읽기 전용 자격을 사용하세요. 예시 이름은 조사 범위의 컨텍스트와 실제 객체 이름으로 바꿉니다. 아래 수집 명령은 공식 문서를 검토한 예시입니다.

```sh
kubectl --context training -n shop get pod checkout-abc -o json
kubectl --context training -n shop logs checkout-abc \
  -c checkout --previous --timestamps
kubectl --context training -n shop describe pod checkout-abc
```

`describe`에서 이벤트까지 보려면 Events 목록 조회 권한도 필요합니다. 같은 이름을 재사용할 수 있다면 수집 후 UID를 다시 확인하세요. API 감사 정책과 보존 설정이 있어야 관련 감사 로그를 볼 수 있습니다. 커널과 런타임 증거에는 노드 접근 권한이나 해당 기록을 받는 수집기가 필요합니다. 관리형 서비스는 일부만 제공할 수 있습니다. UTC 관측 구간, 클러스터, 네임스페이스, Pod UID, 컨테이너 이름, 이전·현재 런타임 ID, 노드, 소유 워크로드와 리비전을 기록하고 시간 오차와 수집 공백을 표시하세요. 원본은 조사 공간에 보관하고 공유본에서 민감한 내용을 가립니다.

첫 탐지는 **클러스터 + Pod UID + 컨테이너 이름** 단위로 상태 표본을 묶는 것부터 시작합니다. 새로 관측된 종료 인스턴스나 재시작 횟수 증가를 찾고, 종료 인스턴스 ID와 종료 시각으로 중복을 제거합니다. 런타임 보고 OOM, 프로브에 따른 종료, 원인 미확인처럼 관측된 근거에 따라 표시하세요. **같은 노드에서 여러 이전 UID가 퇴거**한 경우는 별도로 집계해 해당 시간의 노드 자원 압박과 kubelet 기록을 대조합니다. 시각, 네임스페이스, 워크로드 리비전으로 감사 기록을 연결하고 승인된 롤아웃 여부를 남깁니다. 서비스 영향은 준비 상태와 실제 오류율 또는 트래픽을 함께 확인하세요.

메모리 제한에 따른 종료로 확인되면 자원을 조정하기 전에 담당자와 사용량 특성, 릴리스 및 설정 변경을 살펴봅니다. 노드 자원 압박에 따른 퇴거라면 부족했던 자원과 같은 노드의 다른 영향 범위를 찾습니다. 예상 밖의 명세 변경은 감사 기록과 버전이 남아 있는 설정을 보존하고, 자격 증명 사용을 조사한 뒤 변경 절차에 따라 승인된 설정을 복원합니다. 필요한 기록을 확보하지 못하면 `원인 미확인`으로 남깁니다.

## 5. 승인된 오프라인 실습

소유하거나 사용을 승인받은 Linux 환경에서 Python 3으로 <a href="{{ '/assets/labs/kubernetes-termination-lab.py' | relative_url }}" download>Python 실습 파일</a>을 실행합니다. 실습이 직접 만든 짧은 수명의 자식 프로세스 세 개를 사용하며 시그널도 그중 하나에만 보냅니다. 클러스터나 네트워크를 사용하지 않고 메모리 압박도 발생시키지 않습니다.

```sh
python3 kubernetes-termination-lab.py
```

Linux/Python 3.12에서 실행한 결과 정상 종료는 `0`, 명시적 종료는 `137`, 시그널 9로 끝난 자식은 `-9`였습니다. 실습 파일은 Bash 방식으로 `-9`를 표현한 값 `137`을 계산하고 마지막에 `PASS`를 표시합니다. Python이 직접 읽은 종료 결과는 실제 관측이며 Bash 방식의 값은 계산 결과입니다. 실패하면 플랫폼과 Python 버전을 확인하고, 출력에 나온 종료 값이나 시간 초과 원인을 먼저 살펴보세요. 본문의 Kubernetes, 런타임, cgroup 시나리오는 문서로 검토했습니다.

이제 **가상** 기록 세 건을 분류해 보세요. (A) UID는 같고 인스턴스가 바뀌었으며, 런타임의 `OOMKilled`와 커널이 기록한 종료 대상의 cgroup이 일치합니다. (B) 이전 Pod가 `Failed`이고 kubelet이 디스크 임계값에 따른 퇴거를 기록했으며 교체 Pod의 UID가 다릅니다. (C) `exitCode=137`만 보존되어 있습니다. 각 사례에서 이어서 요청할 증거를 하나씩 적으세요.

## 6. 확인 문제와 완료 기준

- **A, B, C의 차이는 무엇인가요?** A는 OOM 종료 이후 같은 Pod에서 컨테이너를 다시 시작한 경우를 뒷받침합니다. 어떤 제한이 발동했는지 확인합니다. B는 노드 자원 압박에 따른 퇴거 후 Pod가 교체된 사례로, 디스크와 inode 지표 및 다른 워크로드의 영향을 확인합니다. C는 원인 미확인으로 두고 이전 UID와 종료 인스턴스 ID, 런타임 또는 kubelet 기록을 요청합니다.
- **왜 `kubectl logs --previous`가 비어 있을 수 있나요?** 로그가 회전되거나, 이전 Pod가 삭제됐거나, 추가 재시작으로 해당 로그가 교체됐을 수 있습니다. 조회 권한과 컨테이너 이름도 확인하세요. 중앙 로그의 보존 범위를 살펴보고 원래 UID를 기준으로 찾아봅니다.
- **서비스가 회복됐는지는 어떻게 판단하나요?** 새 시작 기록은 프로세스가 실행됐음을 보여 줍니다. 영향 구간의 준비 상태와 서비스 지표를 함께 봐야 실제 요청이 회복됐다고 판단할 수 있습니다.

이전 인스턴스를 올바른 Pod UID에 연결하고, 숫자 137이 나타나는 두 경로를 설명하고, 교차 증거로 원인을 판단하거나 미확인 상태로 남길 수 있으면 완료입니다.

## 공식 참고자료

검토일은 2026-12-13입니다. Kubernetes는 이 시점에 공개된 업스트림 v1.37 문서를 기준으로 검토했습니다. 실제 적용 시 클러스터 버전, 런타임과 공급자가 제공하는 로그를 확인하세요.

- Kubernetes 업스트림 [Pod 수명 주기](https://kubernetes.io/docs/concepts/workloads/pods/pod-lifecycle/) 및 [v1.37 API의 컨테이너 종료 상태](https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.37/#containerstateterminated-v1-core).
- Kubernetes 업스트림 [노드 자원 압박에 따른 퇴거](https://kubernetes.io/docs/concepts/scheduling-eviction/node-pressure-eviction/), [로그 수집 구조](https://kubernetes.io/docs/concepts/cluster-administration/logging/), [kubectl logs](https://kubernetes.io/docs/reference/kubectl/generated/kubectl_logs/).
- Linux 커널 문서 [cgroup v2 메모리 컨트롤러](https://docs.kernel.org/admin-guide/cgroup-v2.html#memory). cgroup v2가 적용되는 범위를 설명합니다.
- Python 3.12 [subprocess 종료 결과](https://docs.python.org/3.12/library/subprocess.html#subprocess.CompletedProcess.returncode)와 GNU Bash [참조 매뉴얼 §3.7.5](https://www.gnu.org/software/bash/manual/bash.pdf). 각각의 종료 상태 표기 방법을 설명합니다.

## 이어서 읽기

- [Kubernetes 프로브 조사]({{ '/ko/wiki/kubernetes-probe-evidence/' | relative_url }})에서 프로브 판단과 트래픽 변화를 따라갑니다.
- [Kubernetes API 감사 로그]({{ '/ko/wiki/kubernetes-audit-evidence/' | relative_url }})에서 설정 변경을 요청한 주체를 찾는 법을 알아봅니다.
