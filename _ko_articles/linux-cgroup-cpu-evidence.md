---
title: "Linux cgroup v2 CPU 조사 · 할당량 제한과 CPU 대기 구분"
description: "cgroup 계층의 CPU 할당량·제한 카운터·PSI를 함께 읽고 가상 사례 8건을 재현합니다."
category: blue-team
tags: [Linux, cgroup, CPU, PSI, Blue Team, DFIR]
level: Beginner
updated: "2026-12-08"
translation_url: /wiki/linux-cgroup-cpu-evidence/
---

**학습 경로** · [Linux 프로세스 증거]({{ '/ko/wiki/linux-process-evidence/' | relative_url }}) → CPU 할당량과 대기 → [cgroup 메모리 증거]({{ '/ko/wiki/linux-cgroup-memory-evidence/' | relative_url }}).

서비스 응답이 느려졌지만 호스트 전체의 CPU에는 여유가 있어 보입니다. 다른 코어가 쉬고 있어도 컨테이너는 자신에게 배정된 CPU 시간을 다 쓸 수 있습니다. 관측한 할당량에 닿지 않고도 CPU 차례를 기다릴 수 있습니다. 각 수치가 어느 그룹, 계층, 시간 구간을 설명하는지 먼저 확인하세요.

## 제어 값과 카운터 읽기

**cgroup**은 프로세스를 묶어 자원을 제어하고 사용량을 기록하는 기능입니다. **cgroup v2**에서 서비스나 컨테이너처럼 계층 끝에 있는 하위 그룹은 상위 그룹에 속합니다. CPU 컨트롤러의 **할당량(quota)**은 주기마다 쓸 수 있는 CPU 시간입니다. `cpu.max = 50000 100000`이면 100,000마이크로초 주기마다 50,000마이크로초의 로컬 예산으로, 평균적으로 논리 CPU 한 개의 절반에 해당합니다. 이 설정이 CPU 시간을 보장하거나 물리 코어의 절반에 작업을 고정하는 것은 아닙니다. 여러 스레드가 병렬로 예산을 사용할 수 있습니다. 사용 가능한 예산을 소진하면 다시 시간이 배정될 때까지 해당 작업의 실행이 제한됩니다. 이를 **스로틀링(throttling)**이라고 합니다. 상위 그룹의 예산도 하위 작업에 영향을 줄 수 있습니다.

| 증거 | 알려 주는 것 | 추가 확인 |
|---|---|---|
| `cpu.max` | 현재 그룹의 CPU 시간과 주기. `max`는 이 단계에서 할당량 제한이 없음을 뜻합니다. | 상위 그룹과 지원되는 경우 `cpu.max.burst`를 확인합니다. 제한 수치만으로 소진 여부는 알 수 없습니다. |
| `cpu.weight` | 경쟁하는 그룹 사이의 상대적인 스케줄링 가중치 | 가중치와 허용 CPU 범위는 할당량과 역할이 다릅니다. 실제 적용된 CPU 집합을 확인합니다. |
| `cpu.stat: usage_usec` | 하위 그룹을 포함해 사용한 CPU 시간 | 구간 증가량을 경과 마이크로초로 나누면 평균 논리 CPU 사용량이 됩니다. 대기 시간을 뜻하지 않습니다. |
| `cpu.stat: nr_periods, nr_throttled, throttled_usec` | 컨트롤러가 활성화됐을 때 공정 스케줄러 계열의 대역폭 통계 | 업스트림 v2 문서는 해당 그룹 자체 제한에 대한 통계로 설명합니다. 상위 계층과 배포된 커널에서 제공하는 별도 로컬 통계도 확인합니다. |
| `cpu.pressure` | PSI(Pressure Stall Information). `some`은 적어도 한 작업이 CPU를 기다린 시간입니다. | 대기 원인은 별개입니다. 같은 구간과 관측 범위를 비교하세요. 호환성 때문에 시스템 수준 CPU `full`은 0으로 보고되므로 시스템과 비교할 때는 `some`을 확인합니다. |

커널 구성과 버전에 따라 제공되는 필드는 다릅니다. 제한 필드가 없어도 `usage_usec`는 있을 수 있습니다. PSI의 `avg10`, `avg60`, `avg300`은 최근 구간의 백분율 추세입니다. 정확히 정한 구간을 보려면 같은 `some total` 카운터의 마이크로초 증가량과 경과 시간을 비교합니다. `throttled_usec`는 스케줄러 집계값입니다. 이를 사용자 요청의 지연이나 PSI 백분율로 곧바로 해석하지 않습니다.

<figure>
  <img src="{{ '/assets/diagrams/linux-cgroup-cpu-ko.svg' | relative_url }}" alt="상위 cgroup과 서비스 cgroup에는 각각 CPU 제한과 카운터가 있습니다. 같은 구간의 두 계층을 비교하고 서비스의 PSI를 요청 지연과 대조합니다.">
  <figcaption>할당량 제한은 계층을 따라 확인하고, 워크로드의 대기 지표는 서비스 응답 기록과 대조합니다.</figcaption>
</figure>

## 정상 기록 읽기

가상의 2초 구간에서 CPU 사용 시간이 1,000,000µs 늘었다면 평균 논리 CPU 사용량은 0.50입니다. 같은 구간에 하위 그룹의 주기는 20회, 제한된 주기는 12회 증가했고 PSI의 `some total`은 400,000µs 늘었습니다. 기록된 주기 20회 중 12회에서 제한이 있었고, 관측 시간의 20% 동안 하나 이상의 작업이 CPU를 기다렸다는 뜻입니다. 특정 요청이 얼마나 느려졌는지는 이 두 수치로 알 수 없습니다. 같은 구간의 요청 지연도 늘었다면 이 그룹의 할당량 제한이 기여했을 수 있습니다. 예정된 배치 작업이 있었는지 확인하세요. 상위 카운터만 늘었다면 어느 하위 그룹들이 동작 중이었는지 확인합니다. 상위 카운터만으로 영향을 받은 하위 그룹을 특정할 수는 없습니다.

## 수집·탐지·대응

1. **관측 범위를 맞춥니다.** PID, 시작 시각 또는 인스턴스 식별자, 호스트 부팅 정보와 워크로드 노드, cgroup 경로, UTC 수집 시각과 단조 시계의 경과 시간을 남깁니다. 하위 그룹과 보이는 모든 상위 그룹을 같은 구간에서 수집합니다. cgroup 네임스페이스나 마운트 루트에 따라 상위 그룹이 숨겨질 수 있습니다. 같은 경로에 그룹이 다시 만들어졌다면 새 기준을 잡으세요.
2. **같은 대상을 두 번 관측합니다.** 제공된다면 `cpu.max`, `cpu.stat`, `cpu.pressure` 원본을 보존합니다. 로컬 제한 카운터가 늘었다면 할당량 제한이 기록된 것입니다. PSI는 증가했는데 제한이 관측되지 않았다면 CPU 경쟁, CPU 배치 제한, 가려진 상위 계층이나 수집 공백을 검토합니다. 카운터가 감소했다면 재시작이나 식별·수집 문제로 보고 먼저 확인합니다. 필드 누락은 0과 다릅니다.
3. **독립적인 기록을 붙입니다.** 같은 구간의 지연·처리량·오류, 배포와 할당량 변경 이력, 가능한 프로세스 증거를 비교합니다. 승인되지 않은 작업이나 자원 설정 변경이 가용성에 영향을 줄 수 있습니다. 정상 트래픽 급증이나 배치 위치 변화도 비슷하게 보일 수 있습니다. 반복되는 제한·대기와 사용자 영향이 겹칠 때 수집 범위를 명시해 경보를 검토하세요. 설정을 바꾸기 전에 증거를 보존하고 담당자와 조치 범위를 맞춘 뒤 같은 지표를 재확인합니다.

다음은 승인된 Linux에서 수행하는 읽기 전용 예시입니다. 실제 cgroup 디렉터리를 확인해 예시 경로를 바꾸세요. `/proc/<PID>/cgroup`은 관측자의 네임스페이스에서 경로를 찾는 단서입니다. 아래 예시는 `/sys/fs/cgroup`의 v2 마운트, 해당 그룹의 가시성과 읽기 권한이 필요합니다. 두 시각에 실행하고 상위 그룹에도 반복합니다. systemd의 `CPUQuota=`, `CPUQuotaPeriodSec=`는 `cpu.max`의 두 필드와 연결됩니다. 쿠버네티스 CPU 제한도 가능한 설정 출처입니다. 커널의 실제 값과 제품 적용 설정을 비교하세요.

```sh
cg=/sys/fs/cgroup/system.slice/example.service
for name in cpu.max cpu.stat cpu.pressure; do
    printf '\n%s\n' "$name"
    cat "$cg/$name"
done
```

## 오프라인 실습 · 두 스냅샷 대조하기

승인된 학습 디렉터리에 [review-cpu.py]({{ '/assets/labs/linux-cgroup-cpu-evidence/review-cpu.py' | relative_url }}){: download="review-cpu.py"}를 내려받고 Python 3.8 이상으로 실행합니다. 가상 카운터로 사례 8건과 산술 계산을 확인합니다. cgroup 파일을 읽거나 시스템에 부하를 주지 않습니다.

```sh
python3 review-cpu.py
```

| 사례 | 기대 해석 |
|---|---|
| quiet / contention | 평균 논리 CPU는 두 사례 모두 0.50입니다. contention만 PSI `some` 10.0%이며 제한은 관측되지 않았습니다. |
| local / ancestor / both | 각각 로컬 제한, 상위 제한 후보, 양쪽 제한을 구분합니다. local의 PSI는 20.0%입니다. |
| missing-controller | 수집이 불완전합니다. 누락값을 0으로 바꾸지 않습니다. |
| reset / recreated | 해당 구간을 제외하고 새 기준을 수집합니다. |

결과가 다르면 파일명과 실행한 Python 버전을 확인하세요. 도구는 가상 사례의 기대 결과와 다르면 0이 아닌 코드로 종료합니다. **검증 범위** · 클라우드 Linux의 Python 3.12에서 8개 사례와 산술 검사를 실행했습니다. 실행 환경에 cgroup v2 마운트가 보이지 않아 실제 호스트 명령과 제품 설정은 공식 문서로 검토했습니다.

## 확인 문제와 완료 기준

1. **`cpu.max`가 `max`로 시작하면 제한 가능성을 제외할 수 있나요?** 상위 그룹은 제한할 수 있습니다. 관련 계층을 수집합니다.
2. **PSI 20%는 CPU 사용률 20%인가요?** 측정 시간 중 적어도 한 작업이 CPU를 기다린 비율입니다. 사용량은 사용한 CPU 시간을 경과 시간으로 나눕니다.
3. **서비스 이름이 같으면 재시작 전후 스냅샷을 바로 빼도 되나요?** 인스턴스와 카운터의 연속성을 먼저 확인합니다.

여덟 판정을 설명하고, 할당량 증상을 사고의 근거로 삼기 전에 더 필요한 증거를 말할 수 있으면 실습을 마친 것입니다.

## 공식 참고자료

2026년 12월 8일 검토. cgroup·PSI는 현재 업스트림 Linux 문서를 기준으로 했습니다. 스케줄러 대역폭 문서에는 오래된 v1 인터페이스도 포함되므로 설치 버전의 인터페이스를 확인합니다.

- [Linux cgroup v2 CPU 인터페이스](https://docs.kernel.org/admin-guide/cgroup-v2.html#cpu-interface-files) · [Linux PSI](https://docs.kernel.org/accounting/psi.html) · [Linux CPU 대역폭 제어](https://docs.kernel.org/scheduler/sched-bwc.html)
- [systemd 자원 제어](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html) · [쿠버네티스 자원 관리](https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/)

## 장애 구간의 자원 대기 비교하기

같은 구간의 CPU·메모리·I/O 누적 대기 시간을 비교하고, 샘플 누락과 실제 측정값 0을 구분하세요. [Linux PSI 구간 비교]({{ '/ko/wiki/linux-psi-interval-evidence/' | relative_url }})

[Linux cgroup v2 I/O 증거]({{ '/ko/wiki/linux-cgroup-io-evidence/' | relative_url }})에서 장치별 활동량과 작업의 I/O 대기 시간을 대조합니다.

[Linux cgroup v2 PID 제한]({{ '/ko/wiki/linux-cgroup-pids-evidence/' | relative_url }})에서 새 프로세스나 스레드를 막은 cgroup을 찾는 방법을 이어서 학습합니다.
