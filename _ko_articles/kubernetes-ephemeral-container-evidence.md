---
title: "Kubernetes 임시 컨테이너 조사 · API 요청부터 실행 증거까지"
description: "감사 로그, Pod 설정, 런타임 상태를 차례로 확인하고 가상 사례 13개를 오프라인에서 판별합니다."
category: cloud
tags: [Kubernetes, Cloud Security, Audit Logs, RBAC, Blue Team, DFIR]
level: Beginner
updated: "2026-12-12"
translation_url: /wiki/kubernetes-ephemeral-container-evidence/
---

가벼운 애플리케이션 이미지에 진단 도구가 없을 때 운영자는 기존 **Pod**에 **임시 컨테이너(ephemeral container)**를 추가해 문제를 살펴볼 수 있습니다. Pod는 Kubernetes가 노드에 배치하는 단위입니다. 조사할 때는 세 가지를 차례로 물어보세요. API 서버는 어떤 결과를 반환했나요? 해당 Pod에 어떤 설정이 기록됐나요? 노드는 실제 실행에 대해 무엇을 보고했나요?

[이전 · Kubernetes API 감사 로그]({{ '/ko/wiki/kubernetes-audit-evidence/' | relative_url }}) · [관련 · Pod Security Admission]({{ '/ko/wiki/kubernetes-pod-security-admission-evidence/' | relative_url }}) · [다음 · Kubernetes RBAC 권한 경로 확인]({{ '/ko/wiki/kubernetes-rbac-evidence/' | relative_url }})

## 1. 임시 컨테이너를 추가하면 무엇이 바뀌나요?

Pod의 **spec**은 원하는 설정이고 **status**는 Kubernetes가 관측해 보고한 상태입니다. 임시 컨테이너를 추가할 때는 기존 객체에 특정 작업을 수행하는 전용 API인 **하위 리소스**를 사용합니다. 이 API의 PATCH와 PUT 요청은 인가 단계에서 `pods/ephemeralcontainers`에 대한 `patch`와 `update` 권한으로 각각 평가됩니다. 임시 컨테이너는 종료 후 자동으로 재시작되지 않습니다. 한 번 추가된 항목은 그 Pod의 spec에서 변경하거나 제거할 수 없습니다.

| 작업 또는 컨테이너 | 목적 | 확인 위치 |
| --- | --- | --- |
| 앱 컨테이너 | 애플리케이션 워크로드 실행 | `spec.containers`, `status.containerStatuses` |
| 일반 초기화 컨테이너 | 앱 컨테이너 시작 전 준비 작업 완료 | `spec.initContainers`, `status.initContainerStatuses` |
| 임시 컨테이너 | 기존 Pod에 일시적인 진단용 컨테이너 추가 | `pods/ephemeralcontainers`, `spec.ephemeralContainers`, `status.ephemeralContainerStatuses` |
| Exec | 이미 있는 컨테이너 안에서 프로세스 실행 요청 | `pods/exec` 감사 기록, 수집하는 경우 별도의 프로세스 기록 |

<figure>
  <img src="{{ '/assets/diagrams/kubernetes-ephemeral-container-ko.svg' | relative_url }}" alt="완료된 API 감사 이벤트에서 드라이런 여부를 확인합니다. 같은 Pod UID와 컨테이너 이름으로 설정과 상태를 대조하고, 실제 활동은 노드 기록에서 확인합니다.">
  <figcaption>API 결과, 컨테이너 설정, 실행 상태, 실제 활동은 각기 다른 기록으로 확인합니다. <a href="{{ '/assets/diagrams/kubernetes-ephemeral-container-ko.svg' | relative_url }}">다이어그램 원본 열기</a>.</figcaption>
</figure>

## 2. 정상 요청 따라가기

가상의 당직 운영자가 작업표 OPS-172로 `reports` 네임스페이스의 `report-0`을 진단하도록 승인받았다고 가정합니다. 작업표에는 작업 시간대와 허용된 진단 이미지의 다이제스트가 적혀 있습니다.

1. **요청과 정책 판단.** 인증으로 호출자를 식별합니다. 인가 단계에서는 그 호출자가 해당 네임스페이스에서 리소스에 요청한 작업을 할 수 있는지 평가합니다. 이어서 어드미션은 변경 내용을 정책에 따라 심사합니다. `ResponseComplete` 감사 레코드에 HTTP 200이 찍히고 원본 URI에 `dryRun=All`이 없다면 API 성공을 확인한 것입니다. `dryRun=All`이 붙은 2xx 응답에는 실제로 저장했을 경우의 Pod가 담길 수 있지만 변경은 저장되지 않습니다.
2. **Pod 설정 확인.** `metadata.uid=pod-A`인 Pod의 스냅샷에서 `spec.ephemeralContainers`에 `inspect-01`이 보입니다. 신뢰할 수 있는 직전 스냅샷에 이 항목이 없고 요청의 응답이나 직후 스냅샷에 있다면 추가됐다는 판단을 뒷받침합니다. 나중에 찍은 스냅샷 한 장으로 확인할 수 있는 범위는 해당 시점에 항목이 있었다는 사실까지입니다.
3. **시작 상태 확인.** 같은 `pod-A`의 이후 스냅샷에서 `status.ephemeralContainerStatuses`의 같은 이름에 `state.running.startedAt=06:14:09Z`가 보고됩니다. 이는 시작을 뒷받침하는 상태 기록입니다. 스냅샷 시각, 노드명, 런타임의 `containerID`와 `imageID`가 있으면 함께 보존합니다. 런타임 이미지 ID의 표현은 spec에서 요청한 이미지 참조와 다를 수 있습니다.
4. **실제 활동 확인.** 런타임의 프로세스·파일·네트워크 기록을 수집한다면 클러스터, 노드, 컨테이너 ID와 시각으로 연결합니다. API 호출자와 이후 활동을 수행한 사람이나 프로세스가 같다고 단정할 수 없습니다. 감사 이벤트만으로 컨테이너 안에서 벌어진 모든 일을 알 수는 없습니다.

## 3. 어떤 오용 가능성이 있나요?

진단 권한이 과도하면 탈취된 계정으로 민감한 Pod에 새로운 컨테이너를 요청할 수 있습니다. 영향은 네임스페이스 정책, 실제 적용된 컨테이너 권한, 마운트, 런타임 설정에 따라 달라집니다. 정상적인 장애 대응에서도 같은 이미지가 쓰이므로 이미지 이름이나 User-Agent만으로 판정하기 어렵습니다. 사용 기록이 없는 권한도 점검 대상입니다.

업스트림 Pod Security Standards는 임시 컨테이너의 필드에도 제약을 정의합니다. 예를 들어 Baseline은 특권 모드(privileged) 임시 컨테이너를 금지합니다. 실제로 차단됐는지 판단하려면 해당 시각의 어드미션 모드와 정책 버전, 예외를 확인하세요. 감사 모드 주석이나 경고는 성공한 요청에도 나타날 수 있습니다. 403은 인가나 어드미션에서 발생할 수 있으므로, 원인을 적기 전에 거부 이유와 인가 결정 주석을 살펴보세요.

## 4. 블루팀 수집·탐지·대응

| 조사 질문 | 필요한 자료 | 해석 방법 |
| --- | --- | --- |
| 누가 언제 무엇을 요청했나요? | 클러스터 식별자, `auditID`, 시각, `verb`, `requestURI`, `user.username`, 존재하는 경우 `impersonatedUser`, `objectRef` | 같은 클러스터와 감사 ID의 단계끼리 묶습니다. 신원 가장 기록이 있으면 원래 호출자와 실제로 적용된 신원을 모두 보존합니다. |
| API는 어떤 결과를 반환했나요? | `ResponseComplete`, `responseStatus.code`, 원본 URI, 존재하는 정책 주석 | 실패, 성공한 드라이런, 드라이런이 아닌 성공을 구분합니다. URI나 완료 단계가 없으면 그 부분의 판단은 보류합니다. |
| 어느 시점의 어느 Pod인가요? | 응답 Pod 또는 신뢰할 수 있는 Pod 스냅샷과 UID, 네임스페이스, Pod 및 컨테이너 이름 | 교체된 Pod는 이름이 같을 수 있으므로 UID를 대조합니다. `objectRef.uid`가 빠졌다면 신뢰할 수 있는 응답이나 같은 시점의 기록을 찾습니다. |
| 무엇이 실행됐나요? | 수집 시각이 있는 Pod 상태와, 수집한다면 노드·런타임 기록 | `waiting` 또는 상태 부재만으로 실행 여부를 확정할 수 없습니다. `terminated`는 시작 시각과 종료 이유를 함께 살핍니다. 시작 실패일 수 있다면 추가 기록을 확인합니다. |

탐지에서는 `objectRef.resource=pods`, `objectRef.subresource=ephemeralcontainers`, `verb`가 `patch` 또는 `update`인 `ResponseComplete` 이벤트를 고릅니다. 이 필드와 URI, 상태 코드, 시각이 실제 감사 정책과 내보내기 경로에 남아야 합니다. 드라이런이 아닌 성공 중 예상 밖의 호출자, 네임스페이스, 시간대에 해당하는 요청을 작업표와 허용 이미지 목록에 대조합니다. 반복 실패는 별도로 검토하세요. 관리형 Kubernetes에서는 이벤트가 보이지 않는다는 판단에 앞서 공급자의 감사 로그 범주, 수집 단계, 전달 지연, 보존 기간을 확인합니다.

`Metadata` 레벨은 본문을 기록하지 않습니다. `Request`는 요청 본문을 포함하고, 이 리소스 작업에서는 `RequestResponse`가 응답 본문도 담을 수 있습니다. PATCH는 형식에 따라 요청 본문이 연산 배열 또는 객체일 수 있으므로 모든 요청에 같은 JSON 경로를 가정하지 마세요. 본문 로깅 범위는 승인된 경로로 제한하고 접근 권한과 보존 기간을 관리합니다. Pod 본문에는 명령, 인수, 환경 변수의 값이 담길 수 있습니다.

요청과 일치하는 승인을 찾지 못하면, 가능할 때 조치 전에 시각이 찍힌 감사·Pod·런타임 기록을 보존합니다. 워크로드 담당자에게 변경 여부를 묻고 이벤트 당시 유효했던 바인딩을 확인합니다. 침해 정황이 뒷받침되면 플랫폼 팀과 자격 증명 및 RBAC 권한을 제한하고, 같은 영향권의 워크로드와 서비스 연속성을 고려해 Pod 교체를 조율합니다. 교체 전후 Pod의 신원을 각각 남깁니다.

## 5. 오프라인 방어 검증 실습

본인이 관리하는 PC나 실습 환경에서 [Python 실습 파일]({{ '/assets/labs/kubernetes-ephemeral-container-lab.py' | relative_url }}){: download="kubernetes-ephemeral-container-lab.py" }을 내려받으세요. Python 3.10 이상과 표준 라이브러리만 필요합니다. 클러스터 하나와 이름을 알고 있는 컨테이너를 전제로 메모리 안의 가상 기록을 해석합니다. 네트워크 요청이나 Kubernetes 객체 변경은 없습니다. 다운로드한 폴더에서 실행하세요.

```bash
python3 kubernetes-ephemeral-container-lab.py
```

클라우드의 Python 3.12.16에서 실행해 `13/13 fictional cases matched`를 확인했습니다. 실행 검증 범위는 합성 입력의 증거 분류입니다. Kubernetes API, 어드미션, 공급자 감사 로그, 노드 런타임 동작은 공식 문서에서 확인했습니다.

| 비교할 사례 | 기대 결과 | 다르게 나오면 볼 곳 |
| --- | --- | --- |
| 요청 초기 단계와 HTTP 403 | `outcome-unknown`, `request-failed` | Pod 상태를 보기 전에 완료 단계와 응답 코드를 읽었는지 확인합니다. |
| 드라이런과 이름만 같은 교체 Pod | `dry-run`, `pod-identity-mismatch` | 원본 URI의 쿼리 매개변수를 해석하고 Pod UID를 대조합니다. |
| 설정만 확인, 대기, 실행 중 | `spec-only`, `waiting`, `running` | 같은 Pod 안에서 정확한 컨테이너 이름과 상태를 연결합니다. |
| 시작 시각이 없는 종료, 있는 종료 | `terminated-start-unknown`, `terminated` | 실행 여부를 적기 전에 종료 사유와 시작 시각을 봅니다. |

실습이 오류를 실제로 찾아내는지도 확인해 보세요. 파일을 복사한 뒤 교체 Pod의 UID만 `fictional-pod-01`로 바꾸고 기대 결과는 그대로 둡니다. 교체 사례가 실패하고 종료 코드 1이 나와야 합니다. 원본을 실행하면 다시 모두 통과합니다. 파일을 찾지 못한다면 다운로드 위치와 파일 이름을 확인하고, 명령을 인식하지 못한다면 Python 3.10 이상이 설치되어 있는지 확인하세요.

## 6. 확인 문제와 해설

1. **새 항목이 포함된 200 응답의 URI에 `dryRun=All`이 있습니다. 무엇을 알 수 있나요?** API가 모의 요청을 성공 처리했습니다. 응답의 항목을 실제 저장이나 실행의 증거로 쓸 수는 없습니다.
2. **Pod 이름이 같고 UID가 다른 스냅샷을 요청과 연결해도 될까요?** 연결할 수 없습니다. 당시 스냅샷이나 원래 Pod UID에 연결된 런타임 기록을 찾아야 합니다.
3. **일치하는 상태가 실행 중으로 표시됩니다. 명령이나 네트워크 활동을 주장하려면 무엇이 더 필요한가요?** 시각을 맞출 수 있는 프로세스나 네트워크 기록을 해당 컨테이너 및 노드와 연결해야 합니다. 수집 범위와 빠진 자료도 함께 기록합니다.
4. **승인된 작업 시간에 403이 보입니다. 무엇을 확인해야 하나요?** 인가 결정과 거부 이유를 살피고 어드미션 정책과 네임스페이스 범위를 확인합니다. 작업 승인과 API 판단은 서로 다른 기록입니다.

**완료 기준.** 가상 사례 13개를 통과하고, 하나의 가상 요청에 응답 상태, Pod UID, 런타임 증거를 차례로 추가했을 때 결론이 어떻게 달라지는지 말할 수 있으면 됩니다.

## 공식 참고자료

검토일은 2026-12-12입니다. 2022년 Kubernetes v1.25부터 안정화된 임시 컨테이너 기능, core v1 Pod API, 검토일의 업스트림 감사·보안 정책 문서를 기준으로 작성했습니다.

- [Ephemeral Containers · 수명 주기와 접근 제어](https://kubernetes.io/docs/concepts/workloads/pods/ephemeral-containers/)
- [Pod v1 API · 스키마, 상태, 하위 리소스 작업](https://kubernetes.io/docs/reference/kubernetes-api/core/pod-v1/)
- [Auditing · 감사 단계, 레벨, 정책](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)
- [Kubernetes API Concepts · 드라이런](https://kubernetes.io/docs/reference/using-api/api-concepts/#dry-run)
- [Pod Security Standards · 특권 모드 제약](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
