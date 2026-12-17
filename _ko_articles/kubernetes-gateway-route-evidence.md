---
title: "Kubernetes Gateway API · HTTPRoute 상태와 실제 요청 확인하기"
description: "리스너 연결, 백엔드 참조, 상태의 최신성, 실제 요청 증거를 가상 사례 12건으로 대조합니다."
category: cloud
tags: [Kubernetes, Gateway API, HTTPRoute, Cloud Security, Network Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-17"
translation_url: /wiki/kubernetes-gateway-route-evidence/
---

배포 화면에는 `Accepted=True`가 보이는데 일부 사용자는 오류를 받습니다. 다른 리스너의 상태나 이전 설정의 상태를 보고 있을 수 있습니다. 이 글에서는 리스너 하나를 고르고 백엔드까지 요청 한 건을 따라갑니다.

## 1. 객체마다 무엇을 제어하나요?

**GatewayClass**는 해당 클래스의 Gateway를 관리하는 컨트롤러를 지정합니다. **Gateway**에는 이름, 프로토콜, 포트와 선택적 호스트 이름을 가진 **리스너**가 있습니다. **HTTPRoute**는 어떤 HTTP 요청을 골라 어떻게 처리할지 정합니다. **부모 참조**는 Gateway 또는 그 안의 특정 리스너에 라우트를 연결해 달라는 요청입니다. **백엔드 참조**는 매칭된 요청을 보낼 대상을 가리킵니다.

| 질문 | 볼 곳 | 판단할 수 있는 내용 |
| --- | --- | --- |
| 라우트를 연결할 수 있나요? | 라우트의 `parentRefs`, 리스너의 `allowedRoutes`에 있는 유형과 네임스페이스 조건 | 양쪽 설정이 연결에 동의하는지 확인합니다. 리스너와 호스트 이름도 일치해야 합니다. |
| 다른 네임스페이스의 Service를 참조할 수 있나요? | `backendRefs`와 **백엔드 네임스페이스**의 일치하는 `ReferenceGrant` | 대상 네임스페이스 관리자가 외부 참조를 승인했는지 확인합니다. |
| 컨트롤러 상태가 현재 설정에 대한 것인가요? | 각 조건의 `observedGeneration`과 해당 객체의 `metadata.generation` | 두 값이 같으면 해당 조건을 이전 세대 설정에서 가져온 것은 아닙니다. 종속 객체 상태는 따로 바뀔 수 있습니다. |
| 이 요청이 앱에 도착했나요? | 게이트웨이 응답 및 액세스 로그와 백엔드 텔레메트리 | 관측한 요청이 실제로 어떻게 처리됐는지 확인합니다. |

`allowedRoutes`는 리스너 연결을 제어하고, `ReferenceGrant`는 별개의 백엔드 참조를 제어합니다. Grant의 `from`은 출발 API 그룹·종류·네임스페이스를, `to`는 대상 그룹·종류를 지정하며 필요하면 대상 이름도 제한합니다. Grant의 대상 범위는 Grant가 있는 네임스페이스입니다. 최종 사용자의 접근 권한과 NetworkPolicy는 별도로 확인합니다.

## 2. 정상 요청 한 건 따라가기

**가상 예시.** `apps/reports` 라우트의 현재 세대는 `7`입니다. 부모는 `edge/shared` Gateway이며 `sectionName`으로 `https` 리스너를 지정합니다. 리스너가 `apps`의 라우트를 허용하고, 리스너와 라우트의 호스트 이름은 `reports.example`에서 일치합니다. 요청 경로는 `/reports/42`입니다. 라우트는 `data/reports-api`의 **Service 포트** `80`을 참조합니다. `data`에는 `apps`의 HTTPRoute가 이 Service를 참조하도록 허용하는 Grant가 있습니다.

1. `status.parents`에서 기본값을 반영한 부모 참조와 해당 GatewayClass의 컨트롤러가 일치하는 행을 고릅니다. 라우트에는 부모가 여러 개 있을 수 있습니다. 부모 네임스페이스를 생략하면 일반적으로 라우트 자신의 네임스페이스입니다. `sectionName`을 생략한 참조는 부모 전체를 가리킬 수 있으므로 특정 리스너 이름과 문자열만 대조해서는 안 됩니다.
2. 선택한 부모의 `Accepted=True`와 `ResolvedRefs=True`에는 모두 `observedGeneration: 7`이 있습니다. Gateway 자체의 `Programmed=True`는 Gateway의 세대 `12`에 대한 값입니다. 리스너별 조건도 확인합니다. `Programmed`는 데이터 플레인으로 설정을 전달했다는 표시이며 특정 요청의 상태 점검 결과와는 별개입니다.
3. 게이트웨이 로그에서 `reports.example`, `/reports/42`, 신뢰할 수 있는 요청 ID `r-42`를 찾고, 백엔드에서도 같은 요청과 응답을 확인합니다. 이 관측에 대해서는 설정과 요청 경로가 일치합니다.

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/kubernetes-gateway-route-evidence.ko.svg' | relative_url }}" width="360" height="382" style="max-width:100%;height:auto" alt="라우트가 리스너 연결을 요청합니다. 연결 허용과 백엔드 참조 권한을 확인한 뒤 게이트웨이와 백엔드의 같은 요청 기록을 대조합니다.">
  <figcaption>설정은 현재 부모별 상태로, 실제 통신은 요청 기록으로 확인합니다.</figcaption>
</figure>

## 3. 거부, 일부 오류와 오용 신호 읽기

| 관측 | 점검할 항목 |
| --- | --- |
| 해당 부모의 상태가 없음 | 부모가 존재하는지, 컨트롤러의 관리 범위에 있는지, 올바른 리스너를 선택했는지 확인합니다. 범위 밖이거나 유효하지 않은 부모 참조에는 일치하는 상태가 없을 수 있습니다. |
| `Accepted=False`, `NotAllowedByListeners` | 리스너가 허용하는 종류와 네임스페이스 규칙을 확인하고 라우트가 의도한 부모를 다시 확인합니다. |
| `ResolvedRefs=False`, `RefNotPermitted` | 대상 관리자의 승인 여부, 백엔드 네임스페이스와 실제 Grant 범위를 확인합니다. |
| `ResolvedRefs=False`, `BackendNotFound` | Service 이름·네임스페이스와 상태 메시지를 확인합니다. 참조 포트는 Service 포트와 대조합니다. |
| 최신 상태는 정상이나 백엔드 요청 기록이 없음 | 호스트 이름과 경로, 리스너와 라우트 선택, 데이터 플레인 기록과 Service 엔드포인트로 범위를 좁힙니다. |

라우트가 수락돼도 잘못된 백엔드 참조는 남을 수 있습니다. 일반적인 전달 규칙에서 유효하지 않은 참조로 할당됐을 요청에는 명세상 `500`이 반환돼야 합니다. 동일 가중치의 백엔드 둘 중 하나가 유효하지 않으면 그쪽으로 갈 요청 비율만큼 오류가 날 수 있습니다. 유효한 Service에 준비된 엔드포인트가 없는 경우는 별개의 문제로, `503`이 나타날 수 있습니다. 상태 코드 하나로 어떤 설정이 원인인지 확정하지 마세요.

리스너나 Grant의 범위가 예상보다 넓으면 다른 팀의 백엔드가 의도치 않게 노출될 수 있습니다. 현재 객체를 승인된 배포 설정 및 실제 요청 경로와 비교하세요. 새 호스트 매칭이나 넓어진 범위, HTTP 오류는 정상 배포에서도 생길 수 있습니다. 변경 주체와 시각은 신뢰할 수 있는 제어 플레인 증거로 판단합니다.

## 4. 블루팀의 수집·탐지·대응

1. **객체 버전과 관리 주체를 기록합니다.** Gateway API CRD가 설치된 승인된 클러스터에서 읽기 권한으로 라우트, Gateway, Grant, Service와 해당 EndpointSlice를 수집합니다. 설치된 컨트롤러와 GatewayClass를 기준으로 조사 범위를 고릅니다. UID, 이유와 시각이 담긴 조건, 관측 세대를 보존하세요. 조건은 그 조건이 속한 객체의 세대와 비교합니다.
2. **변경 이력을 확인합니다.** Kubernetes Audit가 활성화돼 있고 감사 정책에 리소스나 하위 리소스가 포함된다면 주체, 동사, 리소스, 네임스페이스와 UTC 시각을 수집합니다. 요청·응답 본문은 감사 수준에 따라 달라집니다. 관리형 서비스는 감사 설정과 수집 방식이 다를 수 있습니다. 현재 객체를 버전 관리된 배포 설정과 대조하세요.
3. **실제 통신을 확인합니다.** 관측한 리스너, 호스트 이름과 경로를 기록하되 민감한 쿼리 매개변수는 제외합니다. 신뢰할 수 있는 요청 ID가 있으면 게이트웨이와 백엔드 기록을 연결합니다. 샘플링, 재시도나 로그 미설정으로 관측에 공백이 생길 수 있습니다. 앱 요청이 실패했다고 결론 내리기 전에 엔드포인트 준비 상태와 컨트롤러별 증거도 확인합니다.
4. **승인된 경계를 복구합니다.** 비인가 변경이 확인되면 원본 증거를 보존하고 Gateway·백엔드 관리자와 함께 올바른 연결이나 Grant 범위를 복구합니다. 관리 대상 인프라에서 승인된 무해한 요청이 처리되는지 확인하고, 같은 승인 범위에서 허용되지 않은 경로의 접근이 거부되는지도 확인하세요.

~~~bash
kubectl -n apps get httproutes.gateway.networking.k8s.io reports -o json
kubectl -n edge get gateways.gateway.networking.k8s.io shared -o json
kubectl -n data get referencegrants.gateway.networking.k8s.io -o json
kubectl -n data get svc reports-api -o json
kubectl -n data get endpointslices.discovery.k8s.io \
  -l kubernetes.io/service-name=reports-api -o json
~~~

가상 리소스 이름을 사용한 읽기 전용 명령입니다. 네임스페이스의 Grant를 조회하려면 목록 읽기 권한이 필요합니다. 결과는 승인된 장소에서 검토하고 클러스터 주소와 식별자를 공개하지 마세요.

## 5. 오프라인 실습 · 가상 증거 12건

[Python 실습 파일 다운로드]({{ '/assets/labs/kubernetes-gateway-route-evidence.py' | relative_url }}). Python 3.10 이상을 사용해 자신이 관리하는 디렉터리에서 실행하세요.

~~~bash
python3 kubernetes-gateway-route-evidence.py
~~~

마지막 줄은 **`12/12 matched`**입니다. 다른 리스너의 참 상태, 이전 세대의 참조 상태와 현재 Grant 거부를 비교하세요. `request-outcome-unconfirmed`와 `request-corroborated`의 차이도 설명해 보세요. 스크립트는 이름을 명시한 리스너 하나와 이미 대조된 응답 기록을 정리된 가상 데이터로 사용합니다. 컨트롤러를 모의 실행하거나 HTTP 결과를 추론하거나 클러스터에 접속하지 않습니다. 파일을 찾을 수 없다면 다운로드한 디렉터리에서 실행하세요. Python 3.12로 가상 사례를 실행했고, 실제 Kubernetes 명령과 컨트롤러 동작은 공식 문서로 검토했습니다.

## 6. 확인 문제와 완료 기준

1. **다른 부모가 `Accepted=True`를 보고했습니다. 조사 중인 리스너도 승인됐을까요?** 해당 행만으로는 알 수 없습니다. 부모와 컨트롤러를 먼저 맞추고 조건의 세대와 리스너 범위를 확인하세요.
2. **ReferenceGrant만 추가하면 리스너가 라우트를 수락하나요?** 리스너 연결은 라우트와 리스너 정책으로 결정됩니다. Grant는 별도의 네임스페이스 간 참조를 승인합니다.
3. **모든 상태가 성공인데 앱에 일치하는 기록이 없습니다. 무엇을 보고할 수 있나요?** 현재 설정이 받아들여졌다는 증거는 있을 수 있습니다. 요청 도착을 확인하려면 실제 서비스 경로의 기록이 더 필요합니다.

**완료 기준.** 12건을 재현하고, 리스너 하나에 대해 연결 승인, 백엔드 참조 권한, 실제 요청 처리를 각각 어떤 증거로 설명할지 정리합니다.

## 7. 공식 참고자료

**2026년 12월 17일 검토.** 예시는 Gateway API **1.6** 명세와 **v1.6.1** 릴리스 기준입니다. 다른 환경에서는 설치된 CRD와 컨트롤러의 기능 지원 범위를 확인하세요.

- API 필드와 백엔드 오류 규칙. [Gateway API 1.6 명세](https://gateway-api.sigs.k8s.io/reference/api-spec/1.6/spec/) · [v1.6.1 릴리스](https://github.com/kubernetes-sigs/gateway-api/releases/tag/v1.6.1)
- 상태 조건과 네임스페이스 권한. [상태와 문제 해결](https://gateway-api.sigs.k8s.io/docs/concepts/troubleshooting/) · [네임스페이스 간 연결](https://gateway-api.sigs.k8s.io/guides/user-guides/multiple-ns/) · [ReferenceGrant](https://gateway-api.sigs.k8s.io/reference/api-types/referencegrant/)
- 제어 플레인 증거와 감사 수준. [Kubernetes 감사](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)

[이전 · Kubernetes NetworkPolicy]({{ '/ko/wiki/kubernetes-network-policy-evidence/' | relative_url }}) · [다음 · EndpointSlice 증거]({{ '/ko/wiki/kubernetes-endpointslice-routing-evidence/' | relative_url }})
