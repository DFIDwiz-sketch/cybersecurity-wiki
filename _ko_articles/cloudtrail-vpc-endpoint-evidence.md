---
title: "CloudTrail VPC 엔드포인트 증거 · VpceAccessDenied 해석"
description: "엔드포인트 정책 거부를 네트워크 흐름 판단 및 서비스 오류와 구분하고 CloudTrail 가상 사례 아홉 건을 검증합니다."
category: cloud
tags: [AWS, VPC, CloudTrail, VPC Endpoints, Cloud Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-03"
translation_url: /wiki/cloudtrail-vpc-endpoint-evidence/
---

워크로드의 네트워크 흐름은 `ACCEPT`인데 같은 시간대 KMS API 호출의 CloudTrail 기록에는 `VpceAccessDenied`가 보입니다. 두 기록 모두 맞을 수 있습니다. 흐름 로그는 특정 지점에서 본 트래픽을 설명하고, 엔드포인트 정책은 그 엔드포인트를 지나는 API 요청에 적용됩니다.

## 1. 어느 계층의 기록인지 확인하기

**VPC 엔드포인트**는 가상 사설 클라우드에서 지원되는 서비스로 이어지는 경로입니다. **엔드포인트 정책**은 정책을 지원하는 엔드포인트에 붙는 리소스 기반 정책입니다. 어떤 요청이 이 엔드포인트를 이용할 수 있는지 정합니다. 호출자의 자격 증명에 적용되는 정책과 서비스 리소스 정책도 별도로 적용됩니다. 엔드포인트에서 요청을 허용했다고 해서 키나 버킷에 대한 접근 권한까지 생기지는 않습니다.

CloudTrail **네트워크 활동 이벤트**는 지원되는 이벤트 소스의 수집을 명시적으로 설정했을 때 엔드포인트 소유자 관점에서 남는 AWS API 감사 기록입니다. 이 기록의 `eventCategory`는 `NetworkActivity`입니다. 엔드포인트 경계에서 본 API 기록이라 흐름 로그와 대상 리소스의 감사 로그가 답하는 질문과 다릅니다.

| 증거 | 확인할 수 있는 질문 | 다음에 볼 항목 |
| --- | --- | --- |
| VPC Flow Logs | 선택한 지점에 트래픽이 보였고 어떻게 분류됐나요? | 방향, 인터페이스 또는 리소스 범위, 시간대, 흐름 수집 범위 |
| CloudTrail `NetworkActivity` | 기록된 어떤 API 호출이 엔드포인트를 사용했고 정책 거부가 보고됐나요? | 엔드포인트 소유자, 호출자 정보, 서비스, 작업, 오류 |
| 서비스의 관리·데이터 이벤트와 애플리케이션 증거 | 어떤 서비스 작업이나 앱 처리 결과가 보이나요? | 서비스별 감사 범위와 대상 리소스 소유자가 가진 증거 |

<figure>
  <img src="{{ '/assets/diagrams/cloudtrail-vpc-endpoint-ko.svg' | relative_url }}" alt="워크로드의 API 요청은 VPC 엔드포인트를 지납니다. 엔드포인트 정책에서 거부되거나 서비스로 넘어가 권한 확인과 처리를 받습니다.">
  <figcaption>네트워크 흐름은 경로에서 관측합니다. 엔드포인트 정책 판단과 서비스 처리 결과는 별도로 확인합니다.</figcaption>
</figure>

## 2. 엔드포인트 소유자에게 남은 두 기록 비교하기

가상의 공유 서비스 VPC에서 계정 `111122223333`이 KMS 엔드포인트를 소유합니다. 같은 계정의 역할을 사용한 정기 인벤토리 작업이 이 경로로 `ListKeys`를 요청하고, 앱에는 작업 성공이 기록됩니다. 팀 인벤토리에 없는 계정에서 보낸 두 번째 요청은 다른 기록을 남깁니다. 아래는 설명용으로 간소화한 합성 자료입니다. AWS는 공식 문서에 `ListKeys` 성공 및 거부 예시를 따로 제공합니다.

| 필드 | 정기 인벤토리 요청 | 엔드포인트가 거부한 요청 |
| --- | --- | --- |
| `eventCategory` | `NetworkActivity` | 동일 |
| `eventSource` / `eventName` | `kms.amazonaws.com` / `ListKeys` | 동일 |
| `vpcEndpointId` | `vpce-0123456789abcdef0` | 동일 |
| `vpcEndpointAccountId` / `recipientAccountId` | `111122223333` / `111122223333` | 동일 |
| `userIdentity.accountId` | `111122223333` | `444455556666` |
| `errorCode` | 이 기록에는 없음 | `VpceAccessDenied` |

`vpcEndpointAccountId`는 엔드포인트 소유 계정, `recipientAccountId`는 이벤트를 전달받은 계정입니다. 확인 가능한 `userIdentity.accountId`는 기록된 호출자 자격 증명과 연결된 계정을 나타냅니다. 대상 리소스를 소유한 계정이나 역할을 사용한 사람은 다른 증거로 확인하세요. 두 번째 요청은 이 엔드포인트 정책이 거부한 시도로 기록하고 낯선 계정을 당시 인벤토리와 대조합니다. 인접 계정이 공유 서비스를 정상 이용할 수도 있습니다. 목록에서 찾지 못했다면 인벤토리가 오래됐는지, 협력사 연동인지, 자격 증명 오용 가능성이 있는지 살펴보세요.

일반 `AccessDenied`만으로는 어느 지점의 정책이 거부했는지 특정할 수 없습니다. 오류 코드가 없다면 해당 레코드에 오류가 기록돼 있지 않다는 뜻입니다. 특히 `ListKeys` 이벤트는 워크로드가 복호화를 했다는 근거가 되지 않습니다. 암호 연산을 조사한다면 [AWS KMS 키 사용 증거]({{ '/ko/wiki/aws-kms-evidence/' | relative_url }})로 이어서 보세요.

## 3. 엔드포인트 소유자의 수집 범위 확인하기

1. 엔드포인트 ID와 리전을 기준으로 소유 계정의 과거 인벤토리를 확인합니다. 서비스명, 소유자, 정책 버전과 승인된 호출자 범위를 대조하세요. 당시 유효했던 계정 인벤토리와 정책을 보존합니다.
2. 해당 리전과 시간에 엔드포인트 소유자가 지원되는 이벤트 소스를 수집하도록 설정했는지 확인합니다. 트레일과 이벤트 데이터 스토어는 네트워크 활동을 기본으로 수집하지 않습니다. 고급 이벤트 선택기에는 `eventCategory = NetworkActivity`와 `eventSource`가 필요합니다. `eventName`, `vpcEndpointId` 또는 거부만 남기는 `errorCode = VpceAccessDenied` 같은 조건도 확인하세요. 거부만 수집하면 성공 호출의 기준선을 세울 수 없습니다. AWS는 2026년 7월 트레일에 `userIdentity.arn` 기반 필터링을 추가했습니다. 현행 가이드에 따르면 네트워크 활동에 이 필드를 적용하는 기능은 이벤트 데이터 스토어에서 지원하지 않습니다.
3. 전달 상태와 보존 기간, 수집 파이프라인과 필드 매핑을 확인합니다. CloudTrail의 기본 **이벤트 기록(Event history)**은 리전별 관리 이벤트를 표시합니다. 네트워크 활동은 실제로 전달된 트레일 기록이나 이 범주를 수집하는 기존 이벤트 데이터 스토어에서 확인하세요. 수집 설정 변경은 조직의 변경 관리 절차로 진행하고, 기본 선택기를 고급 선택기로 바꿀 때는 기존 관리·데이터 이벤트 범위도 확인합니다. AWS는 네트워크 활동 수집에 추가 비용이 발생할 수 있다고 안내합니다.

승인된 환경에서 트레일을 읽기 전용으로 확인하려면 AWS CLI v2와 트레일에 대한 `cloudtrail:GetEventSelectors` 권한이 필요합니다. 예제의 ARN·프로필·리전을 승인된 값과 트레일 홈 리전으로 바꾸세요. 결과는 현재 선택기 설정입니다. 과거 사건에 적용하기 전에 설정 변경 이력과 대조하세요. 명령 문법과 권한은 AWS 문서로 검토했습니다.

```sh
aws cloudtrail get-event-selectors \
  --trail-name 'arn:aws:cloudtrail:us-east-1:111122223333:trail/ExampleTrail' \
  --region us-east-1 --profile audit-readonly --no-cli-pager
```

## 4. 탐지 결과를 분류하고 증거 보존하기

수집한 CloudTrail 원본 필드에서 `eventCategory = NetworkActivity`와 정확한 `errorCode = VpceAccessDenied`로 시작합니다. 엔드포인트 소유자·ID·리전·서비스·작업으로 묶어 보세요. 호출자 계정과 역할 발급자를 해당 엔드포인트의 인벤토리와 대조하고, 필드가 없거나 대조되지 않는 계정은 외부 계정임이 확인된 경우와 따로 분류합니다. 정상 배포 일정에 정책 변경이 있었는지 확인하고, 평소와 다른 호출자·서비스 조합이나 건수 급증을 우선 조사하세요. 이 탐지는 범주·결과·자격 증명 필드가 보존되고 엔드포인트 소유자가 수집하며 인벤토리가 최신이라는 조건에 의존합니다.

원본 JSON, 소스 객체나 스토어 참조, UTC 이벤트·수집 시각, `eventID`, 제공되는 경우 `requestID`, 엔드포인트 ID, 수신 계정, 호출자 정보와 적용 정책 버전을 보존하세요. 신뢰할 수 있는 서비스 로그에 동일 요청 ID가 있다면 서비스·리전·작업·시각을 함께 비교합니다. 계정별 관측 기록에 같은 `sharedEventID`가 있다면 원본들은 따로 보존하면서 연결하세요. 연결 필드가 없으면 관측 공백으로 남깁니다. 가까운 시각의 흐름 기록은 경로와 시간대 가설을 뒷받침할 수 있지만 한 흐름에 여러 요청이 포함될 수 있습니다.

예상 밖의 성공 호출과 정책 거부는 각각 조사하세요. 대응에 앞서 소유 관계, 최근 승인된 변경, 세션 발급 기록과 서비스에서 발생한 결과를 확인합니다. 자격 증명 오용이 확인됐거나 의심할 만한 근거가 있다면 조직의 대응 절차에 따라 세션을 격리하고 리소스 소유자와 실제 영향을 확인하세요. 한 건의 거부는 이 경로에서 해당 시도를 막았음을 보여 줍니다. 이후 요청이나 다른 경로에서 일어난 데이터 접근은 추가 증거로 확인합니다.

## 5. 오프라인 방어 검증 실습

[cloudtrail_vpce_lab.py]({{ '/assets/labs/cloudtrail_vpce_lab.py' | relative_url }})를 내려받아 직접 소유하거나 명시적으로 승인된 환경에서 Python 3으로 실행하세요. 합성 기록 아홉 건이 스크립트에 들어 있습니다. 오류 분류, 소유 관계, 인벤토리 대조와 필드 누락을 확인합니다. AWS SDK나 자격 증명, 외부 호출이 필요하지 않습니다. 실행 전에 각 사례의 결과를 예측해 보세요.

```sh
python3 cloudtrail_vpce_lab.py
```

| 대조 사례 | 기대하는 판단 |
| --- | --- |
| N01–N02 | 오류가 기록되지 않았으며, 같은 계정과 승인 목록의 인접 계정을 구분합니다. |
| N03–N04 | 같은 미등록 호출자도 엔드포인트에서 거부됐거나 오류가 기록되지 않은 사례로 나뉩니다. |
| N05 | 호출자 계정은 알 수 없어도 엔드포인트 정책 거부는 확인할 수 있습니다. |
| N06–N07 | 관리 이벤트와 일반 오류를 엔드포인트 정책 거부와 구분합니다. 파서 검증용 합성 사례입니다. |
| N08–N09 | 거부가 기록돼도 엔드포인트 정보 누락이나 수신 계정 불일치는 추가 확인이 필요합니다. |

마지막 줄에 `9 controls passed.`가 표시됩니다. 실행되지 않으면 `python3 --version`을 확인하세요. 사례를 바꾼 뒤 실패하면 오류 분류와 호출자·엔드포인트 분류를 각각 비교하세요. 배포한 실습 파일은 Python 3.12.16에서 실행했습니다. 실제 CloudTrail 전달, AWS 정책 평가 및 AWS CLI는 문서로 검토했으며 실행 검증 범위는 합성 자료 분류입니다.

## 6. 확인 문제와 완료 기준

1. **관련 흐름의 ACCEPT와 API 이벤트의 VpceAccessDenied가 함께 나올 수 있나요?** 네. 네트워크 관측과 엔드포인트 정책 판단, 서비스 처리 결과를 각각 확인합니다.
2. **기본 이벤트 기록에서 검색 결과가 0건이면 거부가 없었던 건가요?** 네트워크 활동을 수집하는 엔드포인트 소유자의 소스에서 이벤트 소스·리전·선택기·전달 범위를 확인해야 합니다.
3. **호출자 계정이 엔드포인트 소유자와 다르면 자격 증명 탈취인가요?** 공유 서비스의 정상 사용 범위를 확인하고 역할·세션 및 서비스 처리 증거를 대조합니다.

아홉 가지 결과를 예측하고 세 계정 필드의 역할을 구분할 수 있으면 실습을 완료한 것입니다. 엔드포인트 거부 경보를 받았을 때 대조할 증거 한 가지와 아직 답할 수 없는 질문 한 가지를 기록해 보세요.

## 공식 참고자료

검토일은 2026-12-03입니다. 2025년 출시 자료는 당시 배경을 설명합니다. 현재 지원 서비스와 선택기 범위는 현행 가이드를 확인하세요.

- AWS, 2025년 2월. [네트워크 활동 이벤트 정식 출시](https://aws.amazon.com/about-aws/whats-new/2025/02/aws-cloudtrail-network-activity-events-vpc-endpoints-generally-available/).
- AWS, 2026년 7월. [자격 증명 기반 필터링 추가](https://aws.amazon.com/about-aws/whats-new/2026/07/aws-cloudtrail-filter-useridentity-advance-selectors/).
- AWS 현행 가이드. [네트워크 활동 수집](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-network-events-with-cloudtrail.html), [이벤트 예시](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-events.html), [이벤트 필드](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html), [이벤트 기록의 범위](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html), [엔드포인트 정책](https://docs.aws.amazon.com/vpc/latest/privatelink/vpc-endpoints-access.html), [AWS CLI v2 선택기 조회](https://docs.aws.amazon.com/cli/latest/reference/cloudtrail/get-event-selectors.html).

이전 학습 · [VPC Flow Logs 조사]({{ '/ko/wiki/vpc-flow-log-evidence/' | relative_url }})  
다음 학습 · [CloudTrail 전달과 로그 무결성 검증]({{ '/ko/wiki/cloudtrail-log-integrity/' | relative_url }})
