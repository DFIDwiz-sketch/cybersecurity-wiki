---
title: "AWS IAM 권한 경계 조사 · 요청 당시의 정책 버전 찾기"
description: "요청 당시 역할의 권한 경계를 복원하고 정책 변경과 실제 접근을 각각 확인합니다."
category: cloud
tags: [AWS, IAM, CloudTrail, Cloud Security, DFIR]
level: Intermediate
updated: "2026-12-09"
translation_url: /wiki/aws-iam-boundary-evidence/
---

**학습 순서** · [IAM 역할과 CloudTrail]({{ '/ko/wiki/aws-iam-role-evidence/' | relative_url }}) → 권한 경계 → [AWS 서비스 제어 정책]({{ '/ko/wiki/aws-scp-evaluation-evidence/' | relative_url }}). 리소스 정책을 통해 접근할 가능성은 [IAM Access Analyzer]({{ '/ko/wiki/aws-access-analyzer-external-evidence/' | relative_url }})에서 이어서 볼 수 있습니다.

변경 작업 이후 애플리케이션의 S3 요청이 성공하기 시작했습니다. IAM 역할에 표시된 권한 경계 ARN은 이전과 같습니다. 이 ARN은 관리형 정책을 식별하지만 그 안에서 적용되는 문서는 바뀌었을 수 있습니다. 역할에 연결된 정책, 당시 기본 버전, 서비스 요청 결과를 각각 확인하세요.

## 1. 권한에 관여하는 정책 이해하기

**프린시펄**은 요청을 하는 신원입니다. 역할을 맡아 얻은 세션도 프린시펄입니다. 역할에 연결된 **신원 기반 정책**은 리소스에 대한 작업을 허용할 수 있습니다. **권한 경계(permissions boundary)**는 사용자 또는 역할에 경계로 지정하는 관리형 정책입니다. 신원 기반 정책이 줄 수 있는 권한의 상한을 정합니다. 필요한 허용이 빠지면 **암묵적 거부**가 발생합니다. 요청에 일치하는 `Effect: Deny` 문은 **명시적 거부**이며 허용보다 우선합니다.

| 정책 또는 기록 | 어떤 질문에 답하나요? | 남길 증거 |
| --- | --- | --- |
| 역할 신뢰 정책 | 누가 어떤 조건에서 역할 세션을 발급받을 수 있나요? | 신뢰 정책 문서와 관련 STS 이벤트 |
| 역할의 신원 기반 정책 | 이 경로에서 역할이 어떤 작업과 리소스를 어떤 조건으로 허용하나요? | 요청 당시 연결 정책과 인라인 정책 문서 |
| 권한 경계 | 신원 정책이 허용하는 권한 중 어디까지 부여할 수 있나요? | 경계 정책 ARN, 관리형 정책의 기본 버전 ID와 문서 |
| 세션 또는 조직의 제어 정책 | 다른 상한이나 거부 규칙이 적용되나요? | 세션 정보와 정책, 적용되는 조직 정책 |
| 리소스 정책 | 리소스가 어떤 프린시펄을 허용하거나 거부하나요? | 리소스 정책, 정확한 프린시펄 유형과 조건 |

이 장에서 다루는 동일 계정의 신원 정책 경로에서는 작업 하나, 리소스 하나, 요청 조건을 기준으로 평가합니다. 권한 경계가 연결됐으면 신원 정책과 권한 경계에서 모두 필요한 허용을 찾고, 그 밖에 적용하는 정책도 확인합니다. 권한 경계 자체는 권한을 부여할 수 없습니다. 리소스 정책의 평가 규칙은 프린시펄 유형에 따라 다릅니다. 예를 들어 동일 계정의 리소스 정책이 역할 세션 ARN에 직접 권한을 부여한 경우, 경계에 허용이 없다는 사실은 역할 ARN에 부여한 경우와 같은 방식으로 적용되지 않습니다. 요청에 해당하는 명시적 거부는 여전히 우선합니다. 경계로 전체 접근을 판단하기 전에 리소스 정책과 프린시펄 유형을 확인하세요.

<figure style="margin-left:0;margin-right:0">
  <img src="{{ '/assets/diagrams/aws-iam-boundary-ko.svg' | relative_url }}" alt="역할에 연결된 경계 ARN은 그대로일 수 있습니다. 요청 당시 기본 버전과 문서를 확인하고 정책 평가와 서비스에서 관측한 결과를 비교합니다." width="440" height="340">
  <figcaption>그림 1. 연결된 정책, 실제 적용 버전, 서비스 결과는 서로 다른 증거입니다.</figcaption>
</figure>

## 2. 정상 요청과 버전 변경 따라가기

가상의 `ReportReader` 역할이 동일 계정의 범용 S3 버킷에서 `reports/daily.json` 객체를 읽습니다. 객체가 존재하고 신원 정책이 읽기를 허용한다고 가정합니다. 세션·조직 정책도 이 작업을 허용하며 리소스의 직접 허용이나 요청에 일치하는 명시적 거부는 없습니다.

- 10:00 UTC에 역할의 경계는 고객 관리형 정책 `ReportCap`을 가리킵니다. 기본 버전 `v1`이 이 읽기를 허용하고 서비스는 성공한 `GetObject` 요청을 기록합니다. 같은 역할이 보관용 객체를 요청하면 신원 정책의 허용이 있어도 `v1`에 해당하는 허용이 없으므로 이 예시에서는 거부됩니다.
- 10:15에 예정된 배포가 `ReportCap`의 기본 버전을 `v2`로 바꿉니다. 이 버전에서는 보관용 객체도 허용 범위에 들어갑니다. 경계 ARN과 신원 정책은 그대로입니다. 정책 차이로 읽을 수 있는 범위가 넓어졌음을 확인할 수 있습니다. 실제 읽기는 나중에 발생한 일치하는 S3 이벤트로 확인합니다.
- 변경 직후의 요청이라면 전파 시차를 고려합니다. IAM 변경이 여러 엔드포인트에 보이기까지 시간이 걸릴 수 있습니다. 관리 이벤트의 시각은 변경 작업의 시각이며 모든 엔드포인트가 새 버전을 평가하기 시작한 시점을 알려 주지는 않습니다.

## 3. 권한 경계 변경 수집·탐지·대응

1. **요청을 찾습니다.** 계정, UTC 시각, 요청 ID와 이벤트 ID, 작업, 리소스, 보이는 경우 역할 세션 ARN과 발급 역할, 서비스 결과를 기록합니다. 원본 `userIdentity`, `requestParameters`, 존재하는 `errorCode`와 `errorMessage`를 읽습니다. CloudTrail 이벤트 기록은 관리 이벤트를 대상으로 합니다. S3 `GetObject`를 조사하려면 트레일이나 이벤트 데이터 스토어에서 해당 리소스와 시간 구간의 객체 데이터 이벤트를 수집해야 합니다. 로그가 없으면 선택 조건, 계정, 보존과 전달부터 확인합니다.
2. **당시 구성을 복원합니다.** IAM 관리 이벤트에서 `eventSource = iam.amazonaws.com`을 검색합니다. 역할에 경계를 지정한 `CreateRole`, `PutRolePermissionsBoundary`, `DeleteRolePermissionsBoundary`를 확인합니다. 정책 버전 관련 이벤트는 `CreatePolicyVersion`과 `SetDefaultPolicyVersion`입니다. 새 버전을 만들면서 기본값으로 지정할 수도 있으므로 실제 적용 여부를 확인합니다. 승인된 시점별 구성 사본, 버전별 문서, 변경 기록으로 기존 연결 상태와 기본 버전을 복원합니다. 현재 조회값만으로 과거 상태를 알 수 없습니다.
3. **영향을 평가합니다.** 변경 전후의 작업, 리소스, 조건을 비교합니다. 현재 해당 ARN을 경계로 쓰는 대상을 찾을 때는 읽기 전용 IAM 작업 `ListEntitiesForPolicy`에 `PolicyUsageFilter=PermissionsBoundary`를 사용합니다. 해당 정책에 대한 `iam:ListEntitiesForPolicy` 승인과 페이지 전체 조회가 필요합니다. 과거 적용 범위는 당시 구성 목록으로 확인합니다. 승인 기록과 후속 요청을 대조하세요. S3 거부 메시지에는 여러 차단 요인 중 정책 유형 하나만 표시될 수도 있습니다.

보호 대상 역할의 경계 삭제·교체와 공유 경계 정책의 예상 밖 기본 버전 변경을 감시합니다. 실패한 변경 시도, 확인된 구성 변경, 관측된 접근을 구분하고 승인된 배포 기록과 대조합니다. 승인되지 않은 변경이라면 양쪽 버전과 관리 이벤트 원본을 보존하고 영향을 받은 역할과 세션을 파악해 승인된 구성 복원을 조율하세요. 공유 경계의 연결 또는 적용 버전을 변경할 수 있는 주체를 제한합니다. 성공한 후속 요청은 수집 범위 안에서 해당 리소스에 그 작업이 발생했다는 근거로 사용합니다.

## 4. 승인 범위 내 오프라인 실습

[aws-iam-boundary-lab.py 다운로드]({{ '/assets/labs/aws-iam-boundary-lab.py' | relative_url }}){: download="aws-iam-boundary-lab.py"} 후 자신의 작업 공간에서 Python 3.8 이상으로 실행합니다. 가상 사례 8개에는 어느 정책 문이 일치했는지 미리 정리돼 있습니다. 스크립트는 정책 해석과 별도로 관측된 서비스 결과를 출력합니다. AWS 정책 JSON을 평가하거나 AWS에 접속하지 않습니다.

```bash
python3 aws-iam-boundary-lab.py
```

정상 출력은 `PASS 8/8 synthetic boundary cases`입니다. 사례 02에서는 경계가 보관용 객체 읽기를 허용하지 않습니다. 사례 04에서는 바뀐 기본 버전이 허용하지만 서비스 결과가 관측되지 않았습니다. 사례 05에는 거부 기록이 있어도 당시 버전을 알 수 없습니다. 사례 07에서 리소스 정책을 통한 경로는 추가 검토가 필요합니다. 실패 판별을 확인하려면 스크립트 복사본을 만들어 사례 02의 기대 정책 결과를 `boundary_allow_missing`에서 `identity_path_allows`로 바꾸세요. 복사본은 사례 02에서 종료 코드 1을 반환해야 합니다. 그대로 통과하면 수정한 파일 이름과 기대 결과를 확인하세요.

**검증 범위.** Python 3.12.16에서 가상 사례와 실패 대조군을 실행했습니다. AWS 동작과 API 필드는 공식 문서에서 확인했습니다. AWS 계정, 서비스 호출, 설정 변경, 시뮬레이션 API는 실행하지 않았습니다.

## 5. 확인 문제와 해설

1. **신원 정책에 허용이 없을 때 경계의 허용만으로 접근할 수 있나요?** 경계만으로 권한을 부여할 수 없습니다. 별도의 리소스 정책 경로가 있다면 따로 확인합니다.
2. **경계 ARN이 같으면 조사를 마쳐도 되나요?** 요청 시점에 적용된 버전과 문서, 해당 요청과 다른 제어 정책을 확인합니다.
3. **복원한 정책 버전이 읽기를 허용합니다. 실제로 객체를 다운로드했나요?** 범위가 맞는 S3 요청 기록과 필요한 경우 후속 전송 증거를 찾으세요. 정책 분석으로 확인하는 것은 평가 조건 안에서 접근할 가능성입니다.

사례 8개에서 경계 연결 상태, 기본 버전, 정책 해석, 관측된 서비스 결과를 구분하고, 사례 05에서 빠진 증거를 설명하면 학습을 마친 것입니다.

## 공식 참고자료

검토일은 2026-12-09입니다. 검토 시점의 공개 AWS IAM·CloudTrail 문서를 기준으로 했습니다. 본문 시각은 가상 사례입니다.

- [AWS IAM · 권한 경계](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html)와 [정책 평가](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html)
- [AWS IAM · 관리형 정책 버전](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_managed-versioning.html), [ListEntitiesForPolicy](https://docs.aws.amazon.com/IAM/latest/APIReference/API_ListEntitiesForPolicy.html), [IAM 변경 전파](https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot.html)
- [AWS IAM · CloudTrail 통합](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html), [CloudTrail 이벤트 필드](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html), [S3 거부 메시지](https://docs.aws.amazon.com/AmazonS3/latest/userguide/troubleshoot-403-errors.html)
- [AWS S3 · S3 객체 데이터 이벤트](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)
