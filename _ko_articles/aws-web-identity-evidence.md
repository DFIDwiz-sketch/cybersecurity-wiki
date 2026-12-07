---
title: "AWS 웹 자격 증명 조사 · EKS 서비스 계정부터 API 호출까지"
description: "IRSA에 쓰인 OIDC 주체를 AWS STS 발급 기록과 이후 CloudTrail API 이벤트에 연결합니다."
category: cloud
tags: [AWS, EKS, IAM, OIDC, CloudTrail, Blue Team, DFIR]
level: Beginner
updated: "2026-12-07"
translation_url: /wiki/aws-web-identity-evidence/
---

**학습 경로** · [쿠버네티스 서비스 계정]({{ '/ko/wiki/kubernetes-service-account-evidence/' | relative_url }}) → 웹 자격 증명 연동 → [AWS IAM 역할 조사]({{ '/ko/wiki/aws-iam-role-evidence/' | relative_url }}).

CloudTrail에 `ReportsReader` 역할로 S3를 호출한 기록이 있습니다. 어느 워크로드가 이 역할 세션을 발급받았을까요? Amazon EKS의 **서비스 계정용 IAM 역할(IRSA)**은 **OpenID Connect(OIDC)**를 통해 쿠버네티스 서비스 계정을 IAM 역할에 연결합니다. 워크로드는 서명된 토큰을 제시하고 AWS Security Token Service(**STS**)에서 임시 AWS 자격 증명을 받을 수 있습니다. 토큰에 표시된 주체, 자격 증명 발급, 이후 권한 사용을 각각 확인해야 합니다.

## 신뢰가 이어지는 순서

1. Pod는 쿠버네티스 서비스 계정을 사용합니다. 해당 자격 증명 공급자를 사용하는 호환 SDK는 Pod에 투영된 서비스 계정 토큰을 읽을 수 있습니다. 토큰의 클레임에는 발급자(`iss`), 주체(`sub`), 대상(`aud`), 만료 시각 등이 담깁니다. IRSA의 주체는 예를 들어 `system:serviceaccount:reporting:reader`입니다. 같은 서비스 계정을 쓰는 여러 Pod가 이 주체를 공유할 수 있습니다.
2. STS는 웹 자격 증명 토큰을 검증하고 IAM 역할의 신뢰 정책을 평가합니다. 일반적인 IRSA 정책은 클러스터의 IAM OIDC 공급자를 연동 주체로 지정하고, 대상을 `sts.amazonaws.com`으로, 주체를 승인된 네임스페이스와 서비스 계정으로 제한합니다. 신뢰 정책은 누가 역할을 받을 수 있는지 결정합니다. 세션에 적용되는 정책은 발급된 자격 증명으로 무엇을 할 수 있는지 결정합니다.
3. 발급이 성공하면 클라이언트는 임시 자격 증명으로 AWS API를 호출할 수 있습니다. 유효한 세션도 IAM·리소스·조직 정책에 따라 호출을 거부당할 수 있습니다. SDK 설정에 따라 Pod가 다른 자격 증명 공급자를 사용할 수도 있습니다. 서비스 계정의 주석만으로 판단하지 말고 관측된 세션을 확인하세요.

<figure>
  <img src="{{ '/assets/diagrams/aws-web-identity-ko.svg' | relative_url }}" alt="EKS Pod가 서비스 계정 토큰을 STS에 제시합니다. STS가 역할 신뢰를 평가해 임시 자격 증명을 발급합니다. CloudTrail에서 자격 증명 식별자와 세션 범위로 발급과 API 사용을 연결합니다.">
  <figcaption>OIDC 주체는 발급 기록에서 확인합니다. 해당 주체와 API 호출의 관계는 발급과 사용을 대조한 뒤 판단합니다.</figcaption>
</figure>

| 기록 | 답해 주는 질문 | 한계 |
|---|---|---|
| EKS 워크로드와 서비스 계정 | 어느 클러스터·네임스페이스·서비스 계정·Pod UID가 대상이었나요? | 주체가 공유되면 토큰 주체만으로 Pod를 하나로 특정할 수 없습니다. |
| STS `AssumeRoleWithWebIdentity` | 발급 여부와 AWS가 기록한 공급자·역할·주체는 무엇인가요? | 발급만으로 리소스 접근은 확인되지 않습니다. |
| 이후 `AssumedRole` 이벤트 | 어느 임시 세션의 API 호출이었으며 기록상 성공했나요? | 일부 필드가 빠질 수 있습니다. S3 객체 작업에는 별도 데이터 이벤트 수집이 필요합니다. |
| EKS Pod Identity | Pod Identity Agent와 EKS Auth API를 거치는 별도의 자격 증명 경로입니다. | EKS에서 쓴 역할이라고 모두 IRSA 발급과 연결되지는 않습니다. |

## 정상 연결과 조사할 차이

가상 배포에서 `reporting:reader` 서비스 계정은 `ReportsReader/batch`를 발급받습니다. AWS 공개 예제의 스키마에는 `userIdentity.type=WebIdentityUser`, `requestParameters.roleArn`, `responseElements.subjectFromWebIdentityToken`, `responseElements.audience`, `responseElements.assumedRoleUser`와 자격 증명의 액세스 키 ID가 들어 있습니다. 값이 있다면 발급의 `responseElements.credentials.accessKeyId`와 사용의 `userIdentity.accessKeyId`를 대조하세요. 역할·계정, 세션 ARN 또는 주체, 발급부터 만료까지의 시간 범위도 확인합니다. 예시는 동일한 직접 세션에 한정됩니다. 역할 체이닝은 후속 역할 발급부터 다시 연결해야 합니다. 요청 ID와 이벤트 ID는 중복 제거에 보존합니다. 서로 다른 API의 ID가 같을 것으로 기대하면 안 됩니다.

별도 발급에서 같은 세션 이름을 쓰는데 주체가 `staging:reader`로 나왔다고 가정합니다. 세션 이름으로는 두 발급을 구분할 수 없습니다. 주체 조건이 지나치게 넓으면 의도와 다른 네임스페이스의 워크로드가 역할을 받을 수 있습니다. 승인된 변경이나 다른 허용 공급자일 가능성도 확인하세요. 공급자·대상·주체·역할 조합을 승인 목록과 대조하고, 특정 Pod로 판단하기 전에 역할 신뢰 정책 변경과 워크로드 및 서비스 계정 이력을 확인합니다.

## 수집·탐지·대응

- **발급을 확보합니다.** CloudTrail 관리 이벤트에서 `sts.amazonaws.com / AssumeRoleWithWebIdentity`를 찾습니다. 이벤트 시각, 계정, STS 리전·엔드포인트 맥락, 오류, 연동 주체, 역할과 토큰 주체·대상, 기록된 만료 시각을 보존합니다. AWS에 따르면 형식이 맞지 않거나 충분히 유효하지 않은 일부 비인증 STS 요청은 기록에서 빠질 수 있습니다. 오류는 기록된 요청의 실패를 가리키지만, 이벤트가 없으면 결과도 미확인입니다.
- **무엇을 했는지 확인합니다.** 후속 API와 리소스, 오류 여부, 세션 발급 역할과 액세스 키 ID를 확보합니다. 세션 발급자 또는 ARN에서 역할 계정을 확인하세요. 리소스를 보유한 계정은 다를 수 있습니다. S3 `GetObject`를 찾을 때는 해당 시점의 데이터 이벤트 선택기가 버킷과 객체 범위를 포함했는지 확인합니다. 수집되지 않는 작업은 기록 부재만으로 없었다고 판단할 수 없습니다. ARN이나 세션 이름만 있다면 후보로 둡니다.
- **근거가 있는 차이를 조사합니다.** 승인되지 않은 공급자·주체·대상·역할 조합의 발급 성공을 검토 대상으로 삼습니다. 역할 신뢰 정책과 공급자 설정 변경을 확인하고, 가능하면 Pod UID와 쿠버네티스 감사 기록을 보존합니다. 확인한 세션으로 후속 호출 범위를 좁히세요. 향후 발급을 막도록 신뢰 정책을 바꾸는 조치와 이미 발급된 세션의 차단을 각각 확인합니다. 원본 토큰, 세션 토큰, 비밀 키는 민감하므로 공개 실습 자료나 조사용 공유본에 넣지 않습니다.

## 오프라인 실습 · 발급과 사용 연결하기

승인된 학습 디렉터리에 [review-sessions.py]({{ '/assets/labs/aws-web-identity-evidence/review-sessions.py' | relative_url }}){: download="review-sessions.py"}를 내려받고 Python 3.8 이상으로 실행합니다. 스크립트 안의 데이터는 정규화한 가상 기록입니다. 키 라벨은 자리표시자이며 시각은 가상 시계의 초 단위입니다. AWS에는 연결하지 않습니다.

```sh
python3 review-sessions.py
```

| 사례 | 기대 결과 | 해석 |
|---|---|---|
| normal-read / downstream-denied | `linked/success` / `linked/denied` | 두 사례 모두 발급은 연결됩니다. API 결과는 각각 다릅니다. |
| different-namespace | `linked-unexpected-subject/success` | 연결된 세션이 실습 기준과 다른 주체에서 발급됐습니다. |
| reused-name-only / single-candidate | `session-name-ambiguous` / `session-name-candidate` | 관측 후보가 하나여도 세션 이름만으로 확정할 수 없습니다. |
| different-account / out-of-window / denied-issuance | `issuance-unresolved` | 계정 불일치, 만료 시점, 실패한 발급은 연결 근거가 될 수 없습니다. |

오류가 나면 파일명과 Python 버전을 확인하세요. 도구는 기대와 다른 판정에서 0이 아닌 종료 코드를 반환합니다. **검증 범위** · 클라우드 Linux의 Python 3.12에서 가상 사례 8건을 실행했습니다. AWS STS·EKS·CloudTrail은 공식 문서 검토 범위입니다.

## 확인 문제와 완료 기준

1. **두 세션에 같은 이름이 있으면 두 API 호출을 첫 발급에 연결해도 될까요?** 가능한 경우 고유 자격 증명 식별자를 사용하고 역할 범위와 유효 시간도 대조합니다.
2. **이후 API의 `AccessDenied`는 STS가 실패했다는 뜻인가요?** 해당 API 요청이 거부됐다는 뜻입니다. 앞선 STS 발급은 성공했을 수 있습니다.
3. **OIDC 주체로 정확한 Pod를 알 수 있나요?** 이 예에서는 서비스 계정까지 식별됩니다. 정확한 워크로드와 Pod UID는 클러스터 기록에서 대조합니다.

여덟 판정을 설명하고, 직접 발급과 사용을 연결하는 증거 및 S3 객체 접근 부재를 해석하는 데 필요한 선택기를 말할 수 있으면 실습을 마친 것입니다.

## 공식 참고자료

2026년 12월 7일 검토. 현재 AWS IRSA와 CloudTrail 문서를 기준으로 했으며, 2024년 7월의 공개 STS 예제는 필드 모양을 이해하는 자료로 사용했습니다.

- [AWS STS API](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html) · [IAM·STS CloudTrail 기록](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html)
- [IRSA 개요](https://docs.aws.amazon.com/eks/latest/userguide/iam-roles-for-service-accounts.html) · [IRSA 신뢰 조건](https://docs.aws.amazon.com/eks/latest/userguide/associate-service-account-role.html) · [EKS Pod Identity](https://docs.aws.amazon.com/eks/latest/userguide/pod-id-how-it-works.html)
- [CloudTrail userIdentity](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html) · [CloudTrail 데이터 이벤트](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html)
