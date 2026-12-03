---
title: "AWS STS 세션 태그 · 발급부터 리소스 접근까지 추적하기"
description: "가상 사례 아홉 건으로 태그의 출처, 역할 연쇄, 태그 기반 접근 조건을 조사합니다."
category: cloud
tags: [AWS, IAM, STS, Session Tags, ABAC, CloudTrail, Blue Team, DFIR]
level: Intermediate
updated: "2026-12-04"
translation_url: /wiki/aws-sts-session-tags-evidence/
---

두 AWS 세션의 역할과 세션 이름이 같습니다. 한 세션은 리소스를 읽었고 다른 세션은 AccessDenied를 받았습니다. 태그가 결과에 영향을 주었는지 어떻게 확인할까요? 속성의 출처, STS 발급 기록, 이후 API 요청을 차례로 확인하세요. 임시 자격 증명이 처음이라면 [AWS IAM 역할과 CloudTrail 조사]({{ '/ko/wiki/aws-iam-role-evidence/' | relative_url }})부터 읽어 보세요.

## 1. 속성 출처부터 리소스의 판정까지

**세션 태그**는 AWS 임시 자격 증명에 연결된 키–값 속성입니다. **역할 태그**는 IAM 역할 자체에 붙습니다. 페더레이션에서는 **ID 공급자(IdP)**가 세션 속성을 전달할 수 있으며, 지원되는 STS 작업에서는 호출자도 태그를 요청할 수 있습니다. **속성 기반 접근 제어(ABAC)**는 정책 조건에 이런 속성을 사용합니다. 예를 들어 호출자의 프로젝트와 대상 리소스의 프로젝트가 같은지 비교할 수 있습니다.

1. **속성 출처 확인.** IdP 매핑이나 호출자가 어떤 값을 보냈는지, 입력값을 변경할 권한이 누구에게 있었는지 확인합니다.
2. **세션 발급 확인.** STS가 역할 수임 요청을 평가합니다. 태그를 전달하려면 대상 역할의 신뢰 정책에서 적용되는 `sts:TagSession` 허용이 필요합니다. 어느 호출자와 계정에서 어떤 태그를 받아들이는지는 해당 정책과 조건을 검토합니다.
3. **리소스 요청 확인.** 발급된 세션으로 특정 작업을 요청하면 적용되는 정책이 작업과 리소스를 평가합니다. 지원되는 요청에서는 `aws:PrincipalTag/Project`로 세션 주체의 프로젝트 속성을 확인할 수 있습니다. 일치해도 충족하는 것은 해당 조건이며, 최종 접근 결정에는 적용되는 허용과 거부가 모두 영향을 줍니다.

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/aws-sts-session-tags-ko.svg' | relative_url }}" width="360" height="336" alt="ID 공급자나 호출자가 속성을 보냅니다. STS가 신뢰 정책을 검사해 세션을 발급하면, 이후 서비스가 적용 정책으로 리소스 요청을 평가합니다.">
  <figcaption>그림 1. 입력 속성, 세션 발급, 이후 작업 결과의 증거를 각각 보존하세요.</figcaption>
</figure>

## 2. 어떤 태그인지 구분하기

| 항목 | 적용되는 위치 | 조사에서 볼 내용 |
| --- | --- | --- |
| `aws:RequestTag/Project` | 프로젝트 태그를 전달하려는 요청 | 발급 시 요청한 값 |
| `aws:TagKeys` | 요청한 태그 키의 집합 | 허용되는 키와 필수 키의 실제 존재 여부 |
| `sts:TransitiveTagKeys` | 역할 연쇄에서 이어가도록 지정한 태그 키 | 다음 역할 세션에 전달할 수 있었던 속성 |
| `aws:PrincipalTag/Project` | 정책을 평가할 때의 호출 주체 | 해당 단계에서 유효한 속성 |
| `aws:ResourceTag/Project` | 해당 조건을 지원하는 리소스 요청 | 당시의 리소스 태그와 해당 작업의 조건 지원 여부 |
| `SourceIdentity` | 별도로 설정하는 세션 신원 속성 | [SourceIdentity 조사]({{ '/ko/wiki/aws-sts-source-identity-evidence/' | relative_url }})의 절차로 출처 확인 |

전이 가능 태그는 다음 역할 세션까지 이어질 수 있습니다. 일반 세션 태그는 기본적으로 역할 연쇄에 전달되지 않습니다. 전달한 세션 태그가 역할 태그와 같은 키라면 역할 태그 값을 덮을 수 있습니다. 이미 상속된 키를 요청에서 다시 지정하면 STS API가 실패를 반환합니다. AWS는 상속된 태그가 대상 역할의 신뢰 정책 평가 이후 일치하는 역할 리소스 태그 값을 대체할 수 있다고 설명합니다. 불일치를 해석하기 전에 태그의 출처와 평가 단계부터 확인하세요. AWS는 세션 태그 키의 대소문자를 보존하되 키 비교에서는 대소문자를 구분하지 않으므로 키 표기 규칙을 통일하는 편이 좋습니다.

## 3. 정상 흐름과 의심 사례

**가상 정상 사례.** 승인된 IdP는 작업 계정을 `Project=atlas`로 매핑합니다. STS가 읽기 역할의 세션을 발급하고, 이후 같은 세션의 API 기록에 Atlas 리소스 읽기 성공이 남습니다. 승인된 매핑과 당시 신뢰 정책은 속성을 설명하고, 읽기 이벤트는 관측한 결과를 보여 줍니다.

**가상 조사 사례.** 민감한 읽기 역할에 예상 밖의 프로젝트 속성이나 새 전이 가능 키가 전달됩니다. 하류 정책이 신뢰하는 속성에 호출자가 영향을 줄 수 있다면 의도하지 않은 접근 허용이 발생할 수 있습니다. 입력 속성의 출처와 리소스 태그를 바꿀 수 있는 주체를 모두 조사하세요. 발급 기록에 보이는 요청 태그는 시도에 관한 증거입니다. 자격 증명 발급과 이후 API 성공까지 확인한 뒤 영향 범위를 보고하세요. 신뢰 정책은 태그를 보낼 주체, 키, 값과 전이 범위를 제한할 수 있습니다. `ForAllValues` 같은 집합 연산자로 키를 검사할 때는 값이 아예 없을 때의 동작과 필수 키의 존재 조건을 따로 검토합니다.

## 4. 수집하고 범위를 확인하기

1. STS 관리 이벤트에서 원본 계정, 대상 역할 ARN, 시각, 작업, 호출자, 요청 파라미터, 오류와 발급 응답을 보존하세요. 수집기에서 변환한 필드에 의존하기 전에 CloudTrail 원본을 확인합니다. AWS의 SAML 예시에서는 `requestParameters.principalTags`와 `transitiveTagKeys`가 보입니다. 작업과 수집 경로에 따라 필드 위치나 유무가 달라집니다.
2. 역할을 수임할 때마다 당시의 IdP 매핑, 신뢰 정책, 역할 태그와 전달·전이 속성을 대조하세요. 발급과 사용 기록에 액세스 키 ID가 둘 다 보이면 계정, 발급 역할, 시간과 함께 연결합니다. 재사용한 세션 이름만으로 동일 세션을 판단하기는 어렵습니다. 로그 접근을 제한하고 비밀 액세스 키와 세션 토큰은 수집하지 않습니다.
3. 객체 읽기 주장이 있다면 서비스와 리소스가 CloudTrail 데이터 이벤트 선택기에 포함되는지 먼저 확인하세요. S3 객체 읽기 같은 데이터 이벤트는 수집 구성에 따라 보입니다. 수집이 빠졌다면 읽기 결과는 미확인으로 남기세요. 태그 조건이 지원되는 작업인지와 [SCP]({{ '/ko/wiki/aws-scp-evaluation-evidence/' | relative_url }}) 등 다른 통제도 확인합니다.
4. 중요한 역할에서 승인된 태그 출처, 키, 값 또는 역할 연쇄가 달라지면 확인합니다. 발급 결과와 이후 작업을 대조하세요. 신뢰 정책을 바꾸기 전에 현재와 과거 정책을 보존합니다. 기존 임시 자격 증명의 영향을 고려해 클라우드 담당자와 대응하고, 승인된 테스트 환경에서 정상 허용과 거부를 다시 검증합니다.

## 5. 오프라인 방어 실습

승인된 환경에서 Python 3.9 이상을 사용합니다. [aws_sts_session_tags_lab.py]({{ '/assets/labs/aws_sts_session_tags_lab.py' | relative_url }})를 내려받아 실행하세요.

```bash
python3 aws_sts_session_tags_lab.py
```

가상의 기준은 신뢰하는 출처에서 전달된 `Project=atlas` 태그 하나입니다. 두 번째 확인에서는 이 속성과 리소스 프로젝트를 비교합니다. 입력 키의 표기는 통일돼 있습니다. 스크립트는 이 실습의 제한된 판단 절차를 검증합니다. AWS 정책 엔진, AWS API, 실제 CloudTrail은 공식 문서로 검토했습니다.

| 가상 사례 | 기대 결과 |
| --- | --- |
| 올바른 직접 태그 또는 상속 태그 | 발급 관측, 리소스 조건 일치 |
| 신뢰할 수 없는 출처, 잘못된 값, 키 누락 또는 추가 | 실습의 발급 조건 실패 |
| 요청 키와 상속 키가 충돌 | 리소스 조건을 평가하기 전 충돌 |
| 리소스의 프로젝트가 다름 | 발급 관측, 리소스 조건 불일치 |
| 발급 기록을 확보하지 못함 | 발급과 이후 결과 모두 미확인 |

Python 3.12.16에서 실행했고 `9 fictional cases passed`를 확인했습니다. 실행되지 않으면 파일명과 Python 버전을 확인하세요. 예상과 다르면 예외에 사례 이름이 표시됩니다. 실제 기록을 해석할 때는 속성이 없었던 경우와 로그가 수집되지 않은 경우를 구별하세요.

## 6. 확인 문제

1. **세션 이름이 같으면 두 작업을 연결해도 되나요?** 더 강한 자격 증명 식별값이나 발급 기록을 찾아 계정과 시간을 대조하세요.
2. **프로젝트 조건이 일치하면 접근이 허용됐나요?** 실제 API 결과와 다른 적용 정책을 확인해야 합니다.
3. **이미 상속된 키를 다시 요청하면 새 값이 덮어쓰나요?** AWS는 상속된 키를 다시 넘기면 실패한다고 설명합니다. 발급 이벤트에서 실제 결과를 확인하세요.

**완료 기준.** 가상 사례 아홉 건의 결과를 설명하고, 두 단계 역할 연쇄에서 속성 출처, 유효 태그, 리소스 요청 결과를 연결합니다. 기록 누락으로 결론을 내릴 수 없는 지점은 미확인으로 표시하세요.

## 공식 참고자료

2026-12-04에 AWS 온라인 문서를 검토했습니다. 실행한 버전과 검증 범위는 실습 절에 기록했습니다.

- [AWS IAM · STS 세션 태그](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_session-tags.html), [STS AssumeRole API](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html).
- [AWS IAM · 조건 연산자](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html), [전역 조건 키](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html).
- [AWS CloudTrail · userIdentity](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html), [데이터 이벤트 수집](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/logging-data-events-with-cloudtrail.html).
