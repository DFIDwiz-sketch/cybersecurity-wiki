---
title: "AWS IAM 액세스 키의 마지막 사용 · 직접 호출과 STS 세션 추적하기"
description: "자격 증명 보고서의 시각과 장기 키 ID를 읽고 CloudTrail·STS 기록을 오프라인 사례 12건으로 연결합니다."
category: cloud
tags: [AWS, IAM, CloudTrail, STS, Blue Team, DFIR]
level: Beginner
updated: "2026-12-17"
translation_url: /wiki/aws-iam-access-key-last-used-evidence/
---

**학습 경로** · [IAM 역할과 세션 기초]({{ '/ko/wiki/aws-iam-role-evidence/' | relative_url }}) → 액세스 키의 마지막 사용 증거 → [STS 출처 식별]({{ '/ko/wiki/aws-sts-source-identity-evidence/' | relative_url }})과 [S3 데이터 이벤트 선택기]({{ '/ko/wiki/cloudtrail-s3-selector-evidence/' | relative_url }}).

서비스 담당자가 장기 액세스 키를 더 이상 쓰지 않는다고 합니다. IAM에서는 키가 여전히 활성 상태이고, 자격 증명 보고서에는 오래전 사용 시각이 들어 있습니다. 먼저 정확한 키 ID와 보고서 생성 시각을 확인하세요. 이후 CloudTrail로 개별 요청을 확인하고, 그 키로 발급한 임시 자격 증명이 별도 키 ID로 사용됐는지 확인합니다.

## 어떤 증거를 읽나요?

장기 **IAM 액세스 키**는 액세스 키 ID와 비밀 액세스 키로 구성됩니다. ID는 자격 증명을 식별하고 비밀 키는 AWS 요청에 서명하는 데 사용합니다. 조사에는 비밀 값을 수집하지 않습니다. **AWS STS**가 발급한 임시 자격 증명에는 별도의 키 ID, 비밀 키, 세션 토큰과 만료 시각이 있습니다. 임시 자격 증명으로 서명한 요청의 CloudTrail 레코드에 키 ID 필드가 있으면 임시 키 ID가 기록됩니다. 콘솔 암호와 마지막 콘솔 로그인 기록은 프로그램이 쓰는 액세스 키와 구분합니다.

| 자료 | 보여 주는 내용 | 함께 확인할 항목 |
| --- | --- | --- |
| IAM `ListAccessKeys` | 지정한 IAM 사용자의 키 ID, 상태, 생성 정보 | 계정과 사용자를 명시합니다. 활성 상태여도 사용하지 않거나, 반대로 업무에 필요한 키일 수 있습니다 |
| 자격 증명 보고서 | 계정 단위 CSV. 번호가 붙은 키 슬롯별 최근 사용 시각, 서비스, 리전 | 다운로드 시각과 `GeneratedTime`을 따로 보존합니다. 슬롯 번호로 키 ID를 판단할 수 없습니다 |
| `GetAccessKeyLastUsed` | 키 ID 하나의 IAM 요약. 해당하는 경우 `LastUsedDate`, `ServiceName`, `Region` | API 동작, 자원, 결과는 개별 이벤트로 확인합니다 |
| CloudTrail | 수집 범위에 드는 계정·리전·이벤트 범주·기간의 API 활동 | 원본 `userIdentity`와 이벤트 필드를 읽습니다. 키 ID가 없거나 빈 문자열인 레코드도 있습니다 |

보고서를 요청하면 최근 4시간 이내에 생성된 스냅샷을 다시 받을 수 있습니다. AWS 문서에 따르면 같은 키를 15분 구간 안에 여러 번 사용했을 때 보고서의 마지막 사용 필드에는 그 구간의 첫 사용이 기록됩니다. 이 시각을 개별 요청 시각처럼 해석하거나 한 서비스·리전의 값으로 다른 요청을 배제하면 안 됩니다. 빈 값이나 `N/A`는 키 자체가 없거나 추적한 사용이 없는 경우, 또는 2015년 4월 22일 추적 시작 이전의 사용을 가리킬 수 있습니다. 보고서의 리전 필드는 사용 날짜가 있어도 서비스 특성 때문에 `N/A`일 수 있습니다. 키별 API의 `LastUsedDate`는 null이거나 클라이언트 출력에서 생략될 수 있습니다. 조회에 실패한 경우는 정상적으로 받은 응답의 빈 필드와 구분하세요.

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/aws-iam-access-key-last-used-evidence.ko.svg' | relative_url }}" width="360" height="418" style="max-width:100%;height:auto" alt="IAM 계정, 키 ID와 보고서 생성 시각을 확인합니다. CloudTrail에서 직접 호출을 찾습니다. STS 발급이 성공했다면 원래의 서명 키와 발급된 임시 키를 연결해 세션 호출과 로그 범위를 확인합니다.">
  <figcaption>마지막 사용 요약으로 조사 범위를 잡고, 요청과 발급 기록으로 호출 단위 타임라인을 만듭니다.</figcaption>
</figure>

## 정상적인 배치 작업 따라가기

1. 가상 계정에서 IAM 사용자 `batch-reader`에게 장기 키 `TRAIN-OLD`가 있습니다. 자격 증명 보고서는 UTC 09:30에 생성됐고 09:01이 마지막 사용 시각으로 표시됩니다. 보고서는 10:00에 받았습니다. 인벤토리와 키별 조회를 대조해 조사 대상 키를 확정합니다.
2. CloudTrail에 09:01의 `DescribeInstances`가 `userIdentity.accessKeyId=TRAIN-OLD`로 기록됩니다. 09:02에는 같은 키가 서명한 `AssumeRole` 요청이 성공합니다. 원본 발급 기록에 `responseElements.credentials.accessKeyId`와 만료 시각이 있으면 보존합니다. 이 예에서 보고서 생성 역할의 임시 키는 `TRAIN-TEMP`입니다. 일반 읽기 전용 호출은 응답 요소가 null일 수 있습니다. AWS는 `AssumeRole`에 예외를 적용해 비밀 액세스 키를 제외한 응답 정보를 남긴다고 설명합니다. STS 원본 응답의 사본은 조사 범위로 제한합니다.
3. 09:07에 보존된 S3 `GetObject` 데이터 이벤트에는 `TRAIN-TEMP`와 맡은 역할이 나타납니다. 발급된 키 ID가 정확히 일치하는지 확인하고, 발생 시각과 계정·역할·발급 맥락을 함께 대조합니다. 올바른 리전에서 CloudTrail 이벤트 기록을 조회하면 관련 관리 이벤트를 찾을 수 있습니다. 객체 수준의 데이터 이벤트는 해당 자원에 맞춰 수집해야 합니다. 보고서의 09:01 값으로 이후 호출을 배제할 수 없습니다.
4. 승인 티켓과 워크로드 실행 로그를 보면 이 호출이 예약된 배치 작업과 맞습니다. 나중에 받은 보고서는 다른 최근 서비스를 요약할 수 있으므로, 당시 알고 있던 사실을 재구성할 수 있도록 원본 보고서와 이벤트 타임라인을 보존합니다.

계정 간 호출은 호출자 계정과 이벤트 수신 계정, 역할 계정을 따로 기록합니다. 관련 양쪽의 자료를 확보하고 이벤트 메타데이터로 사본을 확인할 수 있을 때 중복을 제거하세요. 세션 이름은 재사용될 수 있습니다. 발급된 키 ID가 없어서 역할 세션 ARN이나 출처 식별 값, 시각만으로 맞췄다면 잠정 후보로 표시합니다.

## 블루팀의 수집·탐지·대응

1. **키 인벤토리부터 확인합니다.** 계정, IAM 사용자, 키 ID, 상태와 생성 시각을 남기고 보고서 생성 시각과 키별 조회 시각을 구분합니다. IAM 보고서는 정해진 종류의 자격 증명만 포함하므로 서비스별 자격 증명은 별도 조사 대상으로 잡습니다. 담당자, 승인된 작업, 평소 사용 주기와 리전을 확인하고 월말 처리처럼 빈도가 낮은 작업도 포함되는 기간을 검토합니다.
2. **로그가 어디까지 있는지 확인합니다.** CloudTrail 이벤트 기록은 계정과 리전별로 최근 최대 90일의 관리 이벤트를 보여 줍니다. 전역·리전 엔드포인트를 사용하는 서비스에서는 실제 이벤트가 기록된 리전도 확인하세요. 더 오래된 기록이나 자원 데이터 이벤트가 필요하면 당시의 아카이브 트레일이나 이벤트 데이터 스토어, 선택기, 전달·보존 상태를 대조합니다. `eventID`, `eventTime`, `eventSource`, `eventName`, `awsRegion`, `recipientAccountId`, 주체·자원 정보와 가능한 `errorCode`를 보존합니다. 서비스 문맥에 따라 거부와 성공의 영향을 구분합니다.
3. **예상과 다른 사용의 근거를 조사합니다.** 키 ID가 정확하게 일치하는 기록을 작업 일정, 출발 네트워크와 배포 기록에 맞춰 봅니다. 유출된 키로 직접 API를 호출하거나, 정책이 허용하는 STS 발급을 담당자가 의도하지 않은 방식으로 수행할 수 있습니다. 실행 환경이나 프록시 변경으로 IP·User-Agent가 달라지기도 합니다. 워크로드 신원과 로그, 승인 기록으로 뒷받침하세요. STS 성공은 발급을 보여 줍니다. 실제 역할 사용은 발급된 키 ID로 서명된 후속 호출을 보고 판단합니다.
4. **장기 키와 임시 세션의 접근을 각각 확인합니다.** 유출이 확인되면 자원 담당자와 증거를 보존하고 사고 대응 절차로 장기 키를 비활성화하거나 교체합니다. 이미 발급된 임시 세션은 별도로 조사하고 필요하면 해당 세션 유형에 맞는 AWS 접근 제한을 적용합니다. 원래 키가 비활성 상태여도 기존 역할 세션에 대한 조치가 필요할 수 있습니다. 조치 후에는 실제 접근 결정과 워크로드 상태를 확인합니다. 지원되는 워크로드에는 역할이나 연동으로 발급받는 임시 자격 증명을 우선합니다.

### 선택 사항 · 읽기 전용 조회

승인된 AWS 계정에서 `iam:GetAccessKeyLastUsed` 권한이 있는 AWS CLI v2 조사 프로필로 실행합니다. 아래 자리표시자는 실행 가능한 키 ID가 아닙니다. 승인된 인벤토리의 키 ID만 사용하세요. 지정한 IAM 사용자의 키 목록은 필요할 때 `iam:ListAccessKeys` 권한으로 확보합니다. 관리 이벤트는 `cloudtrail:LookupEvents` 권한이 있을 때 `LookupEvents`의 `AccessKeyId` 필터와 페이지 구분을 사용할 수 있습니다. 승인된 리전과 UTC 시간 범위로 조회하고, 데이터 이벤트는 해당 자원을 수집하도록 설정된 자료에서 검색합니다.

```bash
aws iam get-access-key-last-used \
  --profile approved-investigation \
  --access-key-id KEY_ID_FROM_APPROVED_INVENTORY
```

호출이 실패하면 프로필의 계정, 권한과 키 ID, 응답을 확인한 후 빈 값의 의미를 해석하세요. 이 조회에는 서명용 비밀 키를 넣지 않습니다. 명령은 AWS CLI 문서를 기준으로 검토했습니다.

## 승인된 오프라인 실습 · 증거 12건 판독하기

[Python 실습 파일 다운로드]({{ '/assets/labs/aws-iam-access-key-last-used-evidence.py' | relative_url }})를 받아 승인된 교육 환경에서 Python 3.10 이상으로 실행합니다. 가상 계정 하나의 단순화한 기록만 비교합니다. 수집 범위의 표시값은 조사자가 사전에 점검한 결과를 뜻합니다. 요약 시각은 값의 유무만 나타내고, 오류 표시가 없는 가상 이벤트를 성공으로 처리합니다. AWS에 요청을 보내거나 실제 JSON에서 서비스별 결과와 선택기 범위를 추론하지는 않습니다.

```bash
python3 aws-iam-access-key-last-used-evidence.py
```

장기 키로 한 요청이 거부됐을 때, 발급만 성공하고 세션 호출은 없을 때, 발급 기록 없는 임시 키가 보일 때, 데이터 이벤트 선택기가 없을 때의 결과를 먼저 예상하세요. 마지막 줄은 `12/12 matched`입니다. `no-use-observed`는 제공된 자료 안에서 대상 장기 키와 연결된 세션의 사용을 확인하지 못했다는 뜻입니다. 연결되지 않은 활동의 출처는 여전히 열려 있습니다. 결과가 다르면 계정 범위, 오류, 임시 키 ID·만료 시각과 수집 플래그를 점검합니다. 가상 사례 12건은 Python 3.12.16에서 실행했습니다. 실제 AWS CLI·IAM·STS·CloudTrail 동작은 문서로 검토했습니다.

## 확인 문제와 해설

1. **10:00에 보고서를 받았다면 09:48의 호출도 반영됐다고 볼 수 있나요?** `GeneratedTime`을 확인합니다. 더 일찍 만든 스냅샷을 다시 받은 것일 수 있고 반복 사용은 구간별로 요약됩니다.
2. **장기 키 ID가 들어 있는 거부 기록으로 무엇을 확인할 수 있나요?** 그 키 ID가 기록된 요청에 서비스가 거부 응답을 냈습니다. 자원과 오류 맥락을 살펴보고 성공한 요청과 구분합니다.
3. **원래 키로 검색하면 후속 역할 호출이 왜 빠지나요?** 후속 요청에는 발급된 키가 쓰입니다. 발급 이벤트를 세션 활동에 연결하고 그 세션이 동작한 계정·리전에서도 확인합니다.
4. **IAM 요약이 비거나 이벤트 기록에서 검색되지 않으면 키를 바로 제거해도 되나요?** 인벤토리, 관측 기간, 로그 수집 범위와 업무 소유자를 먼저 확인합니다. 사용 주기가 긴 작업도 대조한 후 변경 여부를 판단합니다.

**완료 기준** · 자료마다 보여 주는 범위를 설명하고 사례 12건을 재현합니다. 타임라인에서 장기 키의 직접 사용, 발급된 세션의 활동, 확인된 로그 공백을 각각 표시합니다.

## 공식 참고자료

2026년 12월 17일 검토. AWS 공식 문서는 현재 서비스 동작을 설명하며, 2015년 날짜는 마지막 사용 추적을 시작한 시점입니다.

- AWS IAM 사용 설명서 [자격 증명 보고서 생성](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_getting-report.html), [GetCredentialReport](https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetCredentialReport.html). 스냅샷 시각과 CSV 필드.
- AWS IAM API [ListAccessKeys](https://docs.aws.amazon.com/IAM/latest/APIReference/API_ListAccessKeys.html), [AccessKeyLastUsed](https://docs.aws.amazon.com/IAM/latest/APIReference/API_AccessKeyLastUsed.html), CLI v2 [get-access-key-last-used](https://docs.aws.amazon.com/cli/latest/reference/iam/get-access-key-last-used.html).
- AWS CloudTrail [이벤트 기록](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html), [LookupEvents](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html), [userIdentity](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html). 검색 범위와 이벤트 필드.
- AWS IAM 사용 설명서 [CloudTrail의 IAM·STS 호출 기록](https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html), [임시 자격 증명 접근 제한](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_disable-perms.html), [AWS 보안 자격 증명](https://docs.aws.amazon.com/IAM/latest/UserGuide/security-creds.html).
