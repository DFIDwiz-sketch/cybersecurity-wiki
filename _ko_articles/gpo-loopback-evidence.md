---
title: "그룹 정책 루프백 · 최종 사용자 설정의 출처 찾기"
description: "공용 Windows PC에서 일반 처리·병합·바꾸기를 구분하고 단말 증거와 오프라인 대조 사례 여덟 가지를 확인합니다."
category: active-directory
tags: [Active Directory, Group Policy, GPO, Loopback Processing, Windows Logs, Blue Team, DFIR]
level: Beginner
updated: "2026-12-03"
translation_url: /wiki/gpo-loopback-evidence/
---

같은 직원이 일반 업무용 PC에서는 직원용 화면을, 교육실 PC에서는 교육실 전용 화면을 봅니다. 사용자 계정의 위치가 바뀌지 않았어도 이런 차이가 생길 수 있습니다. **그룹 정책 루프백 처리**는 특정 컴퓨터에서 사용자 정책을 가져올 범위를 바꾸는 기능입니다. 결과를 설명하려면 같은 사용자와 컴퓨터를 기준으로 적용된 모드, 자격을 충족한 GPO, 단말의 처리 결과를 확인하세요.

## 1. 설정의 종류, 출처, 대상을 구분하기

**그룹 정책 개체(GPO)**는 컴퓨터 구성과 사용자 구성을 담을 수 있습니다. **링크**는 GPO를 사이트, 도메인 또는 조직 구성 단위(OU)에 연결합니다. OU는 관리자가 정책 범위를 구성하는 데 쓰는 Active Directory 컨테이너입니다. 링크는 적용 후보를 정하고, 상속·링크 상태와 순서·GPO 섹션 상태·보안 권한·WMI 필터가 실제 결과에 영향을 줍니다.

루프백 모드 자체는 **컴퓨터 정책**입니다. 그룹 정책 관리에서 컴퓨터 구성 → 정책 → 관리 템플릿 → 시스템 → 그룹 정책 아래의 **Configure user Group Policy loopback processing mode**에 해당합니다. 도메인에 가입한 컴퓨터에 이 모드가 적용되면 **사용자 설정**을 선택할 범위가 바뀝니다. 컴퓨터의 위치에서 가져온 사용자 설정도 해당 세션의 사용자에게 적용됩니다. GPO의 AD와 SYSVOL 구성은 [그룹 정책 적용 증거]({{ '/ko/wiki/gpo-application-evidence/' | relative_url }})에서 먼저 살펴볼 수 있습니다.

| 모드 | 적용 자격을 충족한 사용자 설정의 출처 | 사용자 설정이 충돌할 때 |
| --- | --- | --- |
| 일반(Normal) | 사용자 정책 범위에서 선택한 GPO | 일반 사용자 목록과 해당 설정의 처리 규칙에 따라 결과가 결정됩니다. |
| 병합(Merge) | 일반 사용자 목록을 먼저 처리하고, 컴퓨터의 정책 범위에서 선택한 GPO의 사용자 설정을 뒤에 처리 | 컴퓨터에서 도출한 목록에 같은 설정이 있으면 그 값이 우선합니다. |
| 바꾸기(Replace) | 컴퓨터의 정책 범위에서 선택한 GPO의 사용자 설정 | 이 사용자 정책 처리에서 일반 사용자 목록은 사용하지 않습니다. |

표는 같은 AD 포리스트에 속한 도메인 사용자와 컴퓨터를 기준으로, 후보의 적용 자격과 각 목록 내 우선순위를 이미 확인한 상태를 설명합니다. 컴퓨터에서 도출한 목록에 어떤 값이 없다면 그 목록에 설정 선언이 없다는 뜻입니다. 실제 화면은 다른 경로에서 주는 설정, 남아 있는 기본 설정 상태 또는 클라이언트 쪽 확장 기능의 처리에 따라 달라질 수 있습니다.

## 2. 교육실 PC에서 정상 로그온 따라가기

가상의 도메인에서 `Staff-Baseline`은 직원의 일반 사용자 범위에 있습니다. 설명을 위해 화면 레이블을 `Staff session`, 도움말을 `On`으로 지정했다고 가정합니다. `Room-Baseline`은 교육실 컴퓨터의 정책 범위에 있고, 사용자 구성에서 레이블을 `Training room`으로 지정하며 도움말은 설정하지 않습니다. 각 관련 섹션과 필터가 적용을 허용하고, 교육실 PC는 컴퓨터 정책으로 루프백 모드를 이미 적용한 상태입니다.

1. 일반 업무용 PC에서는 사용자 목록에 따라 `Staff session` 레이블과 도움말이 적용됩니다.
2. 교육실 PC의 **병합**에서는 컴퓨터에서 가져온 사용자 설정이 레이블 충돌에서 우선합니다. 교육실 목록이 도움말을 선언하지 않았으므로 직원 목록의 도움말 설정은 결과에 남습니다.
3. 교육실 PC의 **바꾸기**에서는 교육실 목록이 `Training room`을 지정합니다. 직원 목록에서는 도움말 설정을 가져오지 않습니다. 도움말 상태가 남아 있거나 다른 출처에서 설정될 수 있다면 실제 상태를 별도로 확인하세요.

<figure>
  <img src="{{ '/assets/diagrams/gpo-loopback-ko.svg' | relative_url }}" alt="일반 처리는 사용자 범위의 목록을 사용합니다. 병합은 사용자 목록 뒤에 컴퓨터 범위의 사용자 설정을 처리합니다. 바꾸기는 컴퓨터 범위의 사용자 설정만 사용합니다. 세 방식 모두 사용자 설정을 결정합니다.">
  <figcaption>모드마다 사용자 구성의 출처를 비교합니다. 모드를 결정하는 컴퓨터 정책은 별도로 평가합니다.</figcaption>
</figure>

## 3. 한 번의 정책 처리에 필요한 증거 수집하기

| 관측 위치 | 보존할 자료 | 알 수 있는 범위 |
| --- | --- | --- |
| 영향을 받은 Windows 단말 | 사용자·컴퓨터 식별 정보, UTC 수집·로그온 시각, 두 범위의 RSoP, 관련 ActivityID의 Group Policy Operational 이벤트 | 실제 컴퓨터 모드와 기록된 사용자 처리 결과를 보여 줍니다. 해당 사용자 세션과 처리 회차를 맞추세요. |
| AD/GPMC와 SYSVOL | 사용자·컴퓨터 개체 위치, GPO GUID, 링크, 섹션 상태, 필터, 위임, 관련 DC의 GPC·GPT 버전 | GPO가 왜 후보가 됐거나 제외됐는지와 관측 지점에서 볼 수 있었던 버전을 확인합니다. |
| 설정 또는 컴포넌트 | 승인된 읽기 전용 방법으로 최종 설정, 가능하면 적용 출처나 확장 기능 출력 확보 | Windows와 앱이 실제로 그 설정을 사용했는지 확인합니다. |

**RSoP**는 Resultant Set of Policy의 약자로, 기록된 정책 결과를 보여 줍니다. 영향을 받은 컴퓨터에서 사용자 보고서는 해당 사용자의 로그인 문맥으로 조회하세요. 컴퓨터 보고서나 다른 사용자의 결과를 조회할 때는 필요한 승인된 관리 권한을 사용합니다. 아래는 지원되는 도메인 가입 Windows에서 실행하는 Windows PowerShell 명령입니다. 수집 전에 정책 새로 고침을 강제하면 상태가 바뀔 수 있으므로 먼저 현재 결과를 보존하세요.

```powershell
gpresult /scope user /r
gpresult /scope computer /r
gpresult /h "$env:TEMP\gpo-loopback.html"
$log = 'Microsoft-Windows-GroupPolicy/Operational'
Get-WinEvent -ListLog $log | Select-Object LogName, IsEnabled, RecordCount
```

기존 보고서가 있으면 다른 파일명을 사용합니다. HTML 보고서에 내부 사용자 이름과 정책 세부 정보가 담길 수 있으므로 승인된 위치에 보관하세요. Operational 이벤트 XML에서 해당 회차의 `System/Correlation/@ActivityID`를 읽고 같은 단말에서 같은 ID로 기록된 이벤트를 모읍니다. 컴퓨터와 사용자 정책 처리, 이후 새로 고침의 ID는 다를 수 있습니다. 상관 ID와 함께 채널·시각·레코드 ID·단말을 기록하고, 시작·처리·종료 및 경고·오류 이벤트를 검토합니다. 로그가 꺼져 있거나 보존 기간이 지났거나 읽을 수 없다면 수집 공백을 남기세요. 이후 새로 고친 뒤에 뽑은 RSoP로 이전 회차를 대신할 수 없습니다.

컴퓨터의 **읽기(Read)** 권한과 관련 주체의 **그룹 정책 적용(Apply Group Policy)** 권한을 따로 확인하세요. 2016년 6월 MS16-072 변경 이후 지원되는 Windows는 컴퓨터의 보안 문맥에서 사용자 정책을 가져옵니다. 가져오는 주체와 설정이 적용되는 대상은 다릅니다. 특히 Microsoft 문서는 루프백 설정을 제공하는 GPO에서 컴퓨터 권한을 거부해 루프백의 사용자 설정을 필터링하려는 방식을 지원하지 않는다고 설명합니다. 권한 하나만으로 미적용을 추정하기보다 실제 결과와 설정 근거를 확인하세요.

## 4. 예상 밖의 적용 범위 조사하기

승인되지 않은 OU 이동, 링크 변경, 모드 변경이나 사용자 섹션 편집은 공용 PC 여러 대에서 사용자 설정을 바꿀 수 있습니다. 정상 배포에서도 같은 현상이 나타날 수 있습니다. 바꾸기에서는 일반 사용자 목록에만 선언됐던 통제가 해당 PC에서 그 출처를 잃을 수 있습니다. 병합에서는 일반 사용자 GPO를 수정한 기록이 없어도 충돌하는 값의 우선순위가 바뀔 수 있습니다. 이 현상만으로 정책 우회나 침해를 확정하지 마세요.

같은 승인된 테스트 사용자를 정상 기준 PC와 영향을 받은 PC에서 비교합니다. 사용자와 시각, 정책 버전을 비교할 수 있게 맞추세요. 사용자·컴퓨터 개체의 현재 및 과거 위치, 모드, 적용 자격을 충족한 목록, 이름을 지정한 DC의 버전, 승인 변경 내역을 확인합니다. 예상 밖의 출처는 수집 중인 AD·SYSVOL 감사 기록과 앱의 실제 결과로 대조합니다. 승인 구성을 복원하기 전에 링크, 버전과 단말 보고서를 보존하고 도메인 변경 또는 사고 대응 절차를 따르세요. 복원 후에는 범위를 정한 사용자·컴퓨터 조합에서 두 정책을 확인하고 과거 증거가 빠진 부분을 남깁니다.

## 5. 오프라인 대조 실습 여덟 가지 실행하기

[gpo_loopback_lab.py]({{ '/assets/labs/gpo_loopback_lab.py' | relative_url }})를 내려받아 소유하거나 승인받은 환경에서 실행하세요. Python 3만 있으면 됩니다. 두 목록은 적용 자격이 이미 확인된 가상 GPO를 낮은 우선순위부터 높은 순서로 정렬한 것입니다. 설정에는 설명을 위한 단일 값만 사용합니다. Windows 정책을 생성하거나 변경하지 않습니다.

```sh
python3 gpo_loopback_lab.py
```

| 사례 | 기대하는 판단 |
| --- | --- |
| G01–G03 | 일반·병합·바꾸기에서 레이블과 도움말이 어떻게 달라지는지 실행 전에 예측합니다. |
| G04–G05 | 컴퓨터에서 도출한 목록이 비어 있음을 관측했습니다. 병합에서는 일반 사용자 목록이 남고 바꾸기에서는 두 목록으로부터 적용할 선언이 없습니다. |
| G06 | 컴퓨터에서 도출한 목록에서 뒤에 오는 적용 가능 설정이 우선하며 결과에 GPO 출처가 표시됩니다. |
| G07–G08 | 목록을 수집하지 못했거나 모드를 모른다면 결과를 예측하기에 증거가 부족합니다. |

마지막에 `8 controls passed.`가 표시됩니다. 수정한 사례가 실패하면 유효 모드, `None`(증거를 얻지 못함)과 `[]`(관측한 목록이 비어 있음)의 차이, 각 목록의 처리 순서를 확인하세요. 합성 사례는 Linux의 Python 3.12.16에서 실행했습니다. Windows 명령과 동작은 Microsoft 문서로 검토했습니다. 링크의 적용 자격과 클라이언트 쪽 확장 기능을 평가하거나 도메인 가입 단말에서 정책을 실행하는 테스트는 실습에 포함하지 않았습니다.

## 6. 확인 문제와 완료 기준

1. **같은 직원인데 왜 PC마다 설정이 달라지나요?** 컴퓨터의 유효 모드가 다른 범위에서 사용자 설정을 선택할 수 있습니다. 두 컴퓨터의 모드와 같은 사용자의 정책 기록을 대조하세요.
2. **병합에서는 컴퓨터 쪽 목록이 사용자 쪽을 전부 대체하나요?** 같은 설정이 충돌할 때 컴퓨터에서 도출한 값이 우선합니다. 충돌하지 않는 사용자 설정은 남을 수 있습니다.
3. **내보낸 파일에 컴퓨터 쪽 데이터가 없으면 적용 가능한 목록이 비어 있나요?** 먼저 수집 범위와 단말의 처리 회차를 확인합니다. 자료가 누락된 경우와 목록이 비어 있음을 관측한 경우에 내릴 수 있는 결론은 다릅니다.

여덟 가지 실습 결과를 예측하고 두 목록의 역할을 설명할 수 있으면 완료입니다. 실제 설정 하나를 판단할 때 근거가 될 정책 출처와 단말 결과를 각각 한 가지씩 적어 보세요.

## 공식 참고자료

검토일은 2026-12-03입니다. 별도 표시가 없으면 지원되는 Windows 환경에 대한 안내입니다. 실제 조사에서는 배포된 Windows 빌드와 해당 설정을 처리하는 클라이언트 확장 기능을 확인하세요.

- Microsoft Learn. [Windows 그룹 정책 처리](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-processing) · [루프백 처리, KB 231287](https://learn.microsoft.com/en-us/troubleshoot/windows-server/group-policy/loopback-processing-of-group-policy).
- Microsoft Open Specifications. [MS-GPOL 정책 출처 모드](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpol/b5141776-8bf0-4cba-b3b9-0355b5983ab8) · [정책 적용 절차](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpol/595ec4ac-95eb-4d56-bec6-aed0e47fb202).
- Microsoft Learn. [컴퓨터 읽기 권한과 2016년 6월 동작 변경](https://learn.microsoft.com/en-us/troubleshoot/windows-server/group-policy/cannot-apply-user-gpo-when-computer-objects-dont-have-read-permissions).
- Microsoft Learn. [그룹 정책 문제 해결과 ActivityID](https://learn.microsoft.com/en-us/troubleshoot/windows-server/group-policy/applying-group-policy-troubleshooting-guidance) · [gpresult](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/gpresult) · [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent).

이전 학습 · [그룹 정책 적용 증거]({{ '/ko/wiki/gpo-application-evidence/' | relative_url }})  
다음 학습 · [AD 복제와 속성 변경 추적]({{ '/ko/wiki/ad-replication-change-evidence/' | relative_url }})
