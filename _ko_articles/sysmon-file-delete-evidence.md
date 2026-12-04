---
title: "Sysmon 파일 삭제 조사 · 삭제 이벤트와 보관본 구분하기"
description: "Sysmon 이벤트 23·26과 삭제 프로세스를 연결하고, 오프라인 실습으로 수집한 보관본을 검증합니다."
category: dfir
tags: [Windows Security, Sysmon, Windows Logs, File Auditing, Blue Team, DFIR]
level: Beginner
updated: "2026-12-05"
translation_url: /wiki/sysmon-file-delete-evidence/
---

Windows 엔드포인트에서 파일이 사라졌습니다. SIEM에는 삭제 기록이 있지만 대응팀에는 파일 원본의 바이트가 필요합니다. 삭제를 관측했는지, 어떤 프로세스가 삭제했는지, 보관본을 확보할 수 있는지를 각각 확인하세요.

## 1. 무엇이 기록되나요?

**Sysmon**은 Windows의 보안 관측 데이터를 만드는 공급자입니다. 설치된 서비스와 드라이버가 **Operational** 채널에 이벤트를 남기고, 실제로 적용한 이벤트 필터가 기록 범위를 정합니다. **FileDelete(23)**는 삭제된 파일의 내용 보관을 지원합니다. **FileDeleteDetected(26)**는 해당 이벤트에서는 파일을 저장하지 않고 삭제를 기록합니다. **보관 디렉터리**는 엔드포인트에 있는 접근 제한 폴더입니다. 전달된 이벤트 레코드에는 보관본의 바이트가 들어 있지 않습니다.

| 신호 | 확인 가능한 내용 | 추가 확인 |
|---|---|---|
| 이벤트 23과 `Archived=true` | 설치된 스키마에 이 필드가 있다면 Sysmon이 보관을 보고했습니다. | 해당 엔드포인트와 볼륨에서 실제 보관본을 확보해 검증합니다. |
| 이벤트 23에서 보관 필드가 없거나 false | 이벤트는 있지만 보관 성공이 확인되지 않았습니다. | 원본 XML, 설치 버전의 이벤트 정의, 필터, 로컬 자료를 확인합니다. |
| 이벤트 26 | Sysmon이 보관을 수반하지 않는 이벤트로 파일 삭제를 기록했습니다. | 승인된 백업이나 따로 보존한 파일 등 다른 출처를 조사합니다. |
| 로컬·중앙 검색 결과 없음 | 해당 검색에서 이벤트를 찾지 못했습니다. | 적용 규칙, 채널 보존, 사건 당시 수집 범위와 전달 상태를 대조합니다. |

Microsoft Sysinternals 문서에서 `ArchiveDirectory`는 볼륨 루트에 있는 디렉터리 이름이며 기본 이름은 `Sysmon`입니다. 제한된 ACL로 보호됩니다. 보관은 디스크를 많이 사용하거나 민감한 자료를 남길 수 있으므로 승인된 수집 범위와 저장 정책을 적용하세요. 채널의 이벤트가 남아 있는지와 실제 파일이 남아 있는지는 따로 확인합니다. Microsoft의 과거 스키마 예시에는 이벤트 23의 `Archived` 필드가 있습니다. 이름과 형식은 설치된 버전에서 확인하고 정규화할 때 이벤트 ID와 버전을 함께 보존하세요.

## 2. 정상 삭제 한 건 따라가기

![삭제 관측은 엔드포인트의 이벤트 채널에 남습니다. 보관 경로의 사본은 엔드포인트에 별도로 저장됩니다. 이벤트의 프로세스를 대조하고 수집한 파일의 해시를 확인합니다.]({{ '/assets/diagrams/sysmon-file-delete-evidence-ko.svg' | relative_url }})

*이벤트와 보관본은 수집 경로와 보존 기간이 다를 수 있습니다.*

가상의 테스트에서 승인된 애플리케이션 정리 작업이 작업 폴더의 일반 텍스트 파일을 삭제합니다. 검토된 정책에서 이 파일을 수집 범위에 포함했으므로 Sysmon이 이벤트 23을 기록합니다. 예시 스키마의 기록에는 컴퓨터 이름, UTC 시각, 프로세스 GUID, 실행 이미지 경로, 삭제 대상 경로, 설정에 따라 생성된 해시, 보관 플래그가 있습니다. 같은 엔드포인트에서 같은 프로세스 GUID로 이벤트 1이 수집됐는지 확인합니다. 명령과 부모 프로세스를 승인된 작업 및 애플리케이션 로그와 대조하세요. 이미지 이름만으로는 삭제 이유를 알 수 없습니다.

대응 담당자는 이벤트를 내보내고 해당 볼륨에서 승인된 보관본을 별도로 확보합니다. 파일의 출처를 남기고 수집한 바이트의 SHA-256을 계산하세요. 이벤트에도 사용할 수 있는 SHA-256 값이 있다면 비교할 수 있습니다. 해시가 맞으면 해당 해시 기준으로 바이트가 일치한다는 근거가 됩니다. 키보드를 조작한 사람을 식별하거나 이름이 같은 두 파일이 동일 객체임을 입증하지는 못합니다. 다르면 두 값을 보존한 뒤 선택한 사본, 이벤트, 시각과 해시 필드를 다시 확인하세요.

## 3. 증거 수집과 조사

1. **어디까지 기록됐는지 확인하세요.** 승인된 엔드포인트에서 현재 설정과 사건 당시 Sysmon 서비스·설정을 구분하세요. 설치 스키마, `FileDelete`·`FileDeleteDetected` 규칙, 로컬 채널 크기·보존 기간, 수집 지연을 확인합니다. 이벤트 16이 남아 있으면 Sysmon 설정 변경 시각의 단서가 됩니다. 이벤트 255는 Sysmon 오류를 나타낼 수 있지만 모든 공백을 설명하지는 않습니다. 중앙에서 결과가 없다면 원본 채널 자료와 전달 자료, 수집기 상태를 비교합니다. 공급자, 채널, 컴퓨터, 이벤트 ID·버전, UTC 시각, 레코드 ID를 확인하고 원본 XML을 보존한 뒤 `EventData`를 이름으로 추출하세요.
2. **프로세스를 연결하고 의도는 따로 판단하세요.** 양쪽 기록이 있다면 호스트와 `ProcessGuid`로 삭제 이벤트와 Sysmon 이벤트 1을 연결합니다. `ProcessId`와 대상 경로는 재사용될 수 있습니다. 계정과 부모 프로세스를 승인된 점검 일정과 대조하세요. 예상 밖의 관계라면 애플리케이션·보안 기록을 추가로 수집합니다. 침입자가 조사를 방해하려고 파일을 지울 수도 있고 정상 정리에서도 같은 이벤트가 나올 수 있습니다. 삭제만으로 오용 의도, 실행 또는 정보 탈취를 확정할 수 없습니다. 프로세스 증거는 [Sysmon 조사]({{ '/ko/wiki/sysmon-investigation/' | relative_url }}), 파일시스템 변경 확인은 [NTFS USN 저널]({{ '/ko/wiki/ntfs-usn-evidence/' | relative_url }})을 참고하세요.
3. **자료부터 보존한 뒤 누락 이유를 판단하세요.** 읽을 수 있는 채널이나 EVTX에서 이벤트를 내보낸 뒤 승인된 포렌식 수집 절차로 보관본을 요청합니다. 수집이 편하도록 보관 ACL을 변경하지 마세요. 수집 시각, 원본 볼륨, 출처, 사본 해시를 기록하고 접근이 통제된 곳에 보존하세요. 파일을 실행해서 확인하지 않습니다. 사본이 없다면 처음부터 보관 대상이 아니었는지, 보관 기록이 없는지, 보관이 보고됐지만 접근할 수 없는지, 아직 수집하지 않았는지를 나눠 기록하세요. 디스크 사용량 증가, 정리 작업, 권한 부족, 엔드포인트 격리 모두 영향을 줄 수 있습니다. 확인한 영향과 권한 증거를 토대로 차단 여부를 결정하세요.

다음 읽기 전용 예시는 Sysmon이 설치됐고 읽을 수 있는 채널에 이벤트가 보존된 승인된 Windows 호스트에 적용합니다. 최근 두 시간의 결과를 최대 100건까지 원본 XML로 표시합니다. 실제 사건 시각에 맞춰 조정하고 전체 증거는 승인된 내보내기 절차로 보존하세요. Windows 명령은 공식 문서로 검토했습니다.

~~~powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    Id = 23, 26
    StartTime = (Get-Date).AddHours(-2)
} -MaxEvents 100 | ForEach-Object { $_.ToXml() }
~~~

## 4. 승인된 오프라인 실습

<a href="{{ '/assets/labs/sysmon-file-delete-evidence/review-file-deletions.py' | relative_url }}" download>review-file-deletions.py</a>와 <a href="{{ '/assets/labs/sysmon-file-delete-evidence/file-deletions.json' | relative_url }}" download>file-deletions.json</a>을 같은 폴더에 내려받으세요. JSON은 가상의 정규화 기록이며 자료에 포함된 무해한 텍스트가 수집 파일을 대신합니다. 스크립트는 그 텍스트의 UTF-8 바이트를 해시합니다. Windows에 질의하거나 보관 디렉터리를 열지 않습니다. 실제 수집에서는 화면에 표시된 텍스트 대신 원본 파일 바이트를 해시하세요.

~~~sh
python3 review-file-deletions.py file-deletions.json
~~~

| 사례 | 기대 결과 | 판정 근거 |
|---|---|---|
| A | `archive-hash-match` | 보관이 보고됐고 확보한 자료의 SHA-256이 일치합니다. |
| B | `archive-not-collected` | 보관이 보고됐지만 아직 사본을 수집하지 못했습니다. |
| C | `logged-only` | 이벤트 26입니다. |
| D | `archive-unconfirmed` | 이벤트 23은 있지만 보관 성공 증거가 없습니다. |
| E | `archive-hash-mismatch` | 사본 해시가 이벤트 값과 다릅니다. |
| F | `digest-unavailable` | 사본은 있으나 이벤트에서 유효한 SHA-256을 얻지 못했습니다. |
| G | `forwarding-gap` | 가상 관측의 로컬 이벤트는 있지만 이에 대응하는 전달 기록이 없습니다. |
| H | `coverage-unverified` | 이벤트가 관측되지 않았고 당시 로컬 기록 범위도 확인되지 않았습니다. |

출력은 여덟 줄입니다. 파일을 열지 못하면 현재 폴더와 파일 이름을 확인하세요. JSON 해석 오류가 나면 HTML을 잘못 저장하지 않았는지 확인합니다. Python 3.12에서 SHA-256 비교와 여덟 사례의 분류를 실행했습니다. Windows 드라이버, 실제 보관 동작과 운영 전달 경로는 실행 검증 범위에 포함하지 않았습니다.

## 5. 확인 문제와 해설

1. **SIEM에 이벤트 23이 있습니다. 그 기록만으로 파일을 첨부할 수 있나요?** 엔드포인트에서 보관본을 요청하고 출처를 확인하세요. 이벤트와 파일은 각각 수집합니다.
2. **알려진 업데이트 프로그램이 삭제했습니다. 승인된 작업이라고 볼 수 있나요?** 부모 프로세스, 승인 일정, 대상과 결과 등 설정과 실행 문맥을 확인하세요.
3. **FileDelete가 검색되지 않았습니다. 보고서에는 무엇을 적나요?** 조회한 호스트와 시간, 규칙·보존 확인 결과, 로컬·전달 자료의 차이와 남은 공백을 적으세요.

**완료 기준.** 여덟 사례를 분류하고 B, E, G의 증거로 각각 어디까지 말할 수 있는지 설명하세요. 이벤트와 엔드포인트의 식별 정보, 보관본 검증 여부를 포함한 두 문장의 인계 메모를 작성해 보세요.

## 공식 참고자료

2026-12-05 검토. Sysinternals 배포판과 Windows 기본 제공 버전은 릴리스가 다를 수 있으므로 설치된 스키마에서 실제 필드를 확인하세요.

- [Microsoft Sysinternals Sysmon v15.22](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) · 2026년 9월 배포 문서, 이벤트 ID, 필터와 보관 설정.
- [Microsoft MSTIC Sysmon 스키마 예시](https://github.com/microsoft/MSTIC-Sysmon/blob/main/windows/schemas/sysmonv13.30_4.81.xml) · 과거 v13.30·스키마 4.81의 필드 예시. 현재 설치본과 별도로 확인하세요.
- [Microsoft Get-WinEvent, PowerShell 7.6](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.6), [wevtutil](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil) · 조회 조건과 EVTX 내보내기.
