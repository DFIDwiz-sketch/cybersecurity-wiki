---
title: "Windows 이동식 저장소 · 장치 인식에서 파일 접근까지"
description: "Security 이벤트 6416·4656·4663을 구분하고, 사건 시각의 드라이브 매핑으로 파일 작업을 해석합니다."
category: dfir
tags: [Windows, Event Logs, Removable Storage, USB, Blue Team, DFIR]
level: Intermediate
updated: "2026-12-03"
translation_url: /wiki/windows-removable-storage-evidence/
---

Windows가 USB 장치를 인식한 뒤 어느 프로세스가 `E:\export.txt`에 쓰기 권한을 사용했습니다. 두 기록을 연결하려면 어떤 장치를 인식했는지, 당시 그 경로가 어느 볼륨을 가리켰는지, 프로세스가 무슨 권한을 사용했는지 따로 확인해야 합니다.

## 1. 각 증거가 보여 주는 사실

**플러그 앤 플레이(PnP)**는 장치를 감지하고 인스턴스를 식별합니다. **볼륨**은 파일시스템이 마운트할 수 있는 논리적 저장 단위입니다. 물리 장치 하나에는 PnP 노드와 볼륨이 여럿 있을 수 있습니다. **드라이브 문자**는 볼륨의 별칭이고 다른 볼륨에 다시 할당될 수 있습니다. 문자 없이 마운트된 볼륨도 있습니다. **접근 마스크**는 권한을 비트로 나타냅니다. 같은 비트라도 이벤트와 객체 종류에 따라 의미가 달라집니다.

| Security 이벤트 | 관측된 사실 | 수집 조건 |
| --- | --- | --- |
| **6416** | Windows가 PnP 인스턴스를 인식했습니다. 키보드도 이 이벤트를 남길 수 있습니다. 이벤트 주체는 대개 SYSTEM입니다 | **Audit PNP Activity** 성공 감사 |
| **4656** | 명시된 권한으로 핸들을 요청했습니다. 성공·실패 결과는 이 요청에 해당합니다 | **Audit Removable Storage** 또는 다른 적용 가능한 객체 감사 하위 범주의 성공·실패 설정 |
| **4663** | 대상 객체에서 감사 대상 권한이 사용됐습니다. `ObjectName`, `AccessMask`, `ProcessId`, `SubjectLogonId`를 확인합니다 | **Audit Removable Storage** 또는 다른 적용 가능한 객체 감사 하위 범주의 성공 감사. 4663은 성공 이벤트입니다 |

**SACL**은 객체에서 어떤 접근을 감사할지 지정합니다. 일반적인 **Audit File System**에는 해당 접근과 일치하는 SACL이 필요합니다. Microsoft 문서에 따르면 **Audit Removable Storage**는 적용 대상 접근을 객체의 SACL과 별개로 감사합니다. 원본 컴퓨터에서 실제 적용된 정책과 범위를 확인하세요. 오늘 감사를 켜도 과거 기록이 새로 생기지는 않습니다.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/windows-removable-storage-ko.svg' | relative_url }}" alt="같은 호스트의 사건 시각에 디스크와 볼륨 및 마운트 경로를 확인해 PnP 인스턴스와 파일 접근을 연결합니다.">
  <figcaption>드라이브 매핑이 장치 인스턴스와 파일 경로를 연결합니다. 매핑의 출처와 관측 시간 구간을 보존하세요.</figcaption>
</figure>

## 2. 승인된 내보내기 한 건 따라가기

가상의 WS-17은 09:00 UTC에 저장소 관련 인스턴스를 인식합니다. 별도로 수집한 인벤토리는 내보내기 동안 장치가 디스크와 볼륨을 거쳐 `E:`에 연결됐음을 보여줍니다. 09:02의 4663 성공 기록에는 내보내기 프로세스, `E:\export.txt`, 마스크 `0x82`가 있습니다. 대상이 일반 파일이라면 `0x2` 비트는 데이터 쓰기 권한 사용의 근거입니다. `0x80`은 특성 읽기입니다. 마스크 값이 정확히 `0x2`인 기록만 찾으면 이 이벤트를 놓칩니다.

| 비트 | 일반 파일 | 디렉터리 |
| --- | --- | --- |
| `0x1` | 데이터 읽기 | 디렉터리 목록 조회 |
| `0x2` | 데이터 쓰기 | 파일 추가 |
| `0x4` | 데이터 덧붙이기 | 하위 디렉터리 추가 |
| `0x80` / `0x100` | 특성 읽기 / 쓰기 | 특성 읽기 / 쓰기 |

승인된 절차 밖의 쓰기는 조사할 가치가 있습니다. 승인되지 않은 전송과 정상 백업, 매체 준비 작업에도 비슷한 이벤트가 남을 수 있습니다. 4663에는 원본 파일명, 바이트 수, 복사 완료 여부, 장치의 물리적 반출 증거가 없습니다. 6416의 주체만으로도 누가 장치를 꽂았는지는 알 수 없습니다. 문자가 재할당된 뒤의 파일 쓰기는 해당 시점의 매핑이 뒷받침하는 볼륨에 연결합니다.

## 3. 블루팀의 수집·탐지·대응

1. **수집 범위를 남깁니다.** 원본 EVTX 또는 이벤트 XML에 공급자, 원본 컴퓨터, 채널, 레코드 ID, UTC 시각을 함께 보존합니다. 당시의 실제 감사 정책, 보존 기간, 시계 편차, 전달 필터를 확인하세요. 권한이 있다면 로컬 이벤트와 전달된 사본을 대조하고, PnP의 `DeviceId`와 클래스도 남깁니다.
2. **사건 시각의 볼륨 매핑을 구성합니다.** 승인된 인벤토리나 엔드포인트 텔레메트리로 PnP 인스턴스, 디스크, 볼륨 식별자, 마운트 경로를 잇고 관측 시각을 보존합니다. 현재 목록은 현재 작업을 설명하는 데 도움이 됩니다. 과거 작업에는 당시 매핑 자료를 쓰고 공백이나 겹치는 후보를 명시하세요. 호스트가 다르면 드라이브 문자가 같아도 별도 매핑입니다.
3. **프로세스와 작업을 연결합니다.** 객체 종류와 마스크 비트를 확인합니다. 디렉터리의 새 항목 생성과 파일 데이터 수정에 같은 비트가 쓰일 수 있습니다. 4656과 4663은 같은 호스트의 좁은 시간 범위에서 이벤트 데이터의 PID와 0이 아닌 `HandleId`를 비교하고, 가능한 경우 `SubjectLogonId`도 확인하세요. 재사용되는 값이므로 프로세스 실행 기간도 확인합니다. 당시 감사와 수집이 켜져 있었다면 프로세스 생성 4688과 로그온 4624가 보강 자료가 됩니다. 프로세스와 토큰을 특정한 뒤 사람을 식별하려면 별도 근거가 필요합니다.
4. **우선순위를 정하고 보존합니다.** 당시 이동식 매체로 확인된 볼륨에 데이터 쓰기 권한이 사용됐고 프로세스, 계정, 데이터 민감도, 호스트 역할 또는 작업 시간이 평소와 다르면 먼저 살펴봅니다. 격리 등으로 상태가 바뀌기 전에 매핑과 파일 증거를 확보하세요. 승인된 변경·내보내기 기록과 허용되는 메타데이터, 해시, 애플리케이션 기록, DLP 결과를 대조합니다. 장치 정책 판단과 파일 권한 사용은 서로 다른 관측입니다. Microsoft Defender for Endpoint Device Control 기록이 없다면 온보딩, 정책 대상과 보고 한도를 확인합니다.

다음은 원본 Windows의 Security 채널 읽기 권한이 있을 때 Windows PowerShell에서 실행하는 읽기 전용 조회입니다. 레코드를 찾은 뒤 세부 필드 비교에 필요한 XML 또는 EVTX는 별도로 보존하세요.

~~~powershell
Get-WinEvent -FilterHashtable @{
  LogName = 'Security'
  ProviderName = 'Microsoft-Windows-Security-Auditing'
  Id = 6416, 4656, 4663
  StartTime = (Get-Date).AddMinutes(-15)
} | Select-Object TimeCreated, MachineName, Id, RecordId
~~~

승인된 격리 Windows 테스트에서는 실제 정책과 빌드를 기록하고, 실습 전용 드라이브의 볼륨 매핑을 확보한 뒤 민감하지 않은 새 파일을 정상 절차로 써 보세요. 인식 이벤트와 접근 이벤트를 각각 확인합니다. 기록이 없으면 정책을 바꾸기 전에 장치 분류, 감사 하위 범주, 수집 시간 범위, 원본 로그를 확인하세요. 이 Windows 및 Defender 절차는 공식 문서로 검토했습니다.

## 4. 오프라인 실습 · 가상 기록 11건

<a href="{{ '/assets/labs/windows-removable-storage/review_removable.py' | relative_url }}" download>review_removable.py</a>와 <a href="{{ '/assets/labs/windows-removable-storage/removable-timeline.json' | relative_url }}" download>removable-timeline.json</a>을 같은 디렉터리에 저장하고 Python 3.8 이상에서 실행합니다. 가상 JSON을 읽으며 Windows 호스트나 네트워크는 필요 없습니다. 시각은 09:00 UTC 기준 분 단위입니다. 객체 종류와 마운트 구간은 독립 자료에서 정규화했다고 가정합니다. Windows 이벤트 자체의 필드와 구분하세요.

~~~bash
python3 review_removable.py removable-timeline.json
~~~

| 실습 행 | 예상 결과 |
| --- | --- |
| `recognized` / `denied` | 인식만 관측(`recognition-only`) / 요청 실패(`request-failure`) |
| `combined` / `reused` / `other-host` | 각각 MEDIA-A, MEDIA-B, MEDIA-Z에 쓰기 권한 사용(`write-right-used`) |
| `read` / `metadata` / `directory` | `read-right-used` / `no-data-write-bit` / `not-regular-file` |
| `gap` / `ambiguous` / `unmapped` | `unresolved-volume` / `ambiguous-volume` / `unresolved-volume` |

매핑 구간은 시작 시점을 포함하고 끝 시점을 제외합니다. `gap`은 첫 매핑의 끝과 시각이 같습니다. 매핑 자료가 없으면 어느 문자라도 볼륨 미확인으로 처리합니다. 파일을 찾지 못하면 두 파일의 이름과 현재 디렉터리를 확인하세요. 이 실습은 드라이브 문자가 붙은 경로를 처리합니다. 클라우드 Linux의 Python 3.12.16에서 11개 결과를 실행하고 대조했습니다.

## 5. 확인 문제와 완료 기준

- **6416만으로 어디까지 판단하나요?** Windows가 인스턴스를 인식했다는 사실입니다. 실제 마운트 볼륨과 사용자를 확인하려면 다른 증거가 필요합니다.
- **일반 파일에서 왜 `mask & 0x6`을 쓰나요?** 다른 권한과 함께 표시돼도 쓰기 또는 덧붙이기 비트가 있는지 확인할 수 있습니다. 디렉터리에서는 같은 비트의 뜻이 달라집니다.
- **4663 없이 거부된 4656도 의미가 있나요?** 요청과 실패가 기록된 것이므로 차단 시점을 설명하는 데 도움이 됩니다.
- **내보내기 완료는 어떻게 확인하나요?** 당시의 대상 매핑과 함께, 인증된 내보내기 명세나 보강할 파일 자료처럼 의도된 데이터와 완료 여부를 입증할 독립된 증거를 확인합니다.

**완료 기준.** 11건을 분류하고 볼륨이 모호한 경우와 확인되지 않는 경우의 차이를 설명하세요. 가장 강한 관측 사실과 여전히 확인되지 않은 사실을 두 문장으로 남깁니다.

[이전 · Windows와 Linux 보안 로그]({{ '/ko/wiki/windows-logs/' | relative_url }}) · [다음 · Windows 로그 연속성]({{ '/ko/wiki/windows-log-continuity/' | relative_url }})

## 공식 참고자료

2026년 12월 3일 검토했습니다. Windows 10 이벤트 문서는 필드와 마스크 정의에 사용했습니다. 실제 수집 동작은 배포된 Windows 버전에서 확인하세요. Defender 자료는 Microsoft Defender for Endpoint 서비스에 관한 문서입니다.

- Microsoft Learn의 [Audit PNP Activity](https://learn.microsoft.com/windows/security/threat-protection/auditing/audit-pnp-activity) 및 [6416](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-6416).
- Microsoft Learn의 [Audit Removable Storage](https://learn.microsoft.com/windows/security/threat-protection/auditing/audit-removable-storage), [Audit File System](https://learn.microsoft.com/windows/security/threat-protection/auditing/audit-file-system), [4656](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4656), [4663](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4663).
- Microsoft Learn의 [Windows PowerShell 5.1 Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-5.1)와 [Defender for Endpoint Device Control 보고](https://learn.microsoft.com/en-us/defender-endpoint/device-control-report).
