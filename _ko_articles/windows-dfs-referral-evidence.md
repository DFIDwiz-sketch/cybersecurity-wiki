---
title: "Windows DFS 리퍼럴 · 실제 파일 서버 찾기"
description: "논리적 DFS 경로를 리퍼럴과 SMB 연결에 대조해 실제 파일 서버의 감사 기록을 찾습니다."
category: blue-team
tags: [DFSN, SMB, Windows Security, File Auditing, Blue Team, DFIR]
level: Beginner
updated: "2026-12-17"
translation_url: /wiki/windows-dfs-referral-evidence/
---

사용자가 `\\corp.example\Files\Finance\Q4\summary.txt`를 열었습니다. 관리 화면에는 대상 서버가 두 대 보입니다. 실제 파일 접근을 조사하려면 어느 서버의 로그를 봐야 할까요? 클라이언트가 연결한 대상과 파일 서버의 감사 기록을 대조해 확인합니다.

## 1. DFS 경로가 무엇을 가리키나요?

**UNC(Universal Naming Convention) 경로**는 네트워크 리소스의 이름입니다. **DFS 네임스페이스(DFSN)**는 공유 폴더가 여러 서버에 있어도 사용자에게 하나의 논리적 UNC 경로를 보여 줍니다. **네임스페이스 루트**는 최상위 공유 이름으로, 이 예에서는 `Files`입니다. **대상이 있는 폴더**인 `Finance`는 하나 이상의 실제 대상 UNC 경로에 연결됩니다. **리퍼럴(referral)**은 루트 또는 폴더를 처리할 수 있는 후보를 순서대로 알려 주는 응답입니다. 클라이언트는 설정된 수명과 갱신 동작에 따라 캐시에 있는 리퍼럴을 다시 쓸 수 있습니다.

DFSN은 접근 경로를 정리합니다. 콘텐츠 동기화는 별도의 선택 기능인 **DFS 복제(DFSR)**가 맡습니다. DFSR을 구성하지 않아도 폴더에 대상이 두 개 있을 수 있습니다. DFSR을 사용하더라도 리퍼럴만으로 사본이 최신인지 알 수 없습니다.

| 증거 | 답할 수 있는 질문 | 판단의 한계 |
| --- | --- | --- |
| 네임스페이스 설정 | 지금 어떤 대상이 등록돼 있나요? | 현재 목록으로 사건 당시 클라이언트가 받은 후보를 복원할 수 없습니다. |
| 클라이언트의 리퍼럴 또는 캐시 | 클라이언트가 어떤 대상을 고려할 수 있었나요? | 후보 서버가 오프라인이었거나 우선순위가 낮아 접속하지 않았을 수 있습니다. |
| 클라이언트 SMB 연결 또는 목적지 플로 | 어느 서버에 연결했나요? 공유 이름도 확인할 수 있나요? | 플로는 통신 끝점을 보여 줍니다. 공유 연결만으로 개별 파일까지 특정할 수 없습니다. |
| 대상 서버 파일 감사 | 대상에서 어떤 권한을 검사하거나 사용했나요? | 파일 읽기 기록은 서버에서 관측한 증거입니다. 전달된 바이트와 완료 여부는 추가로 확인해야 합니다. |

## 2. 정상적인 파일 읽기 한 건 따라가기

**가상 예시.** 도메인에 가입한 클라이언트가 위의 Finance 경로를 엽니다. 캐시에 정보가 없으면 Windows는 필요한 루트·폴더 정보를 조회합니다. 폴더 리퍼럴의 첫 후보는 `\\fs-east.corp.example\Finance$`, 둘째 후보는 `\\fs-west.corp.example\Finance$`입니다. 이 사례에서는 East에 연결할 수 없어 West로 접속합니다. 선택한 경로 뒤에는 나머지 상대 경로 `Q4\summary.txt`가 붙습니다. 캐시에 리퍼럴이 이미 있다면 네트워크 센서에 새 리퍼럴 교환이 보이지 않을 수도 있습니다.

1. 클라이언트에서 요청한 논리적 경로와 시각, 해당 SMB 목적지를 기록합니다. West에서 공유 루트를 확인하고 상대 경로가 `D:\Shares\Finance\Q4\summary.txt`에 매핑되는지 살펴보세요. 대상 경로 아래에 추가된 하위 폴더나 파일 시스템 리디렉션이 있으면 사건 당시 실제 매핑에 포함합니다.
2. **West**에서 `Q4\summary.txt`의 공유 접근 검사를 찾습니다. 이벤트 5145를 수집하려면 **Audit Detailed File Share(상세 파일 공유 감사)**를 설정해야 합니다. 이벤트의 컴퓨터 이름, `ShareName`, `RelativeTargetName`, 계정, 출발지 주소와 로그온 ID를 보존하세요. 성공 이벤트는 공유 수준의 접근 검사를 보여 줍니다. 공유에서 거부됐다면 5145 실패가 기록될 수 있지만, NTFS에서 거부된 경우 해당 거부 때문에 5145 실패가 생성되지는 않습니다.
3. 같은 대상에서 이벤트 4663과 실제 사용 권한을 확인합니다. 예를 들어 일반 파일의 `ReadData`가 있습니다. **Audit File System(파일 시스템 감사)** 정책과 파일의 **SACL(시스템 액세스 제어 목록)**에 해당 권한의 감사 항목이 필요합니다. 서버, 계정 또는 SID, 같은 서버와 부팅 구간의 로그온 ID, 경로, 시각을 대조하세요. 4663이 기록된 시각만으로 파일 끝까지 읽었는지나 클라이언트가 받은 바이트 수를 판단할 수 없습니다.

| 가상 UTC 시각 | 관측 | 해석 |
| --- | --- | --- |
| 10:04:01 | East 연결 시도 실패 | 첫 후보에 접속을 시도했습니다. |
| 10:04:02 | West SMB 연결 성립 | West의 공유에 연결했습니다. |
| 10:04:03 | West에서 5145 성공과 같은 파일의 `ReadData` 4663 기록 | 대상 서버에서 공유 검사 통과와 파일 읽기 권한 사용을 확인했습니다. |

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/windows-dfs-referral-evidence.ko.svg' | relative_url }}" width="360" height="382" style="max-width:100%;height:auto" alt="클라이언트가 논리적 DFS 경로를 열면 리퍼럴이나 캐시가 후보를 제공합니다. SMB 연결로 실제 공유를 확인하고 파일 서버의 감사 기록을 대조합니다.">
  <figcaption>네임스페이스 경로에서 출발해 파일 접근을 기록한 서버까지 확인합니다.</figcaption>
</figure>

## 3. 예상 밖의 서버가 보일 때

현재 승인 목록에 없는 서버가 보이면 최근 마이그레이션, 오래된 캐시, 서로 다른 AD 사이트, 이름 해석 차이 또는 비인가 변경을 살펴보세요. 리퍼럴 정책에 따라 클라이언트와 같은 사이트의 대상을 먼저 두고, 사이트 비용순으로 정렬하거나, 다른 사이트의 대상을 제외할 수 있습니다. Microsoft의 Windows Server 문서에 나온 기본 캐시 시간은 루트 리퍼럴 **300초**, 폴더 리퍼럴 **1,800초**입니다. 조사에는 실제 정책과 사건 당시의 클라이언트 기록을 사용하세요. 재시도나 기본 대상 복귀 과정에서 접속 서버가 달라질 수 있고, 두 서버에서 겉보기 경로가 같아도 파일이 서로 다를 수 있습니다.

비인가 네임스페이스 대상 변경은 사용자를 다른 공유로 보낼 수 있습니다. 승인된 대상 목록, 네임스페이스 관리·변경 기록, 실제 클라이언트 연결을 대조하세요. 처음 보는 서버라는 이유만으로 악성 변경과 정상 전환을 구분할 수 없고, 네임스페이스 설정만으로 파일 유출을 판단할 수도 없습니다.

## 4. 블루팀의 증거 수집·탐지·대응

- **클라이언트와 네트워크.** 클라이언트 식별자, 시각, 논리적 경로, 캐시 스냅샷, 활성 SMB 연결, 해당 플로의 목적지를 수집합니다. 파일을 다시 열거나 클라이언트 상태 또는 캐시를 바꾸기 전에 기록하세요. SMB가 암호화돼 캡처로 리퍼럴이나 파일 세부 사항을 볼 수 없다면 클라이언트와 서버의 기록을 사용합니다.
- **네임스페이스.** 확인 시각과 대상 목록, AD 사이트, 정렬·캐시 정책 및 확보 가능한 변경 이력을 보존합니다. 도메인 기반 네임스페이스의 설정 변경이 전파되는 동안 조회 결과가 일시적으로 다를 수 있습니다. 사건 시간대에 반영된 값은 변경 이력과 클라이언트 기록으로 확인하세요.
- **대상 서버.** 파일 감사 전제와 보존 범위를 확인합니다. 출발지 주소, 계정, 서버의 부팅·세션 구간, 정규화한 로컬 경로와 시각을 대조하세요. 읽기나 연결 여러 건이 겹치면 가능한 후보를 함께 남깁니다. 원본 로그에는 계정과 민감한 경로가 들어갈 수 있으므로 접근을 제한하세요.
- **탐지와 대응.** 새 대상 공유로 향하는 연결과 승인 목록의 변경을 조사합니다. 변경 주체, 작업 시각, 사이트 전환 정책으로 설명되는지 확인하세요. 비인가 리디렉션이 확인되면 증거를 보존하고 사고 대응 절차에 따라 올바른 매핑을 복구하며 예상 밖의 공유로 향하는 연결을 차단합니다. 의도한 대상으로 다시 연결되는지 확인한 뒤 실제 파일 작업의 범위를 별도로 파악하세요.

아래 명령은 승인된 Windows 환경에서 상태를 읽기 위한 예입니다. `dfsutil`에는 DFS 네임스페이스 관리 도구가 필요합니다. 처음 두 명령은 접근 권한이 있는 상태에서 해당 클라이언트에서 실행합니다. 마지막 명령에는 DFSN 모듈과 네임스페이스 설정 읽기 권한이 필요합니다. SMB 연결은 이미 열려 있던 연결을 재사용할 수 있고, 사건 이후에는 닫혀 있을 수 있습니다. 이 명령의 출력에는 개별 파일 이력이 없습니다. 현재 설정 목록은 사건 당시 자료와 비교하는 데 활용하세요. 제품 명령은 공식 문서로 확인했습니다.

~~~powershell
# 영향을 받은 Windows 클라이언트에서
dfsutil /pktinfo
Get-SmbConnection | Select-Object ServerName, ShareName, UserName, Dialect

# DFSN 모듈과 읽기 권한이 있는 관리 워크스테이션에서
Get-DfsnFolderTarget -Path '\\corp.example\Files\Finance'
~~~

## 5. 오프라인 실습 · 가상 증거 12건 분류하기

[Python 실습 파일 다운로드]({{ '/assets/labs/windows-dfs-referral-evidence.py' | relative_url }}). Python 3.10 이상으로 자신이 관리하는 디렉터리에서 실행합니다.

~~~bash
python3 windows-dfs-referral-evidence.py
~~~

실습은 가상 시간 범위와 클라이언트, 계정, 대상 공유, 정확한 상대 경로를 대조합니다. 감사 행에 클라이언트와 공유가 이미 정리돼 있는 것은 분석자가 보강한 자료를 재현한 것입니다. 실제 Windows 4663에는 그런 값이 직접 들어 있지 않습니다. 같은 파일 서버의 세션 증거와 공유·파일 경로 매핑으로 보강하세요. 실습은 연결에 성공한 대상이 두 곳이면 보수적으로 판단을 보류합니다.

- `candidate-list-only`는 후보 목록은 있으나 조건에 맞는 성공 연결이 없다는 뜻입니다. `share-check-only`는 같은 대상에서 공유 검사만 확인된 경우입니다.
- `connected-outside-snapshot`은 주어진 목록과 실제 연결 대상이 다른 경우입니다. 목록을 확보한 시각과 정책, 공식 변경 기록을 대조하세요.
- `server-read-evidence`는 조건에 맞는 서버 측 읽기 기록이 있다는 뜻입니다. 전체 전송 완료나 행위자 귀속은 이 결과에서 추론하지 않습니다.

마지막 줄이 **`12/12 matched`**인지 확인하세요. 먼저 첫 후보에 접속하지 못해도 West로 연결된 사례를 확인한 뒤, 디렉터리나 서버, 계정이 다른 사례와 비교해 보세요. 파일을 찾을 수 없으면 다운로드한 파일이 들어 있는 디렉터리에서 실행합니다. Python 3.12로 가상 사례 12건을 실행했고, 실제 Windows·AD와 리퍼럴 패킷, 감사 이벤트 생성은 공식 문서로 검토했습니다.

## 6. 확인 문제와 완료 기준

1. **리퍼럴 첫 후보는 East인데 West에 읽기 기록이 있습니다. 어디서 파일을 처리했나요?** West의 기록이 클라이언트, 서버 세션, 파일, 시각과 일치한다면 관측한 읽기는 West에서 발생했습니다. 리퍼럴 순서는 접속 후보를 보여 줍니다.
2. **캡처에 새 리퍼럴이 없는데 파일 서버 접속은 보입니다. 무엇을 확인하나요?** 클라이언트 캐시와 센서 위치를 확인하세요. 기존 리퍼럴을 재사용했거나 센서 범위 밖에서 교환했을 수 있고, 암호화 때문에 내용이 보이지 않을 수도 있습니다.
3. **5145가 성공했는데 4663이 없다면 무엇을 보고할 수 있나요?** 공유 접근 검사가 성공했다는 사실입니다. 실제 권한 사용은 아직 확인되지 않았으므로 대상 서버, 감사 정책·SACL, 시간 범위와 로그 보존 상태를 확인하세요.

**완료 기준.** 12건을 모두 재현하고, 등록된 공유, 캐시된 후보, 성립된 연결, 관측한 파일 접근의 차이를 설명합니다. 파일이 전달됐다고 보고하려면 어떤 추가 증거가 필요한지도 말해 보세요.

## 7. 공식 참고자료

**2026년 12월 17일 검토.** DFS 관리 문서는 Windows Server 2016–2025, cmdlet 구문은 Windows Server 2025 기준입니다. 이벤트 필드는 이전 Windows 예제의 스키마와 현재 지원되는 감사 정책 자료를 함께 확인했습니다.

- 리퍼럴 단계, 캐시, 경로 해석. [MS-DFSC 개요](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dfsc/7186a5d0-5482-4b1d-b23d-211363b8cde2) · [MS-DFSC UNC 입출력](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dfsc/1ff7d611-ba19-49fb-95f4-7c5358b86834)
- 캐시 수명과 대상 우선순위, 클라이언트 점검. [리퍼럴 캐시](https://learn.microsoft.com/en-us/windows-server/storage/dfs-namespaces/change-the-amount-of-time-that-clients-cache-referrals) · [대상 정렬](https://learn.microsoft.com/en-us/windows-server/storage/dfs-namespaces/set-the-ordering-method-for-targets-in-referrals) · [DFSN 문제 해결](https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/dfsn-access-failures)
- 수집 명령. [Get-SmbConnection](https://learn.microsoft.com/en-us/powershell/module/smbshare/get-smbconnection?view=windowsserver2025-ps) · [Get-DfsnFolderTarget](https://learn.microsoft.com/en-us/powershell/module/dfsn/get-dfsnfoldertarget?view=windowsserver2025-ps)
- 감사 정책과 이벤트 필드. [고급 감사 정책](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration) · [5145](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5145) · [4663](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4663)

[이전 · SMB 보안]({{ '/ko/wiki/smb-security/' | relative_url }}) · [다음 · 파일 공유 감사]({{ '/ko/wiki/smb-file-audit-evidence/' | relative_url }}) · [관련 · SMB 3 암호화 증거]({{ '/ko/wiki/smb3-encryption-evidence/' | relative_url }})
