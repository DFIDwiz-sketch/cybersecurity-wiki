---
title: "Linux 저널 네임스페이스 · 서비스가 기록한 스트림 찾기"
description: "LogNamespace, journalctl 조회 범위, 중앙 수집본의 출처 필드를 대조해 로그 공백을 조사합니다."
category: dfir
tags: [Linux, systemd, Journald, Journal Namespaces, Log Collection, Blue Team, DFIR]
level: Beginner
updated: "2026-12-17"
translation_url: /wiki/linux-journal-namespace-evidence/
---

서비스 관리자가 보고서 워커의 시작을 기록했습니다. 그런데 기본 저널 조회에서도, 중앙 로그 검색에서도 워커의 출력은 보이지 않습니다. 로그가 사라졌다고 판단하기 전에 어떤 스트림에 기록되도록 설정됐는지부터 확인합니다.

## 1. 로그를 받은 저널 찾기

**Journald**는 Linux의 구조화된 로그를 수집합니다. **저널 네임스페이스**는 저장소와 로그 수신 지점이 분리된 스트림입니다. 기본 네임스페이스는 `systemd-journald.service`가, 이름을 붙인 스트림은 `systemd-journald@.service`의 개별 인스턴스가 관리합니다. systemd 유닛의 **`LogNamespace=`**는 해당 유닛이 저널로 보내는 표준 출력·표준 오류, 저널 API 메시지, 로컬 syslog를 지정된 인스턴스로 전달합니다. 시스템 수준에서는 마운트 네임스페이스를 통해 해당 Unix 도메인 로깅 소켓이 보이도록 구성합니다. 앱이 자체 파일에 쓰거나 다른 수집기로 직접 전송하는 로그는 별도 경로를 따릅니다. 커널·감사 로그가 저널에 들어올 때는 기본적으로 기본 인스턴스가 받습니다. `auditd`가 수집하는 Linux Audit 기록은 별도 수집원입니다.

| 단서 | 확인할 수 있는 내용 | 다음에 확인할 항목 |
| --- | --- | --- |
| `LogNamespace=reports` | 서비스 로그를 어느 네임스페이스로 보내도록 구성했는지 | 추가 설정과 다시 읽은 시점을 확인해 사건 당시 실행에도 적용됐는지 살핍니다. |
| `journalctl --namespace=reports` | 이름이 `reports`인 저널에서 읽을 수 있는 기록 | 부팅 ID, 유닛, 시각 범위, 보존 기간과 읽기 권한을 확인합니다. |
| `_NAMESPACE=reports` | 원본 저널에서 해당 필드를 제공할 때, 어느 이름 있는 인스턴스가 기록했는지 | 내보내기나 변환 과정에서 필드가 빠질 수 있다면 출처 정보를 별도로 보존합니다. |
| 머신·부팅·네임스페이스·원본 커서 일치 | 로컬과 중앙에 같은 출처의 엔트리가 있는지 | 유닛과 예상 내용도 대조합니다. 한 건의 일치로 전체 수집을 입증할 수는 없습니다. |

## 2. 정상 서비스 실행을 따라가기

**가상 예시.** 09:30 UTC에 `report-worker.service`가 표준 출력으로 `report generation completed`를 남깁니다. 이 실행에는 `LogNamespace=reports`가 적용돼 있습니다. 서비스 관리자가 자체적으로 남긴 시작 메시지는 기본 저널 조회에 보일 수 있습니다. 워커가 출력한 한 줄은 `reports` 저널에 기록됩니다. 예시 내보내기에는 `_SYSTEMD_UNIT=report-worker.service`, `_NAMESPACE=reports`, 머신 ID, 부팅 ID와 내부 형식에 의존하지 않고 다루는 커서가 있습니다. 중앙 전달기가 해당 네임스페이스를 읽고 출처 필드를 보존했으므로 조사자는 같은 엔트리를 대조할 수 있습니다.

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/linux-journal-namespace-evidence.ko.svg' | relative_url }}" width="360" height="382" style="max-width:100%;height:auto" alt="유닛 설정으로 저널 인스턴스를 찾고, 네임스페이스·부팅 ID·유닛을 지정해 조회하고, 중앙 로그의 출처와 커서를 대조합니다.">
  <figcaption>같은 호스트에서도 서비스 관리자의 상태 메시지와 워커의 출력은 서로 다른 경로로 기록될 수 있습니다.</figcaption>
</figure>

| 조회 옵션 | 선택되는 범위 |
| --- | --- |
| `--namespace` 생략 | 기본 네임스페이스 |
| `--namespace=reports` | `reports` 저널 |
| `--namespace=+reports` | 기본 저널과 `reports`를 합쳐 표시 |
| `--namespace='*'` | 읽을 수 있는 모든 네임스페이스를 합쳐 표시. 작은따옴표는 셸의 별표 확장을 막습니다. |

읽기 권한과 보존 범위에 따라 표시되는 자료가 달라집니다. 여러 스트림을 함께 내보낼 때도 각 엔트리의 출처를 보존하세요.

## 3. 로그 공백과 의심스러운 변경 해석

지정한 네임스페이스에서 결과가 없다면 먼저 호스트, 부팅, 시각 필터와 권한을 살펴보세요. 실제 서비스가 저널로 출력했는지, 해당 네임스페이스가 당시 자료를 보존하는지, 중앙 수집기가 그 스트림을 읽는지도 각각 확인합니다. 메시지 문자열이나 PID만 맞추면 다른 부팅·서비스·호스트의 기록을 잘못 연결할 수 있습니다. 변환된 내보내기에 `_NAMESPACE`가 없다면, 그 도구가 기본 저널과 이름 있는 저널을 어떻게 표시하는지 확인할 때까지 출처를 미확인 상태로 남깁니다.

네임스페이스는 로그를 분리하는 정상적인 구성입니다. 설정 실수나 비인가 변경 때문에 서비스 출력이 기존 수집 구독 범위 밖으로 옮겨갈 수도 있습니다. 기본 저널이 비었다는 사실만으로 원인을 가릴 수 없으므로 배포 및 설정 변경 이력과 실제 조회 범위를 대조하세요. 이름 있는 인스턴스는 서로 다른 저장·보존 정책을 쓸 수 있습니다. `/var/log/journal/` 아래 해당 디렉터리가 있어도 영구 저장을 입증하지는 못합니다. `Storage=`가 영구 저장을 요구하지 않아도 템플릿 서비스의 `LogsDirectory=`가 디렉터리를 만들 수 있기 때문입니다.

## 4. 블루팀의 수집·탐지·대응

1. **실행 범위를 고정합니다.** 머신 ID, 부팅 ID, UTC 시각 범위, 유닛과 확인 가능한 호출 ID를 기록합니다. 관리자가 읽어 들인 설정과 디스크의 유닛·추가 설정을 대조하세요. 현재 값은 사건 이후에 바뀌었을 수 있으므로 당시의 구성은 신뢰할 수 있는 변경 이력에서 확인합니다.
2. **로컬 스트림을 각각 읽습니다.** 아래는 승인된 systemd 호스트에서 해당 저널을 읽을 권한이 있을 때 사용하는 조회 명령입니다. `-b`는 현재 부팅을 뜻합니다. 이전 사건이라면 해당 부팅 ID와 한정된 UTC 시간대를 지정하세요. JSON 내보내기에는 민감한 메시지나 메타데이터가 포함될 수 있습니다.
3. **중앙 수집 경로를 확인합니다.** 구독하는 네임스페이스와 파일, 필터, 체크포인트 식별자, 보존 기간과 검색 권한을 기록합니다. 머신, 부팅, 네임스페이스, 유닛, 원본 커서와 시각을 보존하세요. 로컬에 엔트리가 있는데 범위를 맞춘 중앙 기록이 없다면 전송·적재 단계를 확인합니다. 현재 화면에 누락이 없어 보이도록 체크포인트를 앞당기면 조사 자료를 잃을 수 있습니다.
4. **복구가 적용됐는지 검증합니다.** 수집 공백이 확인되면 승인된 변경 절차에 따라 구독과 네임스페이스 매핑을 복구합니다. 조사 대상 유닛에서 생성한 무해한 테스트 메시지의 출처를 로컬과 중앙에서 대조한 뒤, 보존 자료가 사건 시간대를 포함하는지 확인하세요. 테스트 메시지는 실행 시점의 해당 경로를 확인해 줍니다.

~~~bash
systemctl show report-worker.service -p LogNamespace -p FragmentPath -p DropInPaths
journalctl -b -u report-worker.service --no-pager
journalctl --namespace=reports -b -u report-worker.service -o json --no-pager
journalctl --namespace=+reports -b -u report-worker.service --no-pager
~~~

## 5. 오프라인 실습 · 가상 저널 사례 12건

[Python 실습 파일 다운로드]({{ '/assets/labs/linux-journal-namespace-evidence.py' | relative_url }}). 선택 사항인 정적 검사에는 <a href="{{ '/assets/labs/linux-journal-namespace-evidence.service.txt' | relative_url }}" download="linux-journal-namespace-evidence.service.txt">유닛 예제 파일</a>도 필요합니다. 승인된 장비에서 다운로드한 디렉터리로 이동해 실행하세요. Python 3.10 이상이 필요하고, 정적 검사는 호스트의 `systemd-analyze`와 `/usr/bin/true`를 사용합니다.

~~~bash
python3 linux-journal-namespace-evidence.py

# 선택 사항. 다운로드 디렉터리에서 정적 검사
check_dir=$(mktemp -d)
cp linux-journal-namespace-evidence.service.txt "$check_dir/report-worker.service"
systemd-analyze verify --man=no "$check_dir/report-worker.service"
~~~

Python 출력의 마지막 줄은 **`12/12 matched`**입니다. 실습의 `default`는 정리된 가상 자료의 레이블이며, 실제 기본 저널에서는 `_NAMESPACE`가 생략될 수 있습니다. 기본 저널만 읽은 사례와 중앙에서 출처 필드가 사라진 사례, 출처가 끝까지 일치한 사례를 비교해 보세요. `local-read-unverified`이면 원인을 판단하기 전에 읽기 권한과 원래 명령의 상태를 확인합니다. 선택 사항인 정적 검사에서 오류가 나면 실행 파일 경로와 배포판의 유닛 지원 범위를 확인하세요. Python 3.12로 가상 사례를 실행했고 systemd 257.13에서 임시 유닛의 정적 검사를 통과했습니다. 실제 서비스의 실행, 저널 라우팅과 중앙 전달 동작은 공식 문서로 검토했습니다.

## 6. 확인 문제와 완료 기준

1. **관리자 로그에는 시작 기록이 있지만 기본 보기에는 표준 출력이 없습니다. 무엇을 확인하나요?** 해당 실행에 적용된 `LogNamespace=`를 확인하고 예상한 네임스페이스와 부팅 ID를 지정해 조회합니다. 관리자 기록과 서비스 출력의 출처는 다를 수 있습니다.
2. **로컬에는 `_NAMESPACE=reports`가 있고 중앙의 비슷한 기록에는 없습니다. 기본 저널에서 들어왔다고 볼 수 있나요?** 중앙 표현에서 출처가 확인되지 않은 상태입니다. 내보내기와 정규화 과정에서 어떤 필드를 보존했는지 확인하세요.
3. **네임스페이스의 영구 경로에 디렉터리가 있습니다. 무엇을 더 봐야 하나요?** 해당 인스턴스의 실제 저장 설정과 사건 시간대를 포함한 파일을 확인합니다. 디렉터리 생성은 저장 동작과 별개일 수 있습니다.

**완료 기준.** 12건을 모두 재현합니다. 가상 실행 한 건을 골라 조회 범위가 틀린 경우, 로컬 읽기가 확인되지 않은 경우, 중앙 출처가 사라진 경우를 판별하는 데 어떤 자료가 필요한지 설명해 보세요.

## 7. 공식 참고자료

**2026년 12월 17일 검토.** 아래 옵션은 업스트림 systemd **254·257** 문서 기준입니다. 배포판 패키지와 이후 버전에서는 지원 범위가 다를 수 있습니다.

- 서비스 로그 라우팅과 독립 저장소. [systemd.exec](https://www.freedesktop.org/software/systemd/man/257/systemd.exec.html#LogNamespace=) · [systemd-journald](https://www.freedesktop.org/software/systemd/man/257/systemd-journald.service.html)
- 조회 옵션, 출처 필드와 저장 설정. [journalctl](https://www.freedesktop.org/software/systemd/man/254/journalctl.html) · [systemd.journal-fields](https://www.freedesktop.org/software/systemd/man/254/systemd.journal-fields.html) · [journald.conf](https://www.freedesktop.org/software/systemd/man/257/journald.conf.html)
- 유닛 정적 검사. [systemd-analyze verify](https://www.freedesktop.org/software/systemd/man/257/systemd-analyze.html)

[이전 · Linux 저널 수집 조사]({{ '/ko/wiki/linux-journal-coverage/' | relative_url }}) · [다음 · systemd 서비스 호출 조사]({{ '/ko/wiki/systemd-service-invocation-evidence/' | relative_url }}) · [관련 · 저널 커서와 체크포인트]({{ '/ko/wiki/linux-journal-cursor-checkpoint-evidence/' | relative_url }})
