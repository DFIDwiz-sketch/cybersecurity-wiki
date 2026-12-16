---
title: "Linux 코어 덤프 조사 · 종료 시그널부터 보존 파일까지"
description: "프로세스 종료, systemd-coredump 메타데이터, 메모리 이미지의 접근 가능 상태를 검사 10건으로 구분합니다."
category: dfir
tags: [Linux, systemd, Core Dumps, DFIR, Evidence Preservation, Blue Team]
level: Beginner
updated: "2026-12-17"
translation_url: /wiki/linux-coredump-retention-evidence/
---

Linux 서비스가 시그널로 종료됐습니다. 충돌 기록은 남아 있는데 대응하는 파일을 열 수 없습니다. 종료, 충돌 기록, 파일을 열 수 있는지는 각각 별개의 관측입니다. 이 장에서는 종료 시점부터 남아 있는 자료까지 따라갑니다. 부모 프로세스가 읽는 대기 상태나 셸의 종료 숫자가 낯설다면 [Linux 프로세스 종료 조사]({{ '/ko/wiki/linux-process-exit-evidence/' | relative_url }})부터 읽어 보세요.

## 1. 종료, 덤프 처리, 파일 보존을 구분합니다

**시그널(signal)**은 운영체제가 프로세스에 보내는 알림입니다. 일부 시그널은 기본 동작이 프로세스 종료이며 코어 덤프를 일으킬 수 있습니다. **코어 덤프(core dump)**는 프로세스 메모리와 실행 상태 일부를 담은 스냅샷입니다. 어떤 내용이 담기는지는 프로세스 상태, 커널, 수집 설정에 따라 달라집니다. **처리기(handler)**는 덤프를 전달받아 처리합니다. systemd-coredump를 사용하는 호스트라면 처리기가 **저널**에 메타데이터를 남기고, 메모리 이미지를 별도 파일이나 저널에 저장할 수 있습니다.

| 단계 | 확인할 증거 | 따로 확인할 것 |
| --- | --- | --- |
| 프로세스 종료 | 부모가 읽은 `waitpid` 상태의 `WIFSIGNALED`, `WTERMSIG`, `WCOREDUMP` 또는 서비스 관리자 결과 | 정확한 원인, 실행 파일, 수집기 실행 여부 |
| 처리기 기록 | 기록돼 있다면 충돌 PID, 실행 파일, 시각이나 시그널이 포함된 저널 행 | 완전한 메모리 이미지가 저장됐는지 |
| 저장과 보존 | `coredumpctl` 상태, 접근 가능한 외부 파일이나 저널의 덤프 데이터 | 이미지가 완전하고 조사자가 수집할 권한이 있는지 |

<figure style="margin-inline:0">
  <img src="{{ '/assets/diagrams/linux-coredump-retention-evidence-ko.svg' | relative_url }}" width="360" height="485" alt="종료 시그널이 발생하면 커널이 덤프 조건을 확인합니다. 처리기는 저널 메타데이터를 기록하고 메모리 이미지를 저장할 수 있습니다. 두 자료의 보존 기간은 다를 수 있습니다.">
  <figcaption>그림 1. 외부 파일이 사라진 뒤에도 저널 행은 남을 수 있습니다. 공백을 해석하려면 두 출처를 확인하세요.</figcaption>
</figure>

## 2. 커널과 처리기의 판단을 따라갑니다

1. 정상 종료와 시그널 종료를 구분합니다. 셸에 보이는 134는 프로그램이 직접 반환한 값일 수도 있고, `128 + SIGABRT` 관례를 적용한 결과일 수도 있습니다. 부모 프로세스는 원시 대기 상태에서 둘을 구분할 수 있습니다. `WIFSIGNALED`가 참일 때 확인하는 `WCOREDUMP`는 커널이 보고한 결과입니다. 지금 파일을 회수할 수 있는지는 별개입니다.
2. 사건 당시 적용된 수집 경로와 설정을 확인합니다. Linux의 `kernel.core_pattern`은 파일 경로나 사용자 공간 처리기로 이어질 수 있습니다. 파이프 또는 새 소켓 처리 방식의 지원 여부는 커널과 설치된 systemd에 따라 달라집니다. 프로세스가 덤프 금지 상태일 수 있고, 리소스 한도, 파일 시스템, 처리기 설정도 영향을 줍니다. Linux 공식 문서는 파이프 처리기에서 `RLIMIT_CORE` 동작이 다를 수 있다고 설명하므로, 한도 값 하나만으로 이유를 결론 내리지 마세요.
3. 실제 처리기의 저장·처리 설정을 확인합니다. systemd-coredump에서 `Storage=`는 저장 위치와 보존 여부에, `ProcessSizeMax=`는 큰 덤프의 처리 한도에 관여합니다. 업스트림 문서에 따르면 `Storage=none`이어도 처리 도중 임시로 디스크에 쓸 수 있습니다. `Storage=none`과 `ProcessSizeMax=0`을 함께 적용하고 사건이 처리기에 도달하면 로그 행만 남깁니다. 문서에 나온 기본값과 실제 설치 버전·설정을 구분하세요.
4. 저널과 외부 파일의 보존 기간과 권한을 각각 대조합니다. 외부 파일이 정리된 뒤에도 메타데이터 행이 남을 수 있습니다.

| `COREFILE` | 현재 업스트림 `coredumpctl`의 의미 |
| --- | --- |
| `present`, `journal` | 각각 현재 조사자가 외부 파일에 접근할 수 있음, 저널에 덤프가 저장됨 |
| `truncated` | 이미지 일부만 저장됨 |
| `missing` | 외부 파일이 저장됐다는 기록이 있지만 지금은 파일이 제거됨 |
| `error` | 도구가 파일에 접근하지 못함. 권한과 저장 경로 확인 |
| `none`, `-` | 각각 이미지가 저장되지 않음, 이미지를 사용할 수 없음 |
| 행 없음 | 결론 전에 조회 구간, 호스트, 부팅 세션과 저널 열람 권한 확인 |

## 3. 정상적인 운영 사례를 따라갑니다

가상의 보고서 워커가 내부 상태 검사에 실패해 08:04 UTC에 중단됩니다. 서비스 관리자는 시그널을 기록하고 워커를 다시 시작합니다. 같은 호스트와 부팅의 systemd-coredump 행에는 실행 파일, PID, 충돌 시각이 남아 있습니다. 처음 점검에서는 `present`였으나 나중에는 `missing`으로 표시되고, 팀은 외부 파일의 정리 일정을 확인합니다. 남은 저널과 서비스 로그로 종료 흐름을 확인할 수 있지만 사라진 이미지의 내용은 알 수 없습니다.

예상 밖 종료는 앱 결함, 리소스 압박, 배포 변경, 의도적인 행위 등 여러 원인으로 발생할 수 있습니다. 수집 정책이 예고 없이 바뀌거나 파일이 설명 없이 사라졌다면 조사하되, 정기 정리, 권한, 샘플링도 비슷한 공백을 남길 수 있습니다. 서비스 로그와 승인된 설정 변경 이력을 보존하고, 배포 시각을 대조한 뒤 빌드 ID나 실행 파일 정보로 반복 종료를 묶어 보세요. 시그널이나 파일 부재 하나만으로 취약점 악용이나 고의 삭제를 입증할 수 없습니다.

## 4. 메모리 수집 전에 조사 맥락을 확보합니다

| 관측 | 먼저 대조할 것 | 기록 또는 조치 |
| --- | --- | --- |
| 종료 기록은 있으나 처리기 행이 없음 | 호스트와 부팅, 수집 경로, 당시 설정, 로컬 저널과 전달 범위 | 확인한 UTC 구간과 해당 호스트에서 처리기가 실행될 구성인지 기록 |
| 처리기 행은 있으나 파일이 없거나 일부만 저장됨 | `COREFILE`, 저장 정책과 한도, 저널 수신 시각, 권한, 정리 이력 | 메타데이터와 정확한 상태를 보존하고 일부 이미지는 불완전한 증거로 표시 |
| 접근 가능한 이미지가 있고 수집 승인도 있음 | 범위, 빌드 ID, 원본 해시, 통제된 저장 위치와 접근 권한 | 승인된 사본을 수집해 해시를 남기고 통제된 환경에서 작업 사본 분석 |

호스트와 부팅, 충돌 시각, 실행 파일, 서비스 또는 cgroup 맥락을 함께 대조하세요. PID는 재사용될 수 있고 호스트 PID와 컨테이너 PID가 다를 수 있습니다. `COREDUMP_PID`, `COREDUMP_TIMESTAMP`(기록돼 있다면 에포크 기준 마이크로초 단위의 커널 시각), `COREDUMP_EXE`, `COREDUMP_UNIT`과 시그널을 비교합니다. `_SYSTEMD_UNIT` 같은 저널 필드는 **기록을 남긴 프로세스**를 가리킬 수 있으므로 충돌한 프로세스는 전용 필드로 확인하세요. 도구 버전, 실제 조회 조건과 조사자의 열람 범위를 남깁니다. 메모리에는 자격 증명이나 비공개 앱 데이터가 담길 수 있으므로 사고 대응 저장소에서 접근을 통제하고 일반 티켓이나 채팅에 올리지 않습니다. [Linux 저널 수집]({{ '/ko/wiki/linux-journal-coverage/' | relative_url }})과 [디지털 증거 보존]({{ '/ko/wiki/evidence-preservation/' | relative_url }})도 참고하세요.

다음 예는 메타데이터를 조회하는 읽기 전용 명령입니다. systemd-coredump를 사용하는 호스트, 해당 옵션을 지원하는 도구, 관련 저널 열람 권한이 필요합니다. 예시 시각을 실제 구간으로 바꾸고 대상 호스트, 부팅 세션과 저널을 선택하세요. JSON에서는 검토에 필요한 필드만 고르며, 이 출력은 증거 수집본을 대신하지 않습니다.

```sh
start='2026-12-17 08:00:00 UTC'
end='2026-12-17 08:10:00 UTC'

coredumpctl --since "$start" --until "$end" list
journalctl --since "$start" --until "$end" --output=json \
  --output-fields=MESSAGE_ID,COREDUMP_PID,COREDUMP_TIMESTAMP,COREDUMP_UNIT,COREDUMP_EXE,COREDUMP_SIGNAL,COREDUMP_TRUNCATED \
  MESSAGE_ID=fc2e22bc6ee647b6b90729ab34a250b1
```

## 5. 승인된 로컬 실습

[Python 코어 덤프 증거 실습 다운로드]({{ '/assets/labs/linux-coredump-retention-evidence.py' | relative_url }})를 받아 Linux와 Python 3.9 이상에서 실행하세요. 자식 프로세스를 만들고 해당 프로세스의 덤프를 금지할 수 있어야 합니다. 스크립트는 실습용 자식에서 덤프 금지를 설정한 뒤 그 자식 자신에게만 시그널을 보냅니다. 시스템 설정을 바꾸거나 메모리 덤프를 생성하지 않습니다.

```sh
python3 linux-coredump-retention-evidence.py
```

| 검사 | 기대 결과 |
| --- | --- |
| 실제 자식 프로세스 대기 두 건 | 명시적 종료 134와 시그널 6으로 인한 종료가 구분됨. 덤프를 금지한 자식의 코어 플래그는 거짓 |
| 가상 수집 상태 여덟 건 | 외부 또는 저널 저장, 부분 저장, 접근 오류, 외부 파일 제거, 미저장, 사용 불가, 행 없음이 각각 구분됨 |

예상 마지막 줄은 `10/10 checks matched.`입니다. 자식 프로세스 대기는 Linux 6.18.64와 Python 3.12.16에서 실행했습니다. 상태 여덟 건은 가상 자료입니다. systemd 명령과 수집 동작은 공식 문서로 확인했고 라이브 덤프 수집은 실행하지 않았습니다. 종료 125가 나오면 자식에서 덤프를 금지하지 못한 것입니다. 해당 호출을 지원하는 승인된 Linux 환경에서 실행하고, 다른 대기 결과가 나오면 실습을 중단하세요.

## 6. 확인 문제와 완료 기준

1. **종료 상태 134만으로 코어가 있다고 판단할 수 있나요?** 원시 대기 상태나 서비스 관리자 기록을 확인한 뒤 처리기와 저장소 증거를 따로 확인합니다.
2. **충돌이 목록에 있고 `missing`으로 나옵니다. 무엇을 알 수 있나요?** 이전 외부 파일 기록이 남았습니다. 사라진 원인을 판단하려면 저장소 또는 보존 이력을 확인하세요.
3. **처리기의 `_SYSTEMD_UNIT`을 충돌한 서비스에 바로 연결할까요?** `COREDUMP_UNIT` 같은 충돌 전용 메타데이터를 쓰고 호스트, 부팅, 시각과 실행 파일을 대조합니다.
4. **자료에 행이 없으면 충돌이 없었다고 볼 수 있나요?** 열람 범위, 수집 경로, 부팅, 보존 기간을 확인하고 어디까지 조사했는지 기록합니다.

검사 10건을 재현하고 어떤 증거가 종료, 수집, 현재 접근 가능성을 뒷받침하는지 설명할 수 있으면 완료입니다. [systemd 서비스 호출 조사]({{ '/ko/wiki/systemd-service-invocation-evidence/' | relative_url }})에서 서비스 이력 대조를 이어갈 수 있습니다.

## 공식 참고자료

검토일 2026-12-17.

- [Linux core(5)](https://man7.org/linux/man-pages/man5/core.5.html), [waitpid(2)](https://man7.org/linux/man-pages/man2/waitpid.2.html), [PR_SET_DUMPABLE(2const)](https://man7.org/linux/man-pages/man2/PR_SET_DUMPABLE.2const.html) · 2026년 12월 검토. 커널 덤프 전달, 대기 상태와 덤프 가능 여부.
- [systemd-coredump](https://www.freedesktop.org/software/systemd/man/latest/systemd-coredump.html) · 2026년 12월 업스트림 매뉴얼 검토. 처리기 경로와 충돌 전용 저널 필드.
- [coredumpctl](https://www.freedesktop.org/software/systemd/man/latest/coredumpctl.html), [coredump.conf](https://www.freedesktop.org/software/systemd/man/latest/coredump.conf.html), [journalctl](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html) · 2026년 12월 업스트림 매뉴얼 검토. 상태, 보존 정책, 조회 방법. 설치된 버전을 따로 확인하세요.
