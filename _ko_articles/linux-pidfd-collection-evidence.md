---
title: "Linux pidfd 조사 · 수집을 한 프로세스의 수명에 연결하기"
description: "숫자 PID 경로와 커널 프로세스 핸들을 구분하고 procfs 수집 중 프로세스 종료를 확인합니다."
category: dfir
tags: [Linux, Process Identity, pidfd, procfs, Blue Team, DFIR]
level: Beginner
updated: "2026-12-02"
translation_url: /wiki/linux-pidfd-collection-evidence/
---

수집기가 `/proc/481/stat`을 읽고 이어서 `/proc/481/cmdline`을 엽니다. 두 작업 사이에 프로세스가 종료되면 PID 481이 다른 프로세스에 돌아갈 수 있습니다. 두 번 모두 읽기에 성공했다는 사실만으로는 같은 프로세스의 값인지 알 수 없습니다. Linux의 프로세스 파일 디스크립터를 사용하면 수집 중 특정 프로세스의 수명을 추적할 수 있습니다.

## 1. 서로 다른 참조 세 가지 이해하기

**프로세스 ID(PID)**는 PID 네임스페이스 안에서 부여되는 숫자입니다. **PID 네임스페이스**는 프로세스에 어떤 번호를 부여하고 관찰자가 어떤 번호로 접근할 수 있는지 정합니다. **파일 디스크립터**는 관찰 프로그램 안에서 커널 객체를 가리키는 번호입니다. `pidfd_open(pid, 0)`으로 얻은 **pidfd**는 호출 시점에 그 번호가 가리킨 프로세스를 참조합니다. 프로세스를 멈추거나 숫자 PID를 계속 예약하는 기능은 없습니다. 이미 수행한 숫자 조회와의 관계는 따로 확인합니다.

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/linux-pidfd-collection-evidence-ko.svg' | relative_url }}" width="360" height="385" alt="숫자 PID 경로는 열 때마다 다시 조회합니다. pidfd는 참조한 프로세스의 종료를 관측합니다. 열린 proc 디렉터리에서 상대 경로로 읽으면 같은 PID를 받은 다른 프로세스로 넘어가지 않습니다." />
  <figcaption>수명은 pidfd로 관측하고, procfs 항목은 열린 프로세스 디렉터리를 기준으로 읽습니다.</figcaption>
</figure>

| 참조 | 무엇을 따라가나요? | 주요 한계 |
| --- | --- | --- |
| 새 `/proc/PID/…` 경로 | 해당 procfs 마운트에서 숫자로 조회 | PID가 재사용되면 이후에 연 파일이 다른 프로세스의 것일 수 있습니다. |
| 열린 `/proc/PID` 디렉터리와 상대 경로 | 이미 선택한 procfs 디렉터리 | 프로세스가 종료되면 접근이 실패할 수 있습니다. 이전 디렉터리의 디스크립터는 같은 PID를 받은 다른 프로세스의 항목으로 넘어가지 않습니다. |
| `pidfd_open(pid, 0)`과 poll | 핸들을 얻을 때 선택한 프로세스. 플래그가 0이면 스레드 그룹 종료 관측 | poll로 상태를 확인합니다. 일반 읽기로 프로세스 데이터가 나오지는 않습니다. |
| 기록한 부팅 ID, 네임스페이스 관점, PID, 시작 틱 | 서로 다른 시점에 수집한 자료의 비교 맥락 | 값이 맞으면 관측을 연결하는 데 도움이 됩니다. 실행 중의 핸들과 실행 파일은 각각 별도로 확인합니다. |

pidfd와 procfs 디렉터리는 **따로 열어야** 합니다. 하나는 호출자의 PID 관점, 다른 하나는 procfs 마운트의 PID 관점을 사용합니다. 컨테이너에서는 두 관점이 다를 수 있습니다. 같은 관점인지 확인하거나 검증된 네임스페이스 증거로 번호를 연결하세요. `NStgid`는 보이는 스레드 그룹 ID, `NSpid`는 스레드 ID입니다. 운영 조사에서는 승인 범위 안에서 관점과 네임스페이스 식별자를 남깁니다. 컨테이너의 PID 숫자만 보고 같은 번호의 호스트 프로세스와 연결하지 않습니다.

## 2. 정상 수집과 수집 도중의 종료

가상의 사고 조사에서 에이전트가 작업 프로세스의 메타데이터를 수집합니다. 관리 프로그램이 수집기와 맞는 PID 관점의 프로세스 식별 정보를 제공합니다. 수집기는 pidfd와 프로세스 디렉터리를 열고, 종료 알림이 없음을 확인합니다. 열린 디렉터리를 기준으로 필요한 항목을 읽고 다시 pidfd를 확인합니다. 수집 시작·종료 시각과 `stat`의 시작 시각 필드를 남깁니다. 결과는 그 구간에 읽은 값을 설명합니다. 항목을 읽는 사이에도 프로그램의 상태가 바뀔 수 있습니다. 예를 들어 `execve`는 PID를 유지하면서 실행 이미지를 교체할 수 있습니다.

다음 번에는 작업 프로세스가 자료를 읽는 동안 종료됩니다. pidfd에 종료가 통지됩니다. 부모 프로세스가 종료 상태를 회수한 뒤에는 기존 proc 디렉터리에서 새 속성을 가져올 수 없습니다. 숫자 경로만으로 다시 접근하면 다른 프로세스에서 자료를 읽을 수 있습니다. 이미 읽은 값은 종료 관측과 함께 일부 수집으로 보존하세요. 새로운 PID 조회 결과는 신원을 다시 확인합니다.

일반적인 `pidfd_open` 시스템 호출은 Linux 5.3에서 처음 제공됐습니다. poll 계열 API에서 종료를 관측할 수 있습니다. 현재 매뉴얼은 종료 시 읽기 준비 상태, 회수 후에는 연결 종료 이벤트를 설명합니다. 실습에서는 준비 상태의 변화를 확인합니다. 버전마다 동작 차이가 있을 수 있으므로 심화 조사에서는 실제 마스크와 커널 버전을 기록합니다.

## 3. 블루팀 수집·탐지·대응

1. **시작 기록을 확보합니다.** 호스트 식별자, 부팅 ID, PID 관점, PID, `stat` 22번 필드의 시작 틱, 수집 시각을 함께 보존합니다. 승인된 최소 항목만 읽습니다. 경과 시간으로 변환한다면 틱 빈도도 기록하세요. 오래된 경보에 PID만 있으면 나중에 조회한 프로세스가 같은 대상이었는지 설명하기 어렵습니다.
2. **두 핸들을 연 시점을 확인합니다.** 환경이 지원하면 proc 디렉터리보다 pidfd를 먼저 엽니다. PID 관점이 맞는 경우 디렉터리를 연 뒤 pidfd에 종료가 통지되지 않았는지 확인하고, 관측한 시작 틱을 최초 기록과 비교합니다. 여러 항목을 읽기 전과 후에 poll을 호출합니다. 도중에 종료가 보이면 별도 근거가 확인될 때까지 일부 수집이나 귀속 미확인으로 분류하세요. 서비스 호출 ID나 이미 기록된 프로세스 시작 이벤트 같은 식별 자료도 남깁니다.
3. **실패를 분류합니다.** 프로세스가 정상 종료되고 회수될 수 있습니다. 마운트와 접근 제어 때문에 procfs 항목이 숨겨지거나 거부될 수도 있습니다. 경로가 사라짐, 권한 거절, 종료 알림은 각각 다른 현상입니다. 오류값, 네임스페이스 관점, 수집 구간을 기록합니다. 서비스의 실행 이미지가 예상과 다르다면 승인된 교체와 설명되지 않은 변경 모두를 고려하고 서비스 및 실행 기록을 대조합니다.
4. **수집 결과를 후속 대응과 연결합니다.** 일부 자료라면 상태와 시각을 붙여 보존합니다. 재시작한 워크로드에는 새 프로세스의 식별 정보와 확인 가능한 서비스 호출 ID를 사용합니다. 이전 pidfd는 원래 프로세스를 계속 참조합니다. 종료를 관측했다면 원인은 서비스, 커널, 앱 로그에서 별도로 조사합니다.

## 4. 직접 만든 자식 프로세스에서 두 단계 관측하기

본인 소유 또는 명시적 사용 승인을 받은 Linux에서 실행하세요. procfs가 마운트돼 있고 PID 관점이 일치해야 합니다. Linux 5.3 이상과 `os.pidfd_open`을 제공하는 Python 3.9 이상을 사용합니다. <a href="{{ '/assets/labs/linux-pidfd-collection-evidence/pidfd-cases.csv' | relative_url }}" download="pidfd-cases.csv">pidfd-cases.csv</a>를 내려받고 아래 코드를 같은 폴더의 `review_pidfd.py`로 저장한 뒤 `python3 review_pidfd.py`를 실행합니다. 입력 파이프에서 대기하는 자식 프로세스를 만들고 두 핸들을 엽니다. 파이프를 닫으면 자식이 종료되고 부모가 종료 상태를 회수합니다. 외부 대상이나 PID 재사용을 강제하는 작업은 없습니다. CSV는 기대값이고 결과는 실제 로컬 시스템 호출에서 얻습니다.

```python
import csv
import errno
import os
from pathlib import Path
import select
import subprocess
import sys


def snapshot(proc_directory):
    try:
        descriptor = os.open("stat", os.O_RDONLY, dir_fd=proc_directory)
        with os.fdopen(descriptor, "rb") as entry:
            stat = entry.read()
    except OSError as error:
        if error.errno in {errno.ENOENT, errno.ESRCH}:
            return "unavailable"
        raise
    # Fields after the final ") " start at field 3, so field 22 is index 19.
    prefix, separator, fields = stat.rpartition(b") ")
    if not prefix or not separator or int(fields.split()[19]) < 0:
        raise ValueError("Invalid /proc stat")
    return "available"


def observe():
    command = [sys.executable, "-c", "import sys; sys.stdin.buffer.read(1)"]
    with subprocess.Popen(command, stdin=subprocess.PIPE) as child:
        try:
            pidfd = os.pidfd_open(child.pid)
            try:
                directory = os.open(f"/proc/{child.pid}", os.O_RDONLY | os.O_DIRECTORY)
                try:
                    poller = select.poll()
                    poller.register(pidfd, select.POLLIN)
                    before = (bool(poller.poll(0)), snapshot(directory))
                    child.stdin.close()
                    if child.wait(timeout=5) != 0:
                        raise RuntimeError("Child did not exit normally")
                    events = poller.poll(1000)
                    if any(mask & (select.POLLERR | select.POLLNVAL) for _, mask in events):
                        raise RuntimeError(f"Unexpected pidfd poll error: {events}")
                    after = (bool(events), snapshot(directory))
                finally:
                    os.close(directory)
            finally:
                os.close(pidfd)
        finally:
            child.stdin.close()
    return {"before_exit": before, "after_reap": after}


def main(path):
    with path.open(newline="", encoding="utf-8") as stream:
        expected = {
            row["phase"]: (row["pidfd_ready"] == "yes", row["relative_stat"])
            for row in csv.DictReader(stream)
        }
    observed = observe()
    for phase, result in observed.items():
        print(f"{phase}: pidfd_ready={result[0]}, relative_stat={result[1]}")
    if observed != expected:
        raise SystemExit(f"Mismatch: expected {expected}, observed {observed}")


if __name__ == "__main__":
    if not hasattr(os, "pidfd_open"):
        raise SystemExit("Requires Python 3.9+ with Linux pidfd_open support")
    fixture = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("pidfd-cases.csv")
    main(fixture)
```

| 단계 | 기대 관측 |
| --- | --- |
| `before_exit` | pidfd가 준비 상태가 아니며 디렉터리 기준의 `stat` 읽기가 성공합니다. |
| `after_reap` | pidfd가 준비 상태로 바뀌고, 앞서 연 디렉터리의 `stat`은 더 이상 읽을 수 없습니다. |

Python에 `pidfd_open`이 없거나 시스템 호출이 거부되거나 procfs에 접근할 수 없다면 OS, Python 바인딩, PID 관점과 실행 정책을 확인하세요. 권한 오류와 프로세스 종료는 구분해 기록합니다. 검사기가 불일치를 잡는지 확인하려면 CSV 사본에서 `after_reap,yes,unavailable`을 `after_reap,no,unavailable`로 변경한 뒤 `python3 review_pidfd.py altered.csv`를 실행하세요. 종료 코드가 0이 아니어야 합니다. 실습에서 실행한 범위는 자식의 종료와 회수입니다. 숫자 재사용과 네임스페이스 간 수집은 공식 문서로 확인했습니다.

## 5. 확인 문제와 완료 기준

1. **숫자 경로를 두 번 읽어 모두 성공했습니다. 무엇이 더 필요한가요?** 같은 PID 관점과 수집 구간에서 두 항목이 한 프로세스에 속했다는 근거를 확인합니다.
2. **pidfd로 실행 파일이 그대로였다는 사실도 알 수 있나요?** pidfd는 프로세스의 수명에 연결됩니다. exec로 이미지가 바뀔 수 있으므로 실행 이벤트나 실행 파일 증거를 확인합니다.
3. **회수 후 상대 경로 읽기가 실패했습니다. 무엇을 남기나요?** 일부 수집 자료, 최초 프로세스의 맥락, 종료 근거를 함께 보존합니다. 새 조회는 따로 검증합니다.

숫자 경로 조회, 열린 프로세스 핸들, 과거 기록의 식별 필드를 구분해 설명하고 실습에서 두 단계의 결과를 재현하면 학습을 마쳤습니다.

## 공식 참고자료

검토일은 **2026-12-02**입니다. 현재 Linux 및 Python 문서에서 시스템 호출, procfs와 Python 바인딩을 확인했습니다. Linux 5.3과 Python 3.9는 각 기능의 최초 도입 시점입니다. 세부 동작은 배포 중인 버전과 설정에서 확인합니다.

- [Linux man-pages · pidfd_open(2)](https://man7.org/linux/man-pages/man2/pidfd_open.2.html)
- [Linux kernel · The /proc filesystem](https://docs.kernel.org/filesystems/proc.html)
- [Linux man-pages · proc_pid_stat(5)](https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html)
- [Linux man-pages · proc_pid_status(5)](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html)
- [Linux man-pages · pid_namespaces(7)](https://man7.org/linux/man-pages/man7/pid_namespaces.7.html)
- [Linux man-pages · execve(2)](https://man7.org/linux/man-pages/man2/execve.2.html)
- [Python · os.pidfd_open](https://docs.python.org/3/library/os.html#os.pidfd_open)

[이전 · Linux 프로세스 식별 증거]({{ '/ko/wiki/linux-process-evidence/' | relative_url }}) · [다음 · 열린 파일과 삭제된 경로]({{ '/ko/wiki/linux-open-file-evidence/' | relative_url }}) · [systemd 서비스 호출 증거 비교]({{ '/ko/wiki/systemd-service-invocation-evidence/' | relative_url }})
