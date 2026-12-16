---
title: "Linux 프로세스 종료 증거 · 종료 코드와 시그널 구분하기"
description: "Linux 부모의 대기 결과, Bash 상태값, systemd 실행 결과를 비교하고 실제 자식 프로세스로 일곱 가지 대조 실험을 합니다."
category: dfir
tags: [Linux, Process Investigation, Bash, systemd, DFIR, Blue Team]
level: Beginner
updated: "2026-12-08"
translation_url: /wiki/linux-process-exit-evidence/
---

**학습 순서** · [Linux 프로세스 식별]({{ '/ko/wiki/linux-process-evidence/' | relative_url }}) → 프로세스 종료 → [systemd 서비스 호출 조사]({{ '/ko/wiki/systemd-service-invocation-evidence/' | relative_url }}). 메모리 관련 종료가 의심되면 [cgroup 메모리 조사]({{ '/ko/wiki/linux-cgroup-memory-evidence/' | relative_url }})로 이어서 살펴보세요.

보고서 작업에 `143`이 남았습니다. 프로그램이 이 코드를 반환했을까요, 시그널을 받고 종료됐을까요? 숫자 하나만으로는 구분할 수 없습니다. 먼저 어느 프로세스나 래퍼가 그 숫자를 남겼는지 찾고, 자식 프로세스와 실제 업무 결과에 관해 무엇을 기록했는지 확인하세요.

## 1. 프로세스에서 호출자까지 결과 따라가기

**프로세스**는 실행 중인 프로그램의 인스턴스입니다. **부모 프로세스**는 **대기(wait)** 인터페이스를 통해 자식의 상태 변화를 수집할 수 있습니다. 운영체제는 프로세스가 종료 코드를 반환한 경우와 시그널로 종료된 경우를 구분합니다. 여기서 *정상 종료*는 종료 경로를 뜻하므로, 정상 종료로 분류된 프로그램도 오류를 반환했을 수 있습니다.

**종료 코드**는 정상 종료를 통해 반환되는 값입니다. 보통 0은 성공이며, 0이 아닌 값의 의미는 프로그램이 정합니다. **시그널**은 프로세스에 전달되는 알림입니다. 예를 들어 `SIGTERM`을 처리하고 마지막에 정상 종료할 수도 있고, 기본 동작에 따라 시그널로 종료될 수도 있습니다. 대기 결과는 프로세스의 종료 방식을 알려 주며, 발신자를 확인하려면 다른 자료가 필요합니다. **래퍼(wrapper)**는 셸이나 작업 실행기처럼 자식 프로그램을 호출해 자체 상태를 보고하거나 자식의 결과를 더 단순한 값으로 바꾸는 구성 요소입니다.

<figure>
  <img src="{{ '/assets/diagrams/linux-process-exit-ko.svg' | relative_url }}" alt="종료 코드 143과 기본 동작에 따른 SIGTERM 종료는 Linux waitid에서 서로 다르지만 Bash에서는 모두 143으로 표시됩니다. 대기 결과의 이유와 값을 함께 수집합니다." width="480" height="375">
  <figcaption>그림 1. 서로 다른 자식 종료 결과가 Bash에서 같은 숫자로 표시될 수 있습니다. 부모의 대기 결과에는 두 경우를 구분할 정보가 남습니다.</figcaption>
</figure>

| 증거 | 값의 의미 | 함께 확인할 항목 |
| --- | --- | --- |
| Linux `waitid()` | 자식이 종료됐을 때 `si_code`는 이유를, `si_status`는 값을 담습니다. `CLD_EXITED`면 종료 코드, `CLD_KILLED`나 `CLD_DUMPED`면 시그널 번호입니다. | 종료 이유와 값을 함께 보존합니다. 다른 이유 값은 종료 전 상태 변화를 나타낼 수 있습니다. |
| Linux `waitpid()` | 자식 PID를 반환하고 별도 인자에 인코딩된 상태값을 씁니다. | `WIFEXITED`를 확인하고 `WEXITSTATUS`를, `WIFSIGNALED`를 확인하고 `WTERMSIG`를 읽습니다. |
| Bash `$?` | 직전 포그라운드 파이프라인이 보고한 상태입니다. 명령이 치명적인 시그널 N으로 종료되면 Bash는 `128 + N`을 사용합니다. | 즉시 저장하세요. 셸과 단계, 래퍼의 상태 변환 여부에 따라 해석이 달라질 수 있습니다. |
| systemd 유닛과 주 프로세스 | `Result`는 유닛 결과입니다. 기록된 주 프로세스 결과는 `ExecMainCode`와 `ExecMainStatus`를 함께 읽습니다. | 실행 ID, 서비스 유형, 유닛 설정과 저널을 확인합니다. 재시작한 뒤에는 다른 실행의 결과를 보여 줄 수 있습니다. |

## 2. 정상 실행과 가려진 오류

가상의 야간 내보내기 작업에서 프로그램은 실행 ID `report-42`로 시작해 전체 보고서를 출력하고 0으로 종료합니다. 뒷단 압축 프로그램도 0으로 끝납니다. 래퍼는 두 단계의 상태를 각각 남기고, 수신 시스템은 같은 실행 ID에 대해 새 파일의 해시와 크기를 확인합니다. 단계별 결과에 출력물과 수신 기록이 더해져 업무 성공을 뒷받침합니다.

이번에는 내보내기 프로그램이 일부만 출력한 뒤 7로 종료했다고 가정해 보세요. 압축 프로그램은 받은 데이터만 정상적으로 압축하고 0으로 끝날 수 있습니다. Bash는 기본적으로 마지막 단계의 값을 파이프라인 상태로 사용하므로 집계값만 수집하는 감시 시스템은 성공으로 기록할 수 있습니다. `pipefail`을 켜면 오른쪽에서 가장 가까운 0이 아닌 상태를 선택하고, 전부 성공하면 0을 반환합니다. Bash의 `PIPESTATUS`에는 각 단계의 값이 들어갑니다. 다음 포그라운드 명령이 이 배열을 바꿀 수 있으므로 같은 셸에서 즉시 저장하세요. 뒤쪽 명령이 의도대로 입력을 일찍 닫아서 앞쪽에 `SIGPIPE`가 발생할 수도 있으므로, 단계별로 약속된 동작을 확인한 뒤 판정합니다.

래퍼가 항상 성공을 반환하도록 작성되면 실수나 의도적인 변경으로 실패 기록이 빠질 수 있습니다. 승인된 래퍼 설정과 변경 전후의 기록을 대조하세요. 집계 상태값만으로 변경 의도까지 단정할 수는 없습니다.

## 3. 원래 종료 결과를 수집하고 교차 확인하기

1. **실행과 기록 주체를 식별합니다.** UTC 시각, 호스트와 부팅 ID, 필요한 경우 프로세스 시작 시각과 PID 네임스페이스, 서비스나 작업 실행 ID, 값을 담고 있던 필드명을 보존하세요. 변환된 값과 함께 감독 프로세스가 보고한 이유와 원래 값을 저장합니다. 래퍼와 작업 프로세스의 PID가 같다고 가정하지 말고 실제 작업 PID로 대조합니다.
2. **감독 정책을 읽습니다.** 유닛과 저널을 읽을 권한이 있는 승인된 systemd 호스트에서 다음 읽기 전용 명령으로 현재 설정과 이력을 확인할 수 있습니다. 예시 유닛 이름을 바꾸고 조사할 부팅과 시간 범위를 선택하세요. 두 명령은 서로 다른 시점의 기록을 보여 줄 수 있으므로 실행 ID부터 비교합니다.

   ```bash
   systemctl show report-export.service \
     -p InvocationID -p ExecMainPID -p ExecMainCode \
     -p ExecMainStatus -p Result -p SuccessExitStatus
   journalctl -b -u report-export.service --output=short-iso-precise
   ```

3. **종료를 실제 업무 및 원인과 연결합니다.** 파이프라인 오류가 가려졌다면 단계별 상태, 표준 오류, 래퍼 버전, 출력 크기나 해시를 보존하세요. 재시도 전에는 불완전한 파일이 이미 전달됐는지와 중복 처리 정책을 확인합니다. 강제 종료가 의심된다면 같은 인스턴스와 시각으로 배포·스케줄러 이벤트, 수집된 경우 시그널 감사 기록, 커널이나 감독 프로세스 기록을 대조하세요. 셸의 `137`은 Bash의 `SIGKILL` 표현과 일치하지만 프로그램이 직접 반환할 수도 있습니다. `SIGKILL`이 확인돼도 발신자는 별도 증거가 필요합니다. cgroup v2의 `memory.events.local`에서 `oom_kill`이 증가한 것은 해당 그룹의 증거입니다. 특정 프로세스는 커널의 희생 프로세스 기록이나 이에 준하는 실행 기록으로 식별하세요.

systemd는 `SuccessExitStatus=`로 특정 코드나 시그널을 성공으로 분류할 수 있습니다. 이 설정은 종료 코드 자체를 바꾸지 않습니다. 반대로 주 프로세스의 종료 상태와 별개로 타임아웃이나 보조 명령 실패 때문에 유닛이 실패할 수 있습니다. 감독자가 평가한 범위를 확인하고, 실제 업무 성공은 뒷단 증거와 대조하세요.

## 4. Linux 시험 환경에서 실습하기

[linux-process-exit-lab.py 다운로드]({{ '/assets/labs/linux-process-exit-lab.py' | relative_url }}){: download="linux-process-exit-lab.py"}. 본인이 관리하는 Linux 작업 공간에서 Python 3.8 이상과 Bash로 실행하세요. 고정된 실습 명령만 실행하며, 직접 생성한 실습용 자식에게만 시그널을 보냅니다. 운영 로그 읽기, 관리자 권한, 네트워크 접속은 필요 없습니다.

```bash
python3 linux-process-exit-lab.py
```

코드 143으로 종료한 자식과 기본 동작으로 `SIGTERM`에 종료된 자식을 먼저 예측하세요. 대기 결과는 각각 `CLD_EXITED, 143`과 `CLD_KILLED, 15`이며 Bash는 둘 다 143을 보고합니다. 파이프라인의 개별 상태는 두 실험 모두 `7 0`이고, `pipefail`을 켜면 전체 상태가 0에서 7로 바뀝니다. 마지막 줄은 `PASS 7/7 Linux waitid and Bash controls`입니다.

파일을 열 수 없다면 다운로드 파일 이름과 터미널의 현재 위치를 확인하세요. Linux나 Bash가 없다는 메시지가 나오면 Bash가 `PATH`에 있는 Linux 시험 환경을 사용합니다. 격리 환경이 자식 생성을 제한한다면 승인된 다른 시험 환경에서 실행하세요. 기대 상태와 다르면 출력에 표시된 실제 값과 기대 값을 비교해 커널 결과인지 래퍼가 보여 준 결과인지 먼저 확인합니다.

**검증 범위.** Python 3.12.16과 GNU Bash 5.2.37로 Linux 자식 프로세스를 실제 실행해 7개 대조 실험을 검증했습니다. 보고서 타임라인은 가상입니다. systemd와 cgroup 수집 예시는 공식 문서로 검토했으며, 실제 서비스나 OOM 워크로드, 운영 호스트에서는 실행하지 않았습니다.

## 5. 확인 문제와 완료 기준

1. **작업 요약에 143이 남았습니다. 정상 종료와 시그널 종료를 어떻게 구분하나요?** 부모나 감독자의 대기 이유와 값을 함께 확인합니다. `CLD_EXITED`와 143의 조합은 `CLD_KILLED`와 15의 조합과 다릅니다.
2. **단계별 값은 `7 0`, 전체 값은 0입니다. 내보내기가 성공했나요?** 마지막 단계는 성공했고 첫 단계는 오류를 반환했습니다. 완료로 기록하기 전에 출력물과 수신 기록을 확인합니다.
3. **작업 프로세스가 `SIGKILL`로 종료된 것은 확인했습니다. 메모리 부족이 원인이라고 보고해도 될까요?** 메모리 압박 기록과 함께 해당 프로세스와 일치하는 커널 희생 프로세스 기록이나 이에 준하는 증거를 찾으세요. 시그널은 종료 방식을 알려 주며 원인을 밝히려면 추가 증거가 필요합니다.

실험 7건을 모두 재현하고, 각각 누가 보고한 값인지 구분해 보세요. 영향받은 작업의 완료 여부나 중단 원인을 확인할 독립 증거를 제시할 수 있으면 이 장을 완료한 것입니다.

## 공식 참고자료

검토일은 2026-12-08입니다. 실습은 Bash 5.2와 Python 3.12를 사용했습니다. Linux 매뉴얼과 cgroup v2 자료는 Linux 인터페이스를 설명합니다. 운영 조사에서는 설치된 systemd 버전, 설정과 수집 범위를 확인하세요.

- [Linux man-pages · wait, waitpid, waitid](https://man7.org/linux/man-pages/man2/waitpid.2.html)
- [GNU Bash Reference Manual · 파이프라인, 종료 상태, Bash 변수](https://www.gnu.org/software/bash/manual/bash.pdf)
- [systemd 262 · 서비스 설정과 종료 분류](https://www.freedesktop.org/software/systemd/man/262/systemd.service.html#SuccessExitStatus=)
- [systemd 262 · 프로세스 종료와 서비스 결과 필드](https://www.freedesktop.org/software/systemd/man/262/systemd.exec.html)
- [Linux 커널 · cgroup v2 메모리 이벤트](https://www.kernel.org/doc/html/latest/admin-guide/cgroup-v2.html#memory-interface-files)

## 종료 뒤 코어 덤프 자료 확인하기

[Linux 코어 덤프 조사]({{ '/ko/wiki/linux-coredump-retention-evidence/' | relative_url }})에서 종료 상태, 처리기 메타데이터와 메모리 이미지의 접근 가능 여부를 구분합니다.
