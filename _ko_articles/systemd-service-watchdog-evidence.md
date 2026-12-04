---
title: "systemd 서비스 워치독 · 하트비트 누락부터 복구까지"
description: "워치독 결과, 같은 부팅에서의 재시작, 실제 서비스 회복을 가상 기록과 로컬 라이브러리 실습으로 구분합니다."
category: dfir
tags: [Linux, systemd, Journald, Availability, Blue Team, DFIR]
level: Beginner
updated: "2026-12-04"
translation_url: /wiki/systemd-service-watchdog-evidence/
---

Linux 작업자가 큐에서 일을 처리하지 않습니다. 저널에 워치독 실패가 찍힌 뒤 systemd가 유닛을 다시 시작합니다. 어느 실행이 실패했는지, 실제로 새 실행이 시작됐는지, 언제부터 일을 다시 처리했는지 각각 확인해 보세요. 세 시점은 서로 다를 수 있습니다.

## 1. 어떤 워치독을 조사하나요?

**서비스 워치독**은 systemd 서비스 관리자가 한 번의 서비스 실행을 감시하는 타이머입니다. `WatchdogSec=`는 시작 절차가 끝난 뒤 적용되는 제한 시간입니다. 해당 프로토콜을 지원하는 애플리케이션은 알림 소켓으로 `WATCHDOG=1`을 주기적으로 보냅니다. 여유 시간을 두기 위해 문서에서는 워치독 간격의 절반 주기로 보내도록 권고합니다. `NotifyAccess=`는 관리자에게 알림을 보낼 수 있는 서비스 프로세스를 제한합니다. 워치독 알림이 필요하고 해당 설정을 생략했다면 기본적으로 `main`을 적용합니다. 보조 프로세스가 보냈다고 기록했더라도 관리자가 그 알림을 수락하거나 해당 유닛에 연결하지 못했을 수 있습니다.

| 증거 | 답할 수 있는 질문 | 추가 확인 |
|---|---|---|
| `Type=notify`에서 `READY=1` | 서비스가 관리자에게 시작 조건을 충족했다고 알렸나요? | 실제 요청이나 작업을 실행해 기능을 확인합니다. |
| 관리자가 수락한 `WATCHDOG=1` | 그 실행의 특정 시점에 하트비트가 들어왔나요? | 처리 중인 작업과 연동되는지, 기한 안에 계속 오는지 확인합니다. |
| 해당 실행의 `Result=watchdog` | 관리자가 워치독 조치를 기록했나요? | 기한 초과와 애플리케이션의 명시적 요청을 구분하고 근본 원인을 찾습니다. |
| `start-limit-hit` | 시작 횟수 제한으로 후속 시작이 차단됐나요? | 제한에 앞서 발생한 실패를 찾아봅니다. |
| 하드웨어 워치독 리셋 증거 | 호스트 또는 플랫폼 차원의 복구가 있었나요? | 부팅 ID, 커널 또는 하드웨어 관리 기록, 중단 구간을 대조합니다. |

하드웨어 워치독은 별개입니다. 지원되는 장치가 있으면 `RuntimeWatchdogSec=`로 시스템 관리자가 해당 장치를 주기적으로 갱신하도록 설정할 수 있습니다. 장치를 정해진 시간 안에 갱신하지 않으면 호스트를 재설정할 수 있습니다. 로드 밸런서의 상태 확인은 또 다른 관측입니다. 예를 들어 요청 처리 스레드가 막혀도 하트비트 전용 스레드가 살아 있으면 로컬 하트비트는 계속 도착할 수 있습니다.

## 2. 한 번의 실행 따라가기

![서비스가 시작되면 관리자는 하트비트를 기다립니다. 기한 초과나 애플리케이션의 명시적 요청으로 워치독이 동작할 수 있습니다. 재시작 정책과 횟수 제한을 확인한 뒤 새 실행이 작업을 처리하는지 확인합니다.]({{ '/assets/diagrams/systemd-service-watchdog-evidence-ko.svg' | relative_url }})

*같은 부팅 ID 안에서 사건을 연결하세요. 새 실행의 시작과 애플리케이션 기능 회복에는 각각 증거가 필요합니다.*

가상의 큐 작업자는 `Type=notify`, 워치독 제한 시간 12초, `Restart=on-watchdog`, 별도의 재시작 지연을 적용합니다. 부팅 이후 단조 시계 200초에 관리자가 준비 완료 알림을 받고, 작업자는 206초와 212초 즈음에 하트비트를 보냅니다. 이후 작업 처리가 멈추고 관리자가 수락한 하트비트도 더는 없습니다. 약 224초에 관리자는 워치독 타임아웃을 기록합니다. 이때 systemd는 기본적으로 SIGABRT를 보내 서비스를 종료하며, `WatchdogSignal=`에 설정한 신호로 바꿀 수 있습니다. 코어 덤프가 보존되는지는 호스트와 서비스 정책에 따라 달라집니다.

관리자는 `Restart=`와 유닛 시작 횟수 제한에 따라 다시 시작할 수 있습니다. 같은 부팅 안에서 새 실행에는 새로운 실행 ID가 부여됩니다. 시작 기록은 관리자가 유닛을 시작했음을 보여 주고, 테스트 작업 완료나 서비스 지표는 그 관측 범위의 기능 회복을 뒷받침합니다. 재시작 예약, 재시작 횟수 증가, 실행 중 상태만으로 작업 완료를 입증할 수는 없습니다. 시작 횟수 제한은 자동·수동 시작에 모두 적용됩니다. 시작이 제한으로 막혔다면 앞선 실패의 결과와 구분해 기록하세요.

## 3. 워치독 조치와 원인을 구분하세요

- **기한 초과가 기록된 경우.** 관리자 타임아웃은 알림을 기다리던 구간에서 무엇이 일어났는지 보여 줍니다. 교착 상태, 입출력 지연, CPU 경합, 메모리 압박, 알림의 유닛 귀속 실패를 조사하세요. 애플리케이션이 보냈다는 로그는 송신자 쪽 관측입니다. 실제 수신을 판단하기 전에 송신 프로세스의 역할, 서비스 설정과 권한 경계를 확인하세요.
- **애플리케이션이 명시적으로 요청한 경우.** systemd 243부터 애플리케이션이 내부 오류를 감지해 워치독 조치를 요청하는 알림이 `sd_notify` 문서에 있습니다. 하트비트 기한 초과와 같은 종류의 결과가 날 수 있습니다. 애플리케이션의 기록과 관리자 증거를 함께 확인하세요. `watchdog` 결과만으로 두 경로를 구분할 수 없습니다.
- **신호는 같지만 원인이 다른 경우.** 애플리케이션 스스로 중단해도 SIGABRT가 발생할 수 있습니다. 기록된 서비스 결과, 열람이 승인된 코어 덤프 메타데이터, 애플리케이션 추적을 대조하세요. `oom-kill`이면 사건 전후의 커널이나 cgroup 자료를 확인합니다. [Linux cgroup 메모리 조사]({{ '/ko/wiki/linux-cgroup-memory-evidence/' | relative_url }})도 참고하세요.
- **오용이 의심되는 경우.** 승인되지 않은 유닛 드롭인이나 설정 변경으로 제한 시간, 알림 권한, 재시작 정책이 달라질 수 있습니다. 실제 적용된 설정과 변경 이력을 비교하세요. 반복 재시작은 조사할 단서이지만 배포 결함이나 자원 압박에서도 생깁니다. 프로세스 신호나 로그 공백 한 건만으로 공격자 또는 호스트 재부팅을 추정하지 마세요.

## 4. 수집·탐지·대응

호스트, UTC 시각, 부팅 ID, 정확한 유닛 이름, 확보 가능한 이전·새 실행 ID, 관리자가 기록한 결과, 종료 상태와 당시 자원 지표를 모으세요. 현재 설정은 조회한 시점의 스냅샷입니다. 과거 결과는 보존된 관리자 저널에서 찾아보고, 저널에 해당 필드가 있다면 애플리케이션 기록을 실행 ID와 연결하세요. 다음은 systemd 호스트에서 저널 열람 권한이 있고 해당 유닛의 조사를 승인받았을 때 사용할 수 있는 읽기 전용 예시입니다. 예시 유닛을 바꾸고 부팅 목록에서 사건이 일어난 부팅을 선택하세요. 같은 부팅 안의 순서는 단조 시계로, 여러 호스트를 잇는 타임라인은 UTC 시각으로 비교합니다.

~~~sh
journalctl --list-boots
journalctl -b 0 -u example-worker.service -o short-monotonic
systemctl show example-worker.service -p InvocationID -p Result -p NRestarts -p WatchdogUSec -p Restart -p FragmentPath -p DropInPaths
~~~

`-b 0`은 현재 부팅입니다. 사건이 이전 부팅에 있고 기록이 남아 있다면 해당 부팅 ID를 사용하세요. 상세 필드는 JSON 또는 verbose 출력이 적합합니다. 애플리케이션과 관리자가 남긴 필드의 구성은 서로 다릅니다. [systemd 서비스 실행 조사]({{ '/ko/wiki/systemd-service-invocation-evidence/' | relative_url }})에서 두 기록을 연결하는 방법을 더 볼 수 있습니다. 저널이 비었거나 보존 기간이 지나 삭제됐다면 하트비트 또는 재시작이 없었다고 입증할 수 없습니다.

중요한 유닛의 워치독 실패가 반복되면 영향을 받은 인스턴스 수와 실제 작업 실패를 대조하세요. 변경 작업과 시간이 겹치면 설정의 출처와 독립적인 지표도 확인합니다. 재시작이나 정리 전에 관련 저널, 유닛 경로와 설정, cgroup 카운터, 승인된 애플리케이션 증거를 보존하세요. 기존 사고 대응 절차에 따라 반복 실패를 제한하고, 서비스에 맞는 작업이 성공하는 것을 확인한 뒤 복구로 판단합니다.

## 5. 승인된 오프라인·로컬 실습

<a href="{{ '/assets/labs/systemd-service-watchdog-evidence/watchdog-timelines.json' | relative_url }}" download>watchdog-timelines.json</a>과 <a href="{{ '/assets/labs/systemd-service-watchdog-evidence/review-watchdog.py' | relative_url }}" download>review-watchdog.py</a>를 같은 폴더에 내려받으세요. JSON은 단순화한 관리자 결과와 별도로 수집한 증거를 합친 가상 자료입니다. Python 3.12 실습은 기록을 해석하며 서비스 관리자를 호출하지 않습니다.

~~~sh
python3 review-watchdog.py watchdog-timelines.json
~~~

| 사례 | 기대 결과 | 다음에 확인할 내용 |
|---|---|---|
| A | `watchdog-recovered` | 기한 초과가 기록됐고 같은 부팅의 새 실행에서 테스트 작업을 완료했습니다. |
| B | `restart-unverified` | 재시작이 예약됐습니다. 실제 새 실행을 찾아야 합니다. |
| C | `watchdog-result-only` | 관리자 결과만으로 조치를 일으킨 경로를 알 수 없습니다. |
| D | `other-result` | 워치독 결과가 없는 ABRT의 원인을 따로 조사합니다. |
| E | `watchdog-start-limit` | 어떤 실패들이 쌓여 시작이 차단됐는지 확인합니다. |
| F | `boot-changed` | 새 부팅을 워치독으로 해석하기 전에 호스트 증거를 비교합니다. |
| G | `restart-health-unverified` | 새 실행을 관측했습니다. 독립적인 작업 성공 기록을 확인하세요. |
| H | `watchdog-explicit-trigger` | 애플리케이션이 명시적으로 요청한 기록이 있습니다. 요청하게 된 원인을 조사하세요. |

`libsystemd.so.0`이 설치된 Linux에서는 선택 실습으로 `python3 review-watchdog.py --library-demo`를 실행하세요. 자식 프로세스가 가짜 환경 변수를 넣고 설치된 라이브러리의 `sd_watchdog_enabled()`를 호출합니다. 간격이 없으면 비활성, 자기 PID와 일치하면 12,000,000마이크로초, 다른 PID면 비활성을 출력합니다. 이 결과는 하트비트를 보내기 전에 라이브러리가 애플리케이션에 알려주는 상태를 확인한 것입니다. 소켓이나 서비스 관리자에 접근하지 않습니다. 라이브러리가 없다면 가상 기록 분류만 실행하세요. 입력을 열거나 해석할 수 없다면 현재 폴더·파일 이름·JSON 형식을 확인합니다. 기록 분류와 라이브러리 호출은 Python 3.12와 libsystemd 257.13에서 실행했습니다. 알림 전달, 관리자 귀속, 타임아웃 동작, 재부팅, 재시작 정책은 공식 문서를 검토했습니다.

## 6. 확인 문제와 해설

1. **ABRT가 보이면 워치독 조치인가요?** 해당 실행에 대해 관리자가 기록한 결과를 찾아보세요. 애플리케이션이 스스로 중단할 때도 같은 신호가 발생할 수 있습니다.
2. **`watchdog` 결과만으로 하트비트 중단 원인을 알 수 있나요?** 워치독 조치가 있었다는 증거입니다. 애플리케이션 타임라인, 송신 프로세스의 귀속, 자원 증거를 대조해 기한 초과와 명시적인 요청을 구분하세요.
3. **재시작 뒤 유닛이 실행 중이면 복구됐나요?** 새 실행이 작업에 성공했는지 확인하고 서비스 지표나 해당 기능의 상태 검사로 뒷받침하세요.

**완료 기준.** A~H를 분류하고 A와 G, E와 F를 각각 구분하는 데 필요한 추가 증거를 설명하세요. C의 인계 메모에 확인된 결과와 아직 답하지 못한 질문을 하나씩 적어 보세요.

## 공식 참고자료

2026-12-04 검토. 설정은 업스트림 systemd v261 문서를 기준으로 확인했고 라이브러리 실습은 libsystemd 257.13으로 실행했습니다. 조사 전에는 배포판 버전과 백포트 여부를 확인하세요.

- [systemd.service, v261](https://www.freedesktop.org/software/systemd/man/261/systemd.service.html), [systemd.unit](https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html) · 워치독 제한 시간, 알림 권한, 재시작 정책과 시작 횟수 제한.
- [sd_notify](https://www.freedesktop.org/software/systemd/man/latest/sd_notify.html), [sd_watchdog_enabled](https://www.freedesktop.org/software/systemd/man/latest/sd_watchdog_enabled.html) · 알림 의미, v243부터 지원하는 명시적 요청, 권장 하트비트 간격.
- [systemd.exec](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html), [journalctl, v257](https://www.freedesktop.org/software/systemd/man/257/journalctl.html), [systemd-system.conf](https://www.freedesktop.org/software/systemd/man/latest/systemd-system.conf.html) · 서비스 결과, 저널 시각과 하드웨어 워치독.
