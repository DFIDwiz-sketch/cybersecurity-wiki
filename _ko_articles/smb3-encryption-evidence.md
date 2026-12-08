---
title: "SMB 3 암호화 증거 · 네트워크에서 어디까지 보이나요?"
description: "SMB 버전 협상, 암호화 정책, 실제 파일 작업의 보호 여부를 패킷 헤더와 엔드포인트 기록으로 구분합니다."
category: network
tags: [SMB, SMB Encryption, Windows Security, Packet Capture, Blue Team, DFIR]
level: Beginner
updated: "2026-12-02"
translation_url: /wiki/smb3-encryption-evidence/
---

워크스테이션이 공유 폴더에 접속한 뒤 센서에서 전송량이 큰 SMB 연결이 보입니다. 파일 서버에서 해당 공유의 암호화를 요구했지만 캡처에는 파일 이름이 없습니다. 어디까지 보고할 수 있을까요? 두 장비가 합의한 버전, 당시 적용된 정책, 실제로 캡처한 메시지 형식부터 따로 확인하세요. 연결 순서가 낯설다면 [SMB 보안 기초]({{ '/ko/wiki/smb-security/' | relative_url }})부터 읽어 보세요.

## 1. 보호 기능마다 역할이 다릅니다

SMB(Server Message Block)는 네트워크 공유에서 파일 열기와 읽기 같은 작업을 전달하는 프로토콜입니다. **다이얼렉트**는 양쪽 장비가 선택한 프로토콜 버전입니다. **세션**은 인증된 통신 문맥을 뜻합니다. **트리 연결**은 그 세션에서 특정 공유 리소스에 연결하는 단계입니다. 서버 전체나 공유별로 암호화를 요구할 수 있고, Windows 클라이언트도 자체 요구 조건을 둘 수 있습니다. 여러 공유가 한 세션을 사용할 수 있으므로 어느 범위에 정책이 적용됐는지 기록하세요.

| 기능 | 무엇을 보호하나요? | 증거를 어떻게 읽나요? |
|---|---|---|
| 다이얼렉트 협상 | 프로토콜 버전을 고르고, 해당되는 경우 암호화 알고리즘 같은 기능을 결정합니다. | SMB 3.1.1은 버전을 알려 줍니다. 암호화를 확인하려면 적용 정책과 해당 작업의 메시지도 봐야 합니다. |
| SMB 3.1.1 사전 인증 무결성 | 버전 협상과 세션 설정의 메시지 내역을 키 파생에 반영합니다. | 연결 설정 중 변조를 탐지하는 데 쓰입니다. 초기 협상 메시지는 캡처에 보일 수 있습니다. |
| SMB 메시지 서명 | 세션에서 파생한 키를 이용해 전송 중 변경을 탐지합니다. | TCP 구간을 볼 수 있다면 일반 SMB 서명 메시지도 분석할 수 있습니다. 서명은 무결성을 제공합니다. |
| SMB 3 암호화 | 인증 암호화로 내부 SMB 헤더와 메시지 본문을 보호합니다. | 암호화 변환 헤더는 관측한 메시지의 암호화 증거입니다. 일반 TCP 전송에서는 바깥 세션 ID가 보이고, 내부 명령과 파일 데이터는 엔드포인트 기록 또는 승인된 복호화로 확인합니다. |
| SMB over QUIC | 보통 UDP 443에서 TLS 1.3으로 보호된 QUIC 연결 안에 SMB를 전달합니다. | 터널 바깥의 패시브 캡처로는 내부 SMB 암호화 상태를 알 수 없습니다. UDP 443은 다른 프로토콜도 쓰므로 엔드포인트에서 실제 전송 방식을 확인하세요. |

**압축**은 데이터 크기를 줄입니다. 암호화도 함께 쓰는 경우에는 먼저 압축합니다. 바깥에 압축 헤더만 있으면 기밀성은 제공되지 않습니다. SMB 암호화는 전송 중의 데이터를 보호합니다. 파일 권한, 엔드포인트 보안과 저장 데이터 암호화는 각각 별도 통제입니다.

## 2. 암호화된 파일 읽기 따라가기

<figure style="margin-inline: 0">
  <img src="{{ '/assets/diagrams/smb3-encryption-evidence-ko.svg' | relative_url }}" width="360" height="302" alt="SMB 클라이언트와 서버가 먼저 버전을 협상하고 세션을 만듭니다. TCP 캡처는 보호된 메시지의 바깥 암호화 변환 헤더와 세션 ID를 보여 줍니다. 파일 작업의 세부 내용은 엔드포인트에서 확인합니다.">
  <figcaption>일반 SMB over TCP에서 초기 연결, 암호화된 작업, 엔드포인트 기록은 각기 다른 근거를 제공합니다.</figcaption>
</figure>

가상 실습에서 `WS-LAB`이 TCP 445번으로 `FS-LAB`에 연결해 SMB 3.1.1을 협상하고 인증합니다. 서버는 `Reports` 공유에 암호화를 요구합니다. 승인된 실습용 파일을 읽는 동안 클라이언트에서 조회한 해당 공유의 연결 상태는 `Encrypted=True`입니다. 같은 시각에 관련 TCP 스트림을 재조립하면 SMB 메시지가 `FD 53 4D 42`로 시작하는 암호화 변환 헤더가 관측됩니다. 내부 명령, 트리 식별자, 읽은 데이터는 암호화돼 있고, 바깥 헤더에는 세션 ID와 원래 메시지 크기가 남습니다. 크기와 시각은 관측을 연결하는 단서가 되지만 파일 이름이나 정확한 파일 전송량을 알려 주지는 않습니다. 공유의 파일 활동은 승인된 호스트 기록을 확인하세요.

전송 프레이밍을 지난 **해석된 SMB 메시지의 시작**에서 세 식별자를 볼 수 있습니다. `FE 53 4D 42`는 일반 SMB2 헤더, `FD 53 4D 42`는 SMB 3 암호화 변환, `FC 53 4D 42`는 SMB 3.1.1 압축 변환입니다. 패킷 임의 위치에서 바이트가 일치한 것보다 정확히 재조립한 메시지의 구조가 중요합니다. 같은 연결에서 초기 설정 메시지가 보였다는 사실만으로 이후 파일 작업의 보호 여부를 판단할 수 없습니다.

## 3. 블루팀 수집·탐지·대응

1. **어떤 정책이 적용돼야 하는지 확인합니다.** 서버와 클라이언트 빌드, 서버·공유 설정, 클라이언트의 유효 정책이나 UNC 경로별 요구 사항, 적용 시각을 기록합니다. 이전 Windows 버전에도 서버·공유 암호화가 있었으며, Windows 11 24H2와 Windows Server 2025부터 관리자가 클라이언트의 전체 아웃바운드 연결에 암호화를 요구할 수 있습니다. 해당 호스트의 당시 설정을 확인하세요. 승인된 구형 장비라도 요구 조건을 지원하지 않으면 연결이 실패할 수 있습니다.
2. **관련 연결에서 충분한 데이터를 모읍니다.** 해당 구간 양방향을 캡처하고 전체 헤더를 읽을 수 있는 수집 길이와 TCP 재조립을 확보하세요. UTC 시각, 패킷 손실, 관측 위치, 양쪽 주소와 포트, 스트림·세션 문맥을 기록합니다. SMB Multichannel은 한 세션에 여러 연결을 사용할 수 있습니다. 다른 인터페이스도 고려하고 TCP, QUIC, RDMA를 비교하기 전에 전송 방식을 구분하세요. Wireshark에서 `tcp.port == 445 && smb2.header.transform.flags.encrypted == 1`로 기본 TCP 포트에서 해석된 암호화 변환을 찾을 수 있습니다. 해당 필드는 3.4.0–4.6.10 문서에서 확인했습니다. 연결 설정과 주변 트래픽을 보려면 변환 필터를 해제하세요. 결과가 없으면 그 캡처와 디코더가 무엇을 볼 수 있었는지부터 확인합니다.
3. **같은 요청의 정책과 증거를 대조합니다.** 암호화가 필수인 경로에서 암호화되지 않은 파일 작업이 하나라도 해석됐다면, 실제 응답을 준 장비, 공유 범위, 캡처 시간, 정책 배포 여부를 확인합니다. 서명만 적용된 SMB 메시지도 다른 장비가 볼 수 있는 구간을 지나면 내용이 노출될 수 있습니다. 반대로 유효한 계정의 오용도 암호화된 연결에서 일어날 수 있습니다. SMB 흐름을 승인된 서버 목록, 계정 로그, 엔드포인트 기록과 대조하세요. [Windows 파일 공유 감사]({{ '/ko/wiki/smb-file-audit-evidence/' | relative_url }})의 5145 이벤트는 해당 상세 파일 공유 감사가 켜져 있어야 남으며 접근 권한 검사를 뜻합니다. 전송량과 5145를 함께 봐도 특정 파일이 복사됐다고 확정할 수 없습니다.
4. **확인한 문제에 맞춰 대응합니다.** 먼저 설정과 트래픽 증거를 보존합니다. 암호화되지 않은 구간과 호환되지 않는 장비는 서비스 담당자와 함께 확인합니다. 전체 적용에 앞서 승인된 클라이언트와 공유에서 적용 결과를 검증하세요. 계정이나 파일 오용의 근거가 확보되면 영향받은 세션을 좁히고, 엔드포인트·감사 자료를 보존한 상태에서 접근 제한을 조율합니다.

아래는 설정을 바꾸지 않는 조회 예시입니다. 연결이 살아 있을 때 해당 사용자·로그온 문맥의 Windows 클라이언트에서 첫 명령을 실행하세요. 둘째 명령은 조회 권한이 있는 파일 서버에서 실행합니다. 공유 이름은 예시입니다. 수집 시각을 별도로 기록하고, 공유의 플래그가 꺼져 있어도 서버 전체 설정을 확인하세요.

```powershell
Get-SmbConnection |
    Select-Object ServerName, ShareName, UserName, Dialect, Encrypted

Get-SmbShare -Name 'Reports' |
    Select-Object Name, ScopeName, EncryptData
```

지원되는 Windows 11 24H2 또는 Windows Server 2025 클라이언트에서 `Get-SmbClientConfiguration | Format-List -Property RequireEncryption`으로 전역 설정을 조회할 수 있습니다. 사후 조회로 이미 닫힌 연결을 재구성할 수는 없습니다. 필드가 비어 있으면 먼저 OS 빌드, cmdlet이 제공하는 필드와 수집 문맥을 확인하세요.

## 4. 오프라인 실습 · 가상 증거 일곱 건 읽기

사용 권한이 있는 Python 3 환경에서 <a href="{{ '/assets/labs/smb3-encryption-evidence/smb-observations.csv' | relative_url }}" download>smb-observations.csv</a>를 받으세요. 각 행은 사례 하나에 대해 미리 대조한 가상 관측입니다. G는 서버 암호화가 선택 사항인데 실제 암호화가 관측된 경우입니다. F는 엔드포인트에서 암호화 상태를 확인했지만 파일 작업이 캡처에 없는 경우입니다. 다이얼렉트와 클라이언트 상태 열은 분석 문맥을 보존하기 위해 남겼습니다. 코드는 전송 방식, 단계, 관측한 메시지 식별자로 네트워크 증거를 평가하고 서버 정책은 불일치 확인에만 사용합니다. 패킷을 해석하거나 암호를 검증하거나 파일 작업의 결과를 추정하는 실습은 아닙니다.

코드를 CSV 옆에 `review_smb.py`로 저장하고 `python3 review_smb.py smb-observations.csv`를 실행하세요.

```python
import csv
import sys


def classify(row):
    if row["transport"] == "quic":
        return "check-inner-smb-at-endpoint"
    if row["transport"] != "tcp445":
        raise ValueError("unsupported transport")
    if row["phase"] == "setup":
        return "setup-outside-operation-sample"
    if row["phase"] != "operation":
        raise ValueError("unsupported phase")
    if row["pdu_id"] == "fd534d42":
        return "smb-encryption-observed"
    if row["pdu_id"] in {"fe534d42", "fc534d42"}:
        if row["server_policy"] == "required":
            return "review-policy-and-correlation"
        return "operation-without-smb-encryption"
    if not row["pdu_id"]:
        return "operation-not-observed"
    raise ValueError("unexpected SMB identifier")


def main(path):
    with open(path, newline="", encoding="utf-8") as file:
        decisions = [(row["case"], classify(row))
                     for row in csv.DictReader(file)]
    for case, decision in decisions:
        print(case, decision)


if __name__ == "__main__":
    main(sys.argv[1])
```

| 사례 | 기대 라벨 | 이유 |
|---|---|---|
| A | `setup-outside-operation-sample` | 연결 설정 메시지로는 파일 작업의 보호 상태를 알 수 없습니다. |
| B, G | `smb-encryption-observed` | 파일 작업의 바깥에서 암호화 변환을 해석했습니다. 서버 정책과 별개로 관측한 사실입니다. |
| C | `review-policy-and-correlation` | 관측 결과가 해당 경로에서 요구된다고 알려진 정책과 다릅니다. |
| D | `operation-without-smb-encryption` | 이 직접 TCP 사례의 바깥 변환 헤더는 압축입니다. |
| E | `check-inner-smb-at-endpoint` | QUIC 밖에서는 내부 SMB 메시지 형식을 보지 못했습니다. |
| F | `operation-not-observed` | 파일 작업의 메시지를 수집하지 못했습니다. |

B와 G의 결과가 다르면 `server_policy`를 어디에 사용했는지 보세요. A가 암호화되지 않은 파일 작업으로 분류되면 `phase`부터 확인하세요. 대조군에서는 CSV 복사본의 B 사례 `pdu_id`를 `zz`로 바꾸고 다시 실행합니다. 잘못된 식별자를 감지해 라벨을 출력하기 전에 오류가 나야 합니다. 공개 CSV와 잘못된 식별자 대조군은 Python에서 실행 검증했습니다. Windows 명령과 Wireshark 필드는 공식 문서로 확인했습니다.

## 5. 확인 문제와 완료 기준

1. **SMB 3.1.1과 눈에 보이는 SESSION_SETUP 메시지가 있습니다. 암호화에 문제가 생긴 걸까요?** 두 단서로는 이후 파일 작업의 형식을 판단할 수 없습니다. 해당 작업의 메시지나 같은 시각의 엔드포인트 상태를 확인하세요.
2. **암호화 변환이 보이고 연결 전송량은 40MB입니다. 어떤 파일이 복사됐나요?** 캡처만으로는 특정 파일을 지목할 수 없습니다. 작업과 경로를 확인할 엔드포인트 증거를 대조하고, 동시에 일어난 작업과 프로토콜 오버헤드도 고려하세요.
3. **암호화가 필수인 공유인데 TCP에서 읽기 요청이 일반 헤더로 해석됩니다. 통제가 우회된 증거인가요?** 올바른 스트림을 해석했다면 그 지점에서 본 형식의 증거입니다. 통제 실패로 결론 내리기 전에 공유 연결과 서버 신원, 전송 방식, 당시 유효 정책을 확인하세요.

일곱 사례의 라벨과 잘못된 식별자 오류를 재현하세요. C와 F 각각에서 어떤 추가 증거로 판단 범위를 좁힐 수 있는지 하나씩 설명할 수 있으면 완료입니다. 다음 글에서는 호스트 쪽 증거를 더 자세히 읽습니다. [Windows 파일 공유 감사]({{ '/ko/wiki/smb-file-audit-evidence/' | relative_url }})

## 공식 참고자료

2026년 12월 2일 검토했습니다. 아래 날짜와 버전은 사양 또는 제품 문서의 적용 범위를 나타냅니다.

- SMB 3.x 암호화 변환 헤더와 생성 절차. 헤더 절은 2023년 2월, 암호화 절은 2024년 3월 갱신. [MS-SMB2 2.2.41절](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/d6ce2327-a4c9-4793-be66-7b5bad2175fa), [3.1.4.3절](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/24d74c0c-3de1-40d9-a949-d169ad84361d)
- SMB 3.1.1 압축 변환 헤더 형식. [MS-SMB2 2.2.42.1절](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/793db6bb-25b4-4469-be49-a8d7045ba3a6)
- Windows SMB 보호와 Windows 11 24H2·Windows Server 2025 이상에서 지원하는 클라이언트 암호화 요구. [가로채기 방어](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-interception-defense), [클라이언트 암호화 요구](https://learn.microsoft.com/en-us/windows-server/storage/file-server/configure-smb-client-require-encryption)
- Windows Server 2025 SMB PowerShell 모듈 및 Windows의 SMB over QUIC. [Get-SmbConnection](https://learn.microsoft.com/en-us/powershell/module/smbshare/get-smbconnection?view=windowsserver2025-ps), [Get-SmbShare](https://learn.microsoft.com/en-us/powershell/module/smbshare/get-smbshare?view=windowsserver2025-ps), [SMB over QUIC](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-over-quic)
- Wireshark 릴리스별 SMB2 표시 필드. [Wireshark 표시 필터 문서](https://www.wireshark.org/docs/dfref/s/smb2.html)

[Windows SMB 서명 정책과 실제 연결 상태 대조하기]({{ '/ko/wiki/windows-smb-signing-evidence/' | relative_url }}).
