---
translation_url: /wiki/splunk-basics/
title: "Splunk로 시작하는 로그 조사"
description: "인덱스와 시간 범위를 점검하고 보안 로그를 조사하는 기본 흐름을 정리합니다."
category: tools
tags: [Blue Team, DFIR, Splunk, SIEM, Logs]
level: Beginner
updated: "2026-10-17"
---
## 수집 범위부터 확인하기
로그 조사 전 인덱스·sourcetype·시간대와 수집 지연을 먼저 확인해야 합니다.

```spl
| tstats count where index=* by index
```

위 예시는 권한과 환경 설정에 따라 결과가 달라집니다.

## 조사 순서
1. 검색 가능한 데이터가 있는지 확인합니다.
2. 관련 계정, 호스트, IP로 탐색 범위를 좁힙니다.
3. 전후 사건과 다른 자료를 연결합니다.
4. 관찰한 사실과 가설을 분리하여 기록합니다.

## HTTP User-Agent

[User-Agent 종합 가이드와 탐지 실습]({{ '/ko/wiki/user-agent-guide/' | relative_url }})

## 사고 타임라인 입문 · UTC, 시계 오차, 로그 도착 시간

[여러 로그의 시각을 정규화하고 불확실성을 표시하는 실습]({{ '/ko/wiki/incident-timeline-evidence/' | relative_url }})

## 탐지 규칙 검증 입문 · 로그 생성부터 알림 전달까지

[탐지 증거와 오프라인 검증 실습]({{ '/ko/wiki/detection-validation/' | relative_url }})

[Splunk 데이터 모델 가속과 검색 범위]({{ '/ko/wiki/splunk-data-model-coverage/' | relative_url }})에서 원본·모델·요약 건수를 대조해 탐지 공백을 좁히는 방법을 살펴보세요.

## 늦게 들어온 이벤트와 잘못된 시각 조사하기

[Splunk 색인 시각 조사]({{ '/ko/wiki/splunk-index-time-evidence/' | relative_url }})에서 발생·수신·색인 시각을 대조해 검색 공백을 해석합니다.
