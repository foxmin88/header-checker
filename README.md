# header-checker — 보안 헤더·인증서 변화 감시

여러 웹사이트를 등록해 두고 검사할 때마다 결과를 기록,
**지난번 검사 대비 달라진 점**(보안 헤더 추가·삭제·값 변경, 인증서 교체)과
**인증서 남은 기간**을 한 화면에 보여주는 도구.

한 번 검사하고 등급을 매기는 방식이 아닌, "배포 후 보안 헤더 사라짐", "인증서 만료 12일 전" 같은
**시간에 따른 변화** 감지에 초점.

---

## 프로젝트 히스토리

### 1단계 — 단일 URL 보안 헤더 점검기 (2026-11)

URL 하나를 입력하면 보안 헤더 7종과 쿠키 속성을 검사해 점수, A~F 등급, 개선 방법을 보여주는 도구로 시작.

- 헤더 수집기와 SSRF 방어 구현 (내부망·클라우드 메타데이터 주소 차단, 리다이렉트마다 재검증)
- 보안 헤더·쿠키 검사 규칙, 가중치 점수와 A~F 등급 구현
- 웹 화면, REST API, CLI, 단위 테스트 구현

### 문제 발견

정상 운영 중인 사이트 대부분이 D~F 등급 (10곳 중 F 6곳).
분석 결과 헤더 수집은 정확, 원인은 **평가 기준**.

- CSP 한 항목이 전체 점수의 29% 차지 → CSP가 없으면 다른 항목이 모두 좋아도 C 이하
- 브라우저가 기본값으로 안전하게 처리하는 Referrer-Policy까지 감점
- 한 글자 등급만으로는 "무엇이 왜 부족한지" 파악 불가

또한 한 번 검사하고 등급을 매기는 방식은 기존 공개 도구들과 차별점 부족.

### 2단계 — 변화 감시 도구로 개편 (2026-12)

기존 검사 엔진은 유지, 그 위에 **등록 · 저장 · 비교** 기능 추가.

- 여러 사이트 등록, 검사 기록 저장, 지난번 검사 대비 변화 표시 구현
- TLS 인증서 만료일·남은 일수·발급 기관·지문 수집 구현
- 평가 기준 개편: A~F 대신 항목별 상태, 핵심 항목과 CSP 분리, 감점 없는 참고 항목 도입
- 인터넷 없이 저장된 기록으로 동작하는 오프라인 모드 구현
- 기준 수정 전/후를 실제 사이트 10곳으로 비교 → [docs/accuracy.md](docs/accuracy.md)

### 3단계 — 판정 정확도 보강

- 크롬 내장 HSTS 목록(preload) 확인 기능: 목록에 등록된 도메인은 헤더가 없어도 HTTPS가 강제되므로 통과 처리
- HTML `<meta>` 태그로 설정한 CSP 인식 기능
- 요청마다 바뀌는 CSP nonce 값은 변화 비교에서 제외 (잘못된 "값 변경" 감지 방지)

### 4단계 — 결과 내보내기

- 전체 요약 JSON, 사이트별 전체 기록 JSON, 엑셀용 요약 CSV 다운로드 기능
- 인쇄 / PDF 저장 기능 (인쇄용 화면 규칙으로 버튼·입력칸 제외, 표와 상세 내용만 출력)
- CLI `watch.py export` 명령

---

## 동작 흐름

```
 ① 등록              ② 수집                    ③ 검사                    ④ 저장           ⑤ 비교            ⑥ 표시
┌──────────┐     ┌──────────────────┐     ┌────────────────────┐     ┌────────────┐   ┌────────────┐   ┌───────────────┐
│sites.json│ ──▶ │ fetcher.py       │ ──▶ │ headers.py         │ ──▶ │ store.py   │──▶│ diff.py    │──▶│ 웹 대시보드    │
│웹 화면    │     │  SSRF 검사(ssrf) │     │  핵심/CSP/낮음/참고 │     │ data/      │   │ 직전 기록과 │   │ watch.py (CLI) │
│watch.py  │     │  리다이렉트 추적  │     │ preload.py         │     │  history/  │   │ 헤더·항목· │   │ API           │
└──────────┘     │  <head> meta CSP │     │ cookies.py         │     │  <id>.json │   │ 인증서 비교 │   └───────────────┘
                 │ tls.py 인증서     │     │ analyzer.py 요약    │     └────────────┘   └────────────┘
                 └──────────────────┘     └────────────────────┘
```

1. **등록** — `sites.json`, 웹 화면, `watch.py add` 중 하나로 감시할 사이트 등록
2. **수집** — `fetcher.py`가 사이트에 요청을 보내 응답 헤더 수집.
   요청 전과 리다이렉트마다 `ssrf.py`로 내부망 주소 여부 검사, HTML이면 `<head>`까지만 읽어 meta CSP 추출.
   `tls.py`가 같은 호스트에 TLS로 접속해 인증서 정보 수집
3. **검사** — `headers.py`의 항목별 함수가 상태(있음/없음/개선 권장/참고) 판정,
   `analyzer.py`가 "핵심 3개 중 N개 충족" + CSP 상태로 요약
4. **저장** — `monitor.py`가 `store.py`를 통해 사이트별 JSON 파일에 시간순 저장 (최근 50개 보관)
5. **비교** — `diff.py`가 직전 기록과 비교해 헤더 추가·삭제·값 변경, 항목 상태 변화, 인증서 교체·만료일 변경을
   "나빠짐 / 좋아짐 / 중립"으로 분류
6. **표시** — 웹 대시보드, CLI, API에서 같은 데이터 표시. 인증서 남은 일수는 조회 시점 기준으로 재계산

---

## 주요 기능

- **사이트 등록·삭제** — 설정 파일, 웹 화면, CLI 중 선택
- **검사 기록 저장** — 사이트별 JSON 파일 저장, 쿠키는 값(세션 ID 등) 없이 이름과 속성만 저장
- **변화 비교** — 보안 헤더 추가·삭제·값 변경, 항목 상태 변화, 인증서 교체·발급 기관·만료일 변경 감지
- **인증서 감시** — 만료일, 남은 일수, 발급 기관, SHA-256 지문, TLS 버전 표시. 30일 이내 만료 강조
- **항목별 상태 평가** — 핵심 / CSP / 낮은 비중 / 참고로 구분 표시, 항목마다 개선 방법 제시
- **오프라인 모드** — 저장된 기록만으로 전체 화면 동작 (`--demo`)
- **결과 내보내기** — 전체 요약 JSON, 사이트별 전체 기록 JSON, 엑셀용 요약 CSV, 인쇄 / PDF 저장 (오프라인 모드에서도 동작)
- **단일 URL 즉시 검사** — 저장 없이 바로 결과 확인 (웹 `/single`, API `/check`, `cli.py`)
- **보안** — SSRF 방어, IP별 요청 제한(분당 10회), 변경 요청은 JSON만 허용, 화면 출력은 textContent만 사용, CSV 수식 실행 방지

## 평가 기준

| 구분 | 항목 | 판정 |
|---|---|---|
| **핵심** | HSTS, X-Content-Type-Options, 프레임 삽입 차단(X-Frame-Options 또는 CSP frame-ancestors) | 효과가 크고 한 줄로 적용 가능 → 없으면 "보완 필요". HSTS는 헤더가 없어도 크롬 내장 목록(preload)에 있으면 통과 |
| **CSP** | Content-Security-Policy (헤더 또는 HTML `<meta>` 태그) | 효과가 가장 크지만 도입이 어려움 → 없으면 경고, 핵심과 **별도** 표시. Report-Only는 부분 인정 |
| 낮은 비중 | Permissions-Policy, 서버 버전 노출, 쿠키 속성 | 개선 권장 |
| 참고 (감점 없음) | Referrer-Policy, X-XSS-Protection | 브라우저 기본값으로 안전하게 처리 / 주요 브라우저에서 폐기 |

기준 수정 전/후를 정상 운영 중인 사이트 10곳으로 비교한 결과와 기준별 근거: [docs/accuracy.md](docs/accuracy.md)

---

## 설치

```bash
git clone https://github.com/foxmin88/header-checker.git
cd header-checker
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## 실행

### 웹

```bash
python app.py            # 감시 대시보드 → http://127.0.0.1:5050
python app.py --demo     # 오프라인 모드: demo/ 의 저장된 기록 사용 (새 검사·등록 불가)
```

기본 포트 5050 (macOS AirPlay 수신 기능이 5000번 사용). 변경 시 `PORT=8080 python app.py`.

### CLI

```bash
python watch.py list                  # 등록된 사이트와 최신 상태
python watch.py scan                  # 전체 검사 → 기록 저장 → 달라진 점 출력
python watch.py add example.com 예시   # 사이트 등록
python watch.py remove example.com    # 사이트 삭제
python watch.py show www.naver.com    # 항목별 상태 + 변화 기록
python watch.py list --demo           # 오프라인 데이터로 보기
python watch.py export -o all.json    # 전체 요약 JSON 저장
python watch.py export www.naver.com -o naver.json   # 사이트 전체 기록 JSON 저장
python watch.py export --csv -o all.csv             # 엑셀용 요약 CSV 저장

python cli.py naver.com               # URL 하나 즉시 검사 (저장 안 함)
python cli.py naver.com --json
```

로컬 서버 검사 시에만 `ALLOW_PRIVATE=1 python watch.py scan` 형태로 내부망 차단 해제.

### API

| 메서드 | 경로 | 설명 |
|---|---|---|
| GET | `/check?url=https://example.com` | URL 하나 검사 (저장 안 함) |
| GET | `/api/sites` | 대시보드 데이터 (사이트별 최신 상태 + 변화) |
| GET | `/api/sites/<id>` | 사이트 상세 + 변화 기록 |
| POST | `/api/sites` `{"url", "name"}` | 사이트 등록 |
| DELETE | `/api/sites/<id>` | 사이트 삭제 |
| POST | `/api/scan` | 전체 검사 후 기록 저장 |
| POST | `/api/sites/<id>/scan` | 한 사이트만 검사 |
| GET | `/api/export.json` | 전체 요약 내보내기 (JSON 파일 다운로드) |
| GET | `/api/export.csv` | 전체 요약 내보내기 (CSV 파일 다운로드, 엑셀용 UTF-8 BOM) |
| GET | `/api/sites/<id>/export.json` | 사이트 전체 검사 기록 내보내기 (JSON 파일 다운로드) |

POST·DELETE는 `Content-Type: application/json` 요청만 허용.

### 데이터 관리 스크립트

```bash
python scripts/make_demo.py            # 오프라인 모드용 예시 데이터를 오늘 날짜 기준으로 생성
python scripts/make_demo.py --real     # + 실제 사이트 기록도 새로 수집 (인터넷 필요)
python scripts/compare_accuracy.py     # docs/accuracy.md 재생성 (인터넷 필요)
python scripts/update_hsts_preload.py  # 크롬 HSTS preload 목록 갱신 (인터넷 필요)
```

오프라인 모드 예시 데이터 구성: 실제 사이트 4곳의 실제 검사 기록 + 예약 도메인(example.com/org/net)을 쓴 가상 사이트 3곳.
가상 사이트는 이름에 "(시연용)" 표시, 헤더 삭제·인증서 만료 임박·인증서 교체 상황 재현.

## 테스트

```bash
python -m unittest discover -s tests -t .
```

검사 규칙, 변화 비교, 저장소, 인증서 상태, preload 조회, meta CSP 파싱, 결과 내보내기 검증.
인터넷 없이 실행 가능, meta CSP 수집은 테스트 안에서 로컬 서버를 띄워 실제 수집 경로로 확인.

---

## 구조

```
header-checker/
├── app.py              # Flask 서버: 대시보드(/), 단일 검사(/single, /check), 감시 API(/api/...)
├── watch.py            # 감시 CLI: list / scan / add / remove / show
├── cli.py              # URL 하나 즉시 검사 CLI
├── sites.json          # 감시할 사이트 목록
├── checker/
│   ├── fetcher.py      # 헤더 수집, 리다이렉트마다 SSRF 재검증, <head> 의 meta CSP 추출
│   ├── ssrf.py         # 내부망 주소 차단
│   ├── tls.py          # 인증서 만료일·발급 기관·지문 수집
│   ├── headers.py      # 항목별 검사 규칙 (핵심 / CSP / 낮은 비중 / 참고)
│   ├── preload.py      # 크롬 내장 HSTS 목록(preload) 조회
│   ├── cookies.py      # 쿠키 속성 검사
│   ├── analyzer.py     # 검사 실행과 요약 (핵심 N/3 + CSP)
│   ├── store.py        # 사이트 목록·검사 기록 JSON 저장
│   ├── diff.py         # 직전 기록과 비교
│   ├── monitor.py      # 검사 → 저장 → 비교, 대시보드 데이터
│   ├── export.py       # 결과 내보내기 (JSON, CSV)
│   └── data/hsts_preload.txt.gz  # preload 목록 사본 (인터넷 없이 조회)
├── static/
│   ├── dashboard.html  # 감시 대시보드
│   └── index.html      # 단일 URL 검사 화면
├── demo/               # 오프라인 모드 데이터 (sites.json + data/history)
├── docs/accuracy.md    # 평가 기준 수정 전/후 비교
├── scripts/            # 예시 데이터 생성, 정확도 비교, preload 갱신, 기존(v1) 평가 규칙 보관
└── tests/
```

## 진행 상황

- [x] 보안 헤더·쿠키 검사, SSRF 방어 — 구현 완료
- [x] 웹 화면, REST API, CLI — 구현 완료
- [x] 평가 기준 개편 (항목별 상태, 핵심·CSP 분리, 감점 없는 참고 항목) — 구현 완료
- [x] 사이트 등록, 검사 기록 저장, 지난번 대비 변화 비교 — 구현 완료
- [x] 인증서 만료일·남은 일수, 30일 이내 강조 — 구현 완료
- [x] 오프라인 모드 — 구현 완료
- [x] HSTS preload 확인, HTML meta CSP 인식 — 구현 완료
- [x] 결과 내보내기 (JSON, CSV, 인쇄 / PDF) — 구현 완료
- [ ] DNS rebinding 방어 — 검사한 IP로 직접 연결하도록 고정 필요
- [ ] 자동 예약 실행과 알림 — 주기적 실행, 메일·메신저 알림

## 한계

- **첫 페이지만 검사** — 로그인 후 페이지나 API 응답의 헤더는 다를 수 있음
- **서버가 도구에 다른 응답을 주는 경우** — 일부 사이트는 브라우저가 아닌 요청에 다른 페이지 응답
- **preload 목록은 저장된 사본** — 최신 상태 반영은 `scripts/update_hsts_preload.py` 로 갱신 필요
