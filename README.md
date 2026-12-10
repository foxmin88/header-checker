# header-checker — 보안 헤더·인증서 변화 감시

여러 웹사이트를 등록해 두면 검사할 때마다 결과를 기록하고,
**지난번 검사와 무엇이 달라졌는지**(보안 헤더 추가·삭제·값 변경, 인증서 교체)와
**인증서가 며칠 남았는지**를 한 화면에 보여주는 도구입니다.

한 번 검사하고 등급을 매기는 도구와 달리, "배포 후 보안 헤더가 사라졌다", "인증서 만료가 12일 남았다" 같은
**시간에 따른 변화**를 잡는 데 초점을 둡니다.

---

## 프로젝트 히스토리

### 1단계 — 단일 URL 보안 헤더 점검기 (2026-11)

URL 하나를 입력하면 보안 헤더 7종과 쿠키 속성을 검사해 점수와 A~F 등급, 고치는 방법을 보여주는 도구로 시작했습니다.

- 헤더 수집기와 SSRF 방어 (내부망·클라우드 메타데이터 주소 차단, 리다이렉트마다 재검증)
- 보안 헤더·쿠키 검사 규칙, 가중치 점수와 A~F 등급
- 웹 화면, REST API, CLI, 단위 테스트

### 문제 발견

정상 운영 중인 사이트를 검사해 보니 대부분 D~F가 나왔습니다 (10곳 중 F 6곳).
원인을 분석한 결과 수집은 정확했지만 **평가 기준**에 문제가 있었습니다.

- CSP 한 항목이 전체 점수의 29%를 차지해, CSP가 없으면 다른 항목이 모두 좋아도 C 이하
- 브라우저가 기본값으로 안전하게 처리하는 Referrer-Policy까지 감점
- 한 글자 등급만으로는 "무엇이 왜 부족한지"가 드러나지 않음

또한 한 번 검사하고 등급을 매기는 방식은 이미 널리 쓰이는 공개 도구들과 차별점이 없었습니다.

### 2단계 — 변화 감시 도구로 개편 (2026-12)

기존 검사 엔진은 그대로 살리고, 그 위에 **등록 · 저장 · 비교** 기능을 얹었습니다.

- 여러 사이트 등록, 검사 기록 저장, 지난번 검사 대비 변화 표시
- TLS 인증서 만료일·남은 일수·발급 기관·지문 수집
- 평가 기준 개편: A~F 대신 항목별 상태, 핵심 항목과 CSP 분리, 감점하지 않는 참고 항목
- 인터넷 없이 저장된 기록으로 동작하는 오프라인 모드
- 기준 수정 전/후를 실제 사이트 10곳으로 비교 → [docs/accuracy.md](docs/accuracy.md)

### 3단계 — 판정 정확도 보강

- 크롬 내장 HSTS 목록(preload) 확인: 목록에 등록된 도메인은 헤더가 없어도 HTTPS가 강제되므로 통과 처리
- HTML `<meta>` 태그로 설정한 CSP 인식
- 요청마다 바뀌는 CSP nonce 값은 변화 비교에서 제외 (잘못된 "값 변경" 방지)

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

1. **등록** — 감시할 사이트를 `sites.json`, 웹 화면, `watch.py add` 중 하나로 등록합니다.
2. **수집** — `fetcher.py`가 사이트에 요청을 보내 응답 헤더를 받습니다.
   요청 전과 리다이렉트마다 `ssrf.py`로 내부망 주소인지 검사하고, HTML이면 `<head>`까지만 읽어 meta CSP를 찾습니다.
   `tls.py`는 같은 호스트에 TLS로 접속해 인증서 정보를 가져옵니다.
3. **검사** — `headers.py`의 항목별 함수가 각각 상태(있음/없음/개선 권장/참고)를 판정하고,
   `analyzer.py`가 "핵심 3개 중 N개 충족" + CSP 상태로 요약합니다.
4. **저장** — `monitor.py`가 결과를 `store.py`를 통해 사이트별 JSON 파일에 시간순으로 추가합니다 (최근 50개).
5. **비교** — `diff.py`가 직전 기록과 비교해 헤더 추가·삭제·값 변경, 항목 상태 변화, 인증서 교체·만료일 변경을
   "나빠짐 / 좋아짐 / 중립"으로 분류합니다.
6. **표시** — 웹 대시보드, CLI, API가 같은 데이터를 보여줍니다. 인증서 남은 일수는 볼 때마다 현재 시각 기준으로 다시 계산합니다.

---

## 주요 기능

- **사이트 등록·삭제** — 설정 파일, 웹 화면, CLI
- **검사 기록 저장** — 사이트별 JSON 파일, 쿠키는 값(세션 ID 등) 없이 이름과 속성만 저장
- **변화 비교** — 보안 헤더 추가·삭제·값 변경, 항목 상태 변화, 인증서 교체·발급 기관·만료일 변경
- **인증서 감시** — 만료일, 남은 일수, 발급 기관, SHA-256 지문, TLS 버전. 30일 이내 만료 강조
- **항목별 상태 평가** — 핵심 / CSP / 낮은 비중 / 참고로 나눠 표시하고, 항목마다 고치는 방법 제시
- **오프라인 모드** — 저장된 기록만으로 전체 화면 동작 (`--demo`)
- **단일 URL 즉시 검사** — 저장 없이 바로 결과 확인 (웹 `/single`, API `/check`, `cli.py`)
- **보안** — SSRF 방어, IP별 요청 제한(분당 10회), 변경 요청은 JSON만 허용, 화면 출력은 textContent만 사용

## 평가 기준

| 구분 | 항목 | 판정 |
|---|---|---|
| **핵심** | HSTS, X-Content-Type-Options, 프레임 삽입 차단(X-Frame-Options 또는 CSP frame-ancestors) | 효과가 크고 한 줄로 넣을 수 있음 → 없으면 "보완 필요". HSTS는 헤더가 없어도 크롬 내장 목록(preload)에 있으면 통과 |
| **CSP** | Content-Security-Policy (헤더 또는 HTML `<meta>` 태그) | 가장 효과가 크지만 도입이 어려움 → 없으면 경고하되 핵심과 **따로** 표시. Report-Only는 부분 인정 |
| 낮은 비중 | Permissions-Policy, 서버 버전 노출, 쿠키 속성 | 개선 권장 |
| 참고 (감점 없음) | Referrer-Policy, X-XSS-Protection | 브라우저 기본값으로 안전하게 처리됨 / 주요 브라우저에서 폐기됨 |

기준을 바꾸기 전/후를 정상 운영 중인 사이트 10곳으로 비교한 결과와 각 기준의 근거는
[docs/accuracy.md](docs/accuracy.md)에 있습니다.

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

기본 포트는 5050입니다 (macOS는 AirPlay 수신 기능이 5000번을 사용). 바꾸려면 `PORT=8080 python app.py`.

### CLI

```bash
python watch.py list                  # 등록된 사이트와 최신 상태
python watch.py scan                  # 전체 검사 → 기록 저장 → 달라진 점 출력
python watch.py add example.com 예시   # 사이트 등록
python watch.py remove example.com    # 사이트 삭제
python watch.py show www.naver.com    # 항목별 상태 + 변화 기록
python watch.py list --demo           # 오프라인 데이터로 보기

python cli.py naver.com               # URL 하나 즉시 검사 (저장 안 함)
python cli.py naver.com --json
```

내 로컬 서버를 검사할 때만 `ALLOW_PRIVATE=1 python watch.py scan` 처럼 내부망 차단을 풉니다.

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

POST·DELETE는 `Content-Type: application/json` 요청만 받습니다.

### 데이터 관리 스크립트

```bash
python scripts/make_demo.py            # 오프라인 모드용 예시 데이터를 오늘 날짜 기준으로 생성
python scripts/make_demo.py --real     # + 실제 사이트 기록도 새로 받기 (인터넷 필요)
python scripts/compare_accuracy.py     # docs/accuracy.md 다시 만들기 (인터넷 필요)
python scripts/update_hsts_preload.py  # 크롬 HSTS preload 목록 갱신 (인터넷 필요)
```

오프라인 모드의 예시 데이터는 실제 사이트 4곳의 실제 검사 기록과, 예약 도메인(example.com/org/net)을 쓴 가상 사이트 3곳으로 구성됩니다.
가상 사이트는 이름에 "(시연용)"이 붙어 있으며 헤더 삭제, 인증서 만료 임박, 인증서 교체 상황을 보여줍니다.

## 테스트

```bash
python -m unittest discover -s tests -t .
```

검사 규칙, 변화 비교, 저장소, 인증서 상태, preload 조회, meta CSP 파싱을 검사합니다.
인터넷 없이 실행되며, meta CSP 수집은 테스트 안에서 로컬 서버를 띄워 실제 수집 경로로 확인합니다.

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
│   └── data/hsts_preload.txt.gz  # preload 목록 사본 (인터넷 없이 조회)
├── static/
│   ├── dashboard.html  # 감시 대시보드
│   └── index.html      # 단일 URL 검사 화면
├── demo/               # 오프라인 모드 데이터 (sites.json + data/history)
├── docs/accuracy.md    # 평가 기준 수정 전/후 비교
├── scripts/            # 예시 데이터 생성, 정확도 비교, preload 갱신, 기존(v1) 평가 규칙 보관
└── tests/
```

## 한계와 향후 과제

- **DNS rebinding 방어**: 주소 검사 후 실제 접속 사이에 DNS 응답이 바뀌는 경우를 막으려면, 검사한 IP로 직접 연결하도록 고정해야 합니다.
- **첫 페이지만 검사**: 로그인 후 페이지나 API 응답의 헤더는 다를 수 있습니다.
- **서버가 도구에 다른 응답을 주는 경우**: 일부 사이트는 브라우저가 아닌 요청에 다른 페이지를 돌려줍니다.
- **자동 예약 실행과 알림**: 지금은 사용자가 검사를 실행해야 합니다. 주기적 실행과 메일·메신저 알림을 붙일 수 있습니다.
- **결과 내보내기**: 기록이 JSON이므로 다운로드·인쇄용 보고서를 추가할 수 있습니다.
