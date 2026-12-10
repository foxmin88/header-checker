# header-checker — 보안 헤더·인증서 변화 감시

여러 사이트를 등록해 두면 검사할 때마다 결과를 기록하고,
**지난번 검사와 무엇이 달라졌는지**(헤더 추가·삭제·값 변경, 인증서 교체)와
**인증서가 며칠 남았는지**를 한 화면에 보여줍니다.

한 번 검사하고 등급을 매기는 도구(securityheaders.com, Mozilla Observatory 등)와 달리,
"어제까지 있던 보안 헤더가 배포 후 사라졌다", "인증서 만료가 12일 남았다" 같은 **변화**를 잡는 데 초점을 둡니다.

## 주요 기능

- **사이트 등록**: `sites.json` 파일 또는 웹 화면에서 등록
- **검사 기록 저장**: 사이트별로 `data/history/<사이트>.json` 에 시간순 저장 (최근 50개)
- **변화 비교**: 직전 기록 대비 헤더 추가/삭제/값 변경, 항목 상태 변화, 인증서 교체·발급기관·만료일 변경
- **인증서**: 만료일, 남은 일수, 발급 기관, 지문(SHA-256). 30일 이내 만료는 강조
- **항목별 상태 중심 평가**: A~F 한 글자 대신 항목마다 있음 / 없음 / 개선 권장 / 참고
- **오프라인 시연 모드**: 저장된 기록만으로 전체 화면 동작 (`--demo`)
- 기존 기능 유지: URL 하나 즉시 검사(웹 `/single`, API `/check`, `cli.py`), SSRF 방어, 요청 제한

## 평가 기준

| 구분 | 항목 | 판정 |
|---|---|---|
| **핵심** | HSTS, X-Content-Type-Options, 프레임 삽입 차단(X-Frame-Options 또는 CSP frame-ancestors) | 효과가 크고 한 줄로 넣을 수 있음 → 없으면 "보완 필요" |
| **CSP** | Content-Security-Policy | 가장 효과가 크지만 도입이 어려움 → 없으면 경고, 핵심과 **따로** 표시. Report-Only는 부분 인정 |
| 낮은 비중 | Permissions-Policy, 서버 버전 노출, 쿠키 속성 | 개선 권장 |
| 참고 (감점 없음) | Referrer-Policy, X-XSS-Protection | 브라우저 기본값으로 처리됨 / 주요 브라우저에서 폐기됨 |

요약은 "핵심 항목 3개 중 몇 개 충족" + CSP 상태로 보여줍니다.
기준을 바꾸기 전/후를 실제 사이트 10곳으로 비교한 결과는 **[docs/accuracy.md](docs/accuracy.md)** 에 있습니다.

## 설치

```bash
git clone https://github.com/foxmin88/header-checker.git
cd header-checker
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m unittest discover -s tests -t .
```

## 실행

```bash
python app.py              # 감시 대시보드 (인터넷 필요)       → http://127.0.0.1:5050
python app.py --demo       # 오프라인 시연 모드 (인터넷 불필요) → http://127.0.0.1:5050

python watch.py list                 # 등록 사이트와 최신 상태
python watch.py scan                 # 전체 검사 → 기록 저장 → 달라진 점 출력
python watch.py add example.com 예시  # 사이트 등록
python watch.py show www.naver.com   # 항목별 상태 + 변화 기록
python watch.py list --demo          # 시연 데이터로 보기

python cli.py naver.com              # URL 하나 즉시 검사 (저장 안 함)
python cli.py naver.com --json
curl "http://127.0.0.1:5050/check?url=https://example.com"
```

- 포트는 5050입니다. macOS는 AirPlay 수신 기능이 5000번을 쓰고 있어서 기본값을 바꿨습니다.
  다른 포트가 필요하면 `PORT=8080 python app.py`.
- 내 로컬 서버를 검사할 때만 `ALLOW_PRIVATE=1 python watch.py scan` 처럼 실행합니다.

---

## 발표 순서 (그대로 따라 하기)

### 전날 / 발표 직전 준비 (인터넷 필요 없음)

```bash
cd header-checker
source .venv/bin/activate
python -m unittest discover -s tests -t .     # 모두 OK 확인
python scripts/make_demo.py                   # 시연용 가상 사이트 기록을 '오늘' 날짜 기준으로 갱신
```

`make_demo.py` 는 가상 사이트 3곳의 날짜와 인증서 남은 일수를 오늘 기준으로 다시 맞춥니다(만료 임박 12일 등).
실제 사이트 4곳의 기록은 그대로 둡니다. 인터넷이 될 때 `python scripts/make_demo.py --real` 을 쓰면 실제 사이트 기록도 새로 받습니다.

### 1단계 — 오프라인 시연 (인터넷이 안 돼도 여기까지는 됨)

```bash
python app.py --demo
```

브라우저에서 **http://127.0.0.1:5050** 을 엽니다. 상단 주황색 띠로 "오프라인 시연 모드"가 표시됩니다.

1. **표 전체 설명** — 사이트별로 핵심 3항목, CSP, 인증서 남은 일수, 지난 검사 대비 변화가 한 줄에 나옴
2. **(시연용) 쇼핑몰 클릭** — 어제 배포 후 `X-Frame-Options`, `CSP` 가 사라짐 → ▼ 빨간색으로 표시.
   오른쪽 "변화 기록"에서 2주 전·1주 전에는 있었다는 것을 보여줌
3. **(시연용) 회사 블로그** — 인증서 **12일 남음 (만료 임박)** 주황색 강조. `nosniff` 추가는 ▲ 초록색
4. **(시연용) 고객센터** — 인증서 교체(발급 기관 Sectigo → DigiCert, 만료일 연장)와 HSTS `max-age` 축소를 한 번에 잡아냄
5. **네이버 (실제 데이터)** — 항목별 상태: 핵심 2/3(nosniff 없음), CSP 없음은 따로 표시, Referrer-Policy는 "참고"(감점 없음).
   예전 기준이라면 F였던 사이트 → 정확도 설명으로 연결
6. **위키백과 (실제 데이터)** — 실제 인증서가 약 3주 남아 "만료 임박"으로 표시됨 (짧은 주기로 자동 갱신하는 사이트)

### 2단계 — 온라인 실제 검사 (인터넷이 될 때만)

터미널에서 `Ctrl+C` 로 시연 모드를 끄고:

```bash
python app.py
```

1. http://127.0.0.1:5050 → **전체 검사** 클릭 (사이트당 1~2초). 처음이면 "첫 검사"로 표시됨
2. **전체 검사** 한 번 더 → 각 사이트 "변화 없음" + 기록 2개 (기록과 비교가 실제로 동작함을 보여줌)
3. 위 입력칸에 `www.mozilla.org` 입력 → **등록** → 상세 화면에서 **이 사이트만 검사**
4. (선택) 오른쪽 위 **URL 하나 즉시 검사 →** 에서 `naver.com` 검사 (기존 기능)

온라인이 안 되면 "검사 실패: 연결 실패" 메시지만 나오고 화면은 그대로입니다. 바로 1단계로 돌아가면 됩니다.

### 3단계 — 터미널로 같은 기능 (선택)

```bash
python watch.py list --demo
python watch.py show shop.example.com --demo
```

### 예상 질문

- **"테스트하면 정확도가 잘 나오나?"** → [docs/accuracy.md](docs/accuracy.md)
  - 수집 정확도: 도구가 읽은 헤더 vs `curl` 결과 **70/70 일치**
  - 판정: 같은 헤더에 기존/새 기준 적용 → 기존 F 6곳 → 새 기준 핵심 3/3 충족 4곳 (나머지는 실제로 핵심 헤더가 없음)
  - 단위 테스트 45개 (`tests/`)
- **"각 항목은 어떻게 구성하나?"** → 위 [평가 기준](#평가-기준) 표, 코드는 `checker/headers.py` (항목마다 함수 하나)

---

## 구조

```
header-checker/
├── app.py              # Flask 서버: 대시보드(/), 단일 검사(/single, /check), 감시 API(/api/...)
├── watch.py            # 감시 CLI: list / scan / add / remove / show
├── cli.py              # URL 하나 즉시 검사 CLI (기존)
├── sites.json          # 감시할 사이트 목록
├── checker/
│   ├── headers.py      # 항목별 검사 규칙 (핵심 / CSP / 낮은 비중 / 참고)
│   ├── cookies.py      # 쿠키 속성 검사
│   ├── analyzer.py     # 검사 실행과 요약 (핵심 N/3 + CSP)
│   ├── tls.py          # 인증서 만료일·발급기관·지문 수집
│   ├── store.py        # 사이트 목록·검사 기록 JSON 저장
│   ├── diff.py         # 지난 기록과 비교
│   ├── monitor.py      # 검사 → 저장 → 비교 묶음, 대시보드 데이터
│   ├── fetcher.py      # 헤더 수집, 리다이렉트마다 SSRF 재검증
│   └── ssrf.py         # 내부망 주소 차단
├── static/
│   ├── dashboard.html  # 감시 대시보드
│   └── index.html      # 단일 검사 화면
├── demo/               # 오프라인 시연 데이터 (sites.json + data/history)
├── docs/accuracy.md    # 기준 수정 전/후 비교
├── scripts/
│   ├── make_demo.py        # 시연 데이터 생성
│   ├── compare_accuracy.py # docs/accuracy.md 생성
│   └── legacy/             # 비교용으로 보관한 기존(v1) 평가 규칙
└── tests/
```

## 진행 상황

- [x] 헤더 검사 규칙 / 쿠키 검사 / SSRF 방어 / 단위 테스트
- [x] 평가 기준 개편 (항목별 상태, 핵심·CSP 분리, 감점 없는 참고 항목)
- [x] 사이트 등록, 검사 기록 저장, 지난번 대비 변화
- [x] 인증서 만료일·남은 일수, 30일 이내 강조
- [x] 오프라인 시연 모드
- [ ] 자동 예약 실행, 알림 (이번 범위 아님)
- [ ] DNS rebinding 방어 (검증한 IP로 직접 연결하도록 고정)
- [ ] HSTS preload 목록 확인, HTML `<meta>` CSP 인식
