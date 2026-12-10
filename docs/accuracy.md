# 정확도 근거: 평가 기준 수정 전/후 비교

측정: 2026-12-10 22:28 · 대상: 정상 운영 중인 사이트 10곳 · 다시 만들기: `python scripts/compare_accuracy.py`

## 1. 무엇을 "정확도"로 보았나

이 도구의 판정은 두 단계입니다. 둘을 따로 확인했습니다.

1. **수집 정확도** — 응답 헤더를 제대로 읽어오는가?
   도구가 읽은 헤더와 `curl`로 따로 받은 헤더의 있음/없음을 비교했습니다. (2절)
2. **판정 정확도** — 정상 운영 중인 사이트를 "위험"으로 잘못 판정하지 않는가?
   같은 헤더에 기존 기준(v1)과 새 기준(v2)을 동시에 적용해 비교했습니다. (3절)
   헤더는 사이트마다 **한 번만** 받았으므로 두 결과의 차이는 오직 평가 기준 때문입니다.

## 2. 수집 정확도: 도구 vs curl

비교한 헤더 7종: `strict-transport-security`, `content-security-policy`, `content-security-policy-report-only`, `x-frame-options`, `x-content-type-options`, `referrer-policy`, `permissions-policy`

| 사이트 | 일치 | 불일치 헤더 |
|---|---|---|
| 네이버 | 7/7 | - |
| 다음 | 7/7 | - |
| 구글 | 7/7 | - |
| 카카오 | 7/7 | - |
| GitHub | 7/7 | - |
| 위키백과 | 7/7 | - |
| Mozilla | 7/7 | - |
| Apple | 7/7 | - |
| Microsoft | 7/7 | - |
| Cloudflare | 7/7 | - |

**전체 일치율: 70/70 (100.0%)**
불일치가 있다면 두 요청 사이에 서버가 다른 응답을 준 경우입니다(로드밸런서·A/B 테스트 등).

## 3. 판정 정확도: 기존 기준(v1) vs 새 기준(v2)

| 사이트 | v1 등급 | v1 감점 내역 | v2 핵심 항목 충족 | v2 CSP | v2에서 감점 제외된 항목 |
|---|---|---|---|---|---|
| 네이버 | **F** (44.7%) | CSP -25, nosniff -10, Referrer -3, Permissions -5, 쿠키 -4 | **2/3** (nosniff 없음) | 없음 — CSP가 없습니다 | Referrer |
| 다음 | **F** (22.7%) | HSTS -3, CSP -25, 프레임 -10, nosniff -10, Referrer -5, Permissions -5 | **1/3** (nosniff, 프레임 없음) | 없음 — CSP가 없습니다 | Referrer |
| 구글 | **F** (24.7%) | HSTS -15, CSP -25, nosniff -10, Referrer -5, Permissions -5, 쿠키 -4 | **1/3** (HSTS, nosniff 없음) | 개선 권장 — 보고 전용(Report-Only) CSP만 있습니다 | Referrer |
| 카카오 | **F** (24.7%) | HSTS -3, CSP -25, 프레임 -10, nosniff -10, Referrer -5, Permissions -5, 쿠키 -6 | **1/3** (nosniff, 프레임 없음) | 없음 — CSP가 없습니다 | Referrer |
| GitHub | **B** (80.0%) | CSP -10, Permissions -5, 쿠키 -2 | **3/3**  | 있음 — CSP로 스크립트 출처가 제한됩니다 | - |
| 위키백과 | **F** (47.1%) | CSP -10, 프레임 -10, Referrer -5, Permissions -5, 버전노출 -5, 쿠키 -10 | **2/3** (프레임 없음) | 개선 권장 — CSP가 있지만 효과를 약하게 만드는 설정이 있습니다: script-src 'unsafe-inline', script-src 'unsafe-eval' | Referrer |
| Mozilla | **C** (76.0%) | HSTS -3, CSP -10, Permissions -5 | **3/3**  | 개선 권장 — CSP가 있지만 효과를 약하게 만드는 설정이 있습니다: script-src 'unsafe-inline', script-src 'unsafe-eval' | - |
| Apple | **C** (71.8%) | CSP -10, Referrer -3, Permissions -5, 쿠키 -6 | **3/3**  | 개선 권장 — CSP가 있지만 효과를 약하게 만드는 설정이 있습니다: script-src 'unsafe-inline', script-src 'unsafe-eval' | Referrer |
| Microsoft | **F** (6.7%) | HSTS -15, CSP -25, 프레임 -10, nosniff -10, Referrer -5, Permissions -5 | **0/3** (HSTS, nosniff, 프레임 없음) | 없음 — CSP가 없습니다 | Referrer |
| Cloudflare | **C** (78.8%) | CSP -10, 쿠키 -8 | **3/3**  | 개선 권장 — CSP가 있지만 효과를 약하게 만드는 설정이 있습니다: script-src 'unsafe-inline', script-src 'unsafe-eval' | - |

**요약** — v1: B 1곳, C 3곳, F 6곳 / v2: 핵심 3/3 충족 4곳, 2/3 2곳, 1개 이하 4곳

### preload 목록과 HTML meta CSP 확인

HSTS 헤더가 없어도 브라우저 내장 HSTS 목록(preload)에 있으면 HTTPS가 강제되고,
CSP는 HTML `<meta>` 태그로도 설정할 수 있습니다. v2는 둘 다 확인합니다.
(preload 목록: chromium HSTS preload (force-https), 2026-12-10 기준, 97081개)

| 사이트 | HSTS 헤더 | preload 등록 | meta CSP |
|---|---|---|---|
| 네이버 | 있음 | 없음 | 없음 |
| 다음 | 있음 | 없음 | 없음 |
| 구글 | 없음 | 없음 | 없음 |
| 카카오 | 있음 | 없음 | 없음 |
| GitHub | 있음 | github.com | 없음 |
| 위키백과 | 있음 | wikipedia.org | 없음 |
| Mozilla | 있음 | 없음 | 없음 |
| Apple | 있음 | 없음 | 없음 |
| Microsoft | 없음 | 없음 | 없음 |
| Cloudflare | 있음 | cloudflare.com | 없음 |

### 읽는 법
- **v1**은 모든 항목 점수를 더해 A~F 한 글자로 요약했습니다. CSP 하나가 25/85점(29%)이라 CSP가 없으면
  다른 항목이 모두 좋아도 C 이하가 되고, 브라우저가 기본값으로 처리하는 Referrer-Policy까지 감점했습니다.
  그 결과 정상 운영 중인 대형 사이트 대부분이 D~F를 받았습니다.
- **v2**는 한 글자 등급 대신 **항목별 상태**를 보여줍니다.
  - 핵심(HSTS, nosniff, 프레임 삽입 차단): 효과가 크고 한 줄로 넣을 수 있어 "없으면 보완 필요"로 판정
  - CSP: 가장 효과가 크지만 도입이 어려워 핵심과 **분리** 표시. Report-Only는 "개선 권장"으로 부분 인정
  - Referrer-Policy, X-XSS-Protection: **감점 없음**, 참고로만 표시
  - Permissions-Policy, 버전 노출, 쿠키: 낮은 비중

## 4. 기준별 근거

| 항목 | v1 | v2 | 근거 |
|---|---|---|---|
| HSTS | 15점 | 핵심 | HTTPS 강제. 헤더 한 줄로 적용 가능 |
| X-Content-Type-Options | 10점 | 핵심 | MIME 스니핑 차단. 값이 `nosniff` 하나뿐이라 부작용이 거의 없음 |
| 프레임 삽입 차단 | 10점 | 핵심 | 클릭재킹 방어. `X-Frame-Options` 또는 CSP `frame-ancestors` 둘 중 하나면 인정 |
| CSP | 25점 | 별도 표시 | XSS 피해를 가장 크게 줄이지만 사이트의 모든 스크립트 출처를 파악해야 해 도입이 어려움 |
| Referrer-Policy | 5점 | 참고(감점 없음) | 주요 브라우저 기본값이 이미 `strict-origin-when-cross-origin` |
| X-XSS-Protection | 없음 | 참고(감점 없음) | 주요 브라우저가 지원 중단. 오히려 `0` 또는 제거가 권장됨 |
| Permissions-Policy | 5점 | 낮은 비중 | 카메라·마이크 등 기능 제한. 대부분 사이트는 해당 기능을 안 씀 |

## 5. 한계

- **preload 목록은 저장해 둔 사본**: 크로미움 공식 목록을 받아 `checker/data/hsts_preload.txt.gz` 로 넣어 두었습니다.
  인터넷 없이 동작하는 대신, 최신 상태는 `python scripts/update_hsts_preload.py` 로 갱신해야 합니다.
  (구글 `google.com` 은 이 목록에 없어서 HSTS "없음"이 맞는 판정입니다.)
- **meta CSP 는 `<head>` 안만**: 본문 앞부분(`</head>` 까지, 최대 256KB)만 읽습니다.
- **서버가 도구에 다른 응답을 주는 경우**: 측정 당시 Microsoft는 이 도구의 요청에 브라우저와 다른
  정적 페이지(`Server: AkamaiNetStorage`)를 돌려줘 핵심 0/3이 나왔습니다. 도구는 받은 응답을 정확히 읽었지만
  (2절 100% 일치), 그 응답이 실제 사용자가 받는 페이지와 다를 수 있습니다.
- **v2에서도 1개 이하인 사이트**(다음, 카카오 등)는 실제로 핵심 헤더가 빠져 있는 경우입니다.
  기준을 완화해서 모두 "양호"로 만든 것이 아니라, 감점 사유가 타당한 항목만 남겼습니다.
- **첫 페이지만 검사**: 로그인 후 페이지나 API 응답의 헤더는 다를 수 있습니다.
- "정확도"의 정답지(사람이 판정한 라벨)가 없으므로, v2가 맞다는 근거는 각 기준의 근거(4절)와
  정상 운영 사이트를 과하게 "위험" 판정하지 않는다는 점(3절)입니다.
