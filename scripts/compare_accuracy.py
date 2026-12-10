"""평가 기준 수정 전/후 비교표(docs/accuracy.md)를 만든다. 인터넷 필요.

  python scripts/compare_accuracy.py

1) 사이트마다 헤더를 '한 번만' 받아서, 같은 헤더에 기존 기준(v1)과 새 기준(v2)을 둘 다 적용한다.
   → 차이는 오직 평가 기준 때문이다 (검사 시점 차이 없음).
2) 도구가 읽은 헤더와 curl 로 따로 받은 헤더의 '있음/없음'이 일치하는지 확인한다.
   → 헤더 수집 자체가 정확한지 확인.
"""
import subprocess
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from checker.analyzer import run_checks, summarize  # noqa: E402
from urllib.parse import urlparse  # noqa: E402

from checker.fetcher import USER_AGENT, fetch  # noqa: E402
from checker.preload import list_info, lookup  # noqa: E402
from scripts.legacy.analyzer_v1 import run_checks as run_v1  # noqa: E402
from scripts.legacy.analyzer_v1 import summarize as summarize_v1  # noqa: E402

SITES = [
    ("네이버", "https://www.naver.com"),
    ("다음", "https://www.daum.net"),
    ("구글", "https://www.google.com"),
    ("카카오", "https://www.kakaocorp.com"),
    ("GitHub", "https://github.com"),
    ("위키백과", "https://ko.wikipedia.org"),
    ("Mozilla", "https://www.mozilla.org"),
    ("Apple", "https://www.apple.com"),
    ("Microsoft", "https://www.microsoft.com"),
    ("Cloudflare", "https://www.cloudflare.com"),
]
COMPARE_HEADERS = [
    "strict-transport-security", "content-security-policy", "content-security-policy-report-only",
    "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy",
]
SHORT = {"hsts": "HSTS", "nosniff": "nosniff", "frame": "프레임", "csp": "CSP",
         "referrer": "Referrer", "permissions": "Permissions", "leak": "버전노출", "cookies": "쿠키"}
OUT = Path(__file__).resolve().parent.parent / "docs" / "accuracy.md"


def _csp_note(c):
    """표에 넣을 CSP 상태 한 줄 요약 (명사형)."""
    msg = c["message"]
    if c["status"] == "pass":
        return "스크립트 출처 제한"
    if "Report-Only" in msg:
        return "Report-Only만 적용 (차단 안 함)"
    if "제한하지 않습니다" in msg:
        return "스크립트 출처 제한 없음"
    if ":" in msg:
        return "약화 설정 (" + msg.split(":", 1)[1].strip() + ")"
    return "CSP 없음"


def curl_headers(url):
    out = subprocess.run(
        ["curl", "-s", "-o", "/dev/null", "-D", "-", "-A", USER_AGENT, "--max-time", "8", url],
        capture_output=True, text=True).stdout
    # 마지막 응답 블록의 헤더 이름만
    names = set()
    for line in out.splitlines():
        if line.startswith("HTTP/"):
            names = set()
        elif ":" in line:
            names.add(line.split(":", 1)[0].strip().lower())
    return names


def main():
    rows, agree_rows, extra_rows = [], [], []
    v1_grades, v2_core = [], []
    total_cmp = total_agree = 0
    for name, url in SITES:
        try:
            f = fetch(url)
        except Exception as e:  # noqa: BLE001
            rows.append(f"| {name} | 연결 실패 ({e.__class__.__name__}) | | | | |")
            continue
        https = f.final_url.startswith("https://")
        v1 = run_v1(f.headers, f.set_cookies, https)
        s1 = summarize_v1(v1)
        host = urlparse(f.final_url).hostname
        v2 = run_checks(f.headers, f.set_cookies, https, host=host, meta_csp=f.meta_csp)
        pre = lookup(host)
        extra_rows.append(
            f"| {name} | {'있음' if 'strict-transport-security' in f.headers else '없음'} "
            f"| {pre['domain'] if pre else '없음'} | {'있음' if f.meta_csp else '없음'} |")
        s2 = summarize(v2)
        v1_grades.append(s1["grade"])
        v2_core.append(s2["core_passed"])

        v1_lost = [f"{SHORT.get(c['id'], c['id'])} -{c['max'] - c['points']}"
                   for c in v1 if c["points"] < c["max"]]
        core_miss = [SHORT[c["id"]] for c in v2 if c["tier"] == "core" and c["status"] != "pass"]
        relieved = [SHORT.get(c["id"], c["id"]) for c in v1 if c["points"] < c["max"]
                    and next((x for x in v2 if x["id"] == c["id"]), {}).get("tier") == "info"]
        csp_note = _csp_note(next(c for c in v2 if c["id"] == "csp"))
        rows.append(
            f"| {name} | **{s1['grade']}** ({s1['percent']}%) | {', '.join(v1_lost) or '-'} "
            f"| **{s2['core_passed']}/3** {('(' + ', '.join(core_miss) + ' 없음)') if core_miss else ''} "
            f"| {csp_note if s2['csp_status'] == 'fail' else s2['csp_label'] + ': ' + csp_note} | {', '.join(relieved) or '-'} |")

        mine = {k for k in COMPARE_HEADERS if k in f.headers}
        theirs = {k for k in COMPARE_HEADERS if k in curl_headers(f.final_url)}
        agree = sum((k in mine) == (k in theirs) for k in COMPARE_HEADERS)
        total_cmp += len(COMPARE_HEADERS)
        total_agree += agree
        diff = sorted(mine ^ theirs)
        agree_rows.append(f"| {name} | {agree}/{len(COMPARE_HEADERS)} | {', '.join(diff) or '-'} |")
        print("✓", name)

    from collections import Counter
    g = Counter(v1_grades)
    c = Counter(v2_core)
    summary_line = (
        "**요약** — v1: " + ", ".join(f"{k} {g[k]}곳" for k in "ABCDF" if g[k])
        + " / v2: 핵심 3/3 충족 " + str(c[3]) + "곳, 2/3 " + str(c[2]) + "곳, 1개 이하 " + str(c[1] + c[0]) + "곳"
    )
    today = datetime.now().strftime("%Y-%m-%d %H:%M")
    doc = f"""# 정확도 근거: 평가 기준 수정 전/후 비교

측정: {today} · 대상: 정상 운영 중인 사이트 10곳 · 다시 만들기: `python scripts/compare_accuracy.py`

## 1. 무엇을 "정확도"로 보았나

도구의 판정은 두 단계로 구성, 각각 따로 확인.

1. **수집 정확도** — 응답 헤더를 제대로 읽어오는가?
   도구가 읽은 헤더와 `curl`로 따로 받은 헤더의 있음/없음 비교 (2절)
2. **판정 정확도** — 정상 운영 중인 사이트를 "위험"으로 잘못 판정하지 않는가?
   같은 헤더에 기존 기준(v1)과 새 기준(v2)을 동시에 적용해 비교 (3절)
   헤더는 사이트마다 **한 번만** 수집 → 두 결과의 차이는 오직 평가 기준에서 발생

## 2. 수집 정확도: 도구 vs curl

비교한 헤더 {len(COMPARE_HEADERS)}종: {', '.join('`' + h + '`' for h in COMPARE_HEADERS)}

| 사이트 | 일치 | 불일치 헤더 |
|---|---|---|
{chr(10).join(agree_rows)}

**전체 일치율: {total_agree}/{total_cmp} ({round(total_agree / total_cmp * 100, 1) if total_cmp else 0}%)**
불일치 발생 시 원인: 두 요청 사이에 서버가 다른 응답을 준 경우 (로드밸런서·A/B 테스트 등)

## 3. 판정 정확도: 기존 기준(v1) vs 새 기준(v2)

| 사이트 | v1 등급 | v1 감점 내역 | v2 핵심 항목 충족 | v2 CSP | v2에서 감점 제외된 항목 |
|---|---|---|---|---|---|
{chr(10).join(rows)}

{summary_line}

### preload 목록과 HTML meta CSP 확인

HSTS 헤더가 없어도 브라우저 내장 HSTS 목록(preload)에 있으면 HTTPS 강제,
CSP는 HTML `<meta>` 태그로도 설정 가능 → v2에서 둘 다 확인.
(preload 목록: {list_info()})

| 사이트 | HSTS 헤더 | preload 등록 | meta CSP |
|---|---|---|---|
{chr(10).join(extra_rows)}

### 읽는 법
- **v1**: 모든 항목 점수를 더해 A~F 한 글자로 요약. CSP 하나가 25/85점(29%)이라 CSP가 없으면
  다른 항목이 모두 좋아도 C 이하, 브라우저가 기본값으로 처리하는 Referrer-Policy까지 감점.
  그 결과 정상 운영 중인 대형 사이트 대부분이 D~F 등급.
- **v2**: 한 글자 등급 대신 **항목별 상태** 표시.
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

- **preload 목록은 저장된 사본**: 크로미움 공식 목록을 `checker/data/hsts_preload.txt.gz` 로 저장해 사용.
  인터넷 없이 동작하는 대신, 최신 상태 반영은 `python scripts/update_hsts_preload.py` 로 갱신 필요.
  (구글 `google.com` 은 이 목록에 없음 → HSTS "없음"은 맞는 판정)
- **meta CSP 는 `<head>` 안만 확인**: 본문 앞부분(`</head>` 까지, 최대 256KB)만 읽음
- **서버가 도구에 다른 응답을 주는 경우**: 측정 당시 Microsoft는 이 도구의 요청에 브라우저와 다른
  정적 페이지(`Server: AkamaiNetStorage`)로 응답 → 핵심 0/3. 받은 응답은 정확히 읽었지만
  (2절 일치), 그 응답이 실제 사용자가 받는 페이지와 다를 가능성 존재
- **v2에서도 1개 이하인 사이트**(다음, 카카오 등): 실제로 핵심 헤더가 빠져 있는 경우.
  기준을 완화해 모두 "양호"로 만든 것이 아닌, 감점 사유가 타당한 항목만 유지
- **첫 페이지만 검사**: 로그인 후 페이지나 API 응답의 헤더는 다를 수 있음
- **정답지(사람이 판정한 라벨) 없음**: v2의 타당성 근거는 기준별 근거(4절)와
  정상 운영 사이트를 과하게 "위험"으로 판정하지 않는 결과(3절)
"""
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(doc, encoding="utf-8")
    print("작성:", OUT)


if __name__ == "__main__":
    main()
