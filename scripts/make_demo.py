"""오프라인 시연용 데이터(demo/) 만들기.

  python scripts/make_demo.py            시연용 가상 사이트 3곳의 기록을 '오늘' 기준으로 다시 만든다 (인터넷 불필요)
  python scripts/make_demo.py --real     + 실제 사이트를 지금 두 번 검사해 기록을 새로 받는다 (인터넷 필요)

가상 사이트는 예약 도메인(example.com/org/net)을 쓰고 이름에 '시연용'을 붙여 실제 사이트와 구분한다.
실제 사이트 기록은 가공하지 않은 실제 검사 결과다.
알림 기록(demo/data/alerts.json)은 저장된 검사 기록을 시간순으로 실제 알림 판단 로직(checker/notify.py)에 다시 넣어 만든다.
"""
import hashlib
import json
import shutil
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from checker import notify  # noqa: E402
from checker.analyzer import run_checks, summarize  # noqa: E402
from checker.diff import diff_records  # noqa: E402
from checker.monitor import scan_site  # noqa: E402
from checker.store import ROOT, Store, site_id  # noqa: E402

DEMO = ROOT / "demo"
REAL_SITES = [
    {"name": "네이버", "url": "https://www.naver.com"},
    {"name": "GitHub", "url": "https://github.com"},
    {"name": "위키백과", "url": "https://ko.wikipedia.org"},
    {"name": "Mozilla", "url": "https://www.mozilla.org"},
]
FAKE_SITES = [
    {"name": "(시연용) 쇼핑몰", "url": "https://shop.example.com"},
    {"name": "(시연용) 회사 블로그", "url": "https://blog.example.org"},
    {"name": "(시연용) 고객센터", "url": "https://help.example.net"},
]

GOOD = {
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "x-content-type-options": "nosniff",
    "x-frame-options": "SAMEORIGIN",
    "content-security-policy": "default-src 'self'; script-src 'self' 'nonce-r4nd0m'; frame-ancestors 'self'",
    "referrer-policy": "strict-origin-when-cross-origin",
    "server": "nginx",
}


def cert(seed, issuer, not_after, subject):
    return {
        "host": subject, "verified": True, "error": None, "subject": subject, "issuer": issuer,
        "not_before": (not_after - timedelta(days=90)).isoformat(),
        "not_after": not_after.isoformat(),
        "fingerprint_sha256": hashlib.sha256(seed.encode()).hexdigest(),
        "tls_version": "TLSv1.3",
    }


def record(url, when, headers, crt, cookies=()):
    checks = run_checks(headers, list(cookies), True)
    return {
        "checked_at": when.isoformat(timespec="seconds"), "url": url, "final_url": url + "/",
        "status_code": 200, **summarize(checks), "checks": checks,
        "headers": dict(headers), "cookies": [], "cert": crt,
    }


def make_fake(store: Store, now: datetime):
    day = lambda n: now - timedelta(days=n)  # noqa: E731

    # 1) 쇼핑몰: 어제 배포 후 X-Frame-Options 와 CSP 가 사라짐 (설정 실수)
    url = FAKE_SITES[0]["url"]
    c = cert("shop-1", "Let's Encrypt", now + timedelta(days=64), "shop.example.com")
    broken = {k: v for k, v in GOOD.items() if k not in ("x-frame-options", "content-security-policy")}
    recs = [record(url, day(14), GOOD, c), record(url, day(7), GOOD, c), record(url, day(0), broken, c)]
    _write(store, url, recs)

    # 2) 블로그: 인증서 만료 임박(12일) + nosniff 새로 추가
    url = FAKE_SITES[1]["url"]
    c = cert("blog-1", "Let's Encrypt", now + timedelta(days=12, hours=6), "blog.example.org")
    before = {k: v for k, v in GOOD.items() if k not in ("x-content-type-options", "content-security-policy")}
    after = {k: v for k, v in GOOD.items() if k != "content-security-policy"}
    recs = [record(url, day(10), before, c), record(url, day(0), after, c)]
    _write(store, url, recs)

    # 3) 고객센터: 인증서 교체(발급 기관·만료일 변경) + HSTS max-age 가 짧아짐
    url = FAKE_SITES[2]["url"]
    old_c = cert("help-1", "Sectigo Limited", now + timedelta(days=3), "help.example.net")
    new_c = cert("help-2", "DigiCert Inc", now + timedelta(days=180), "help.example.net")
    short = {**GOOD, "strict-transport-security": "max-age=300"}
    recs = [record(url, day(30), GOOD, old_c), record(url, day(5), GOOD, old_c), record(url, day(0), short, new_c)]
    _write(store, url, recs)


def make_alerts(store: Store) -> int:
    """각 사이트의 기록을 처음부터 다시 검사한 것처럼 알림 판단에 넣어 알림 기록을 만든다."""
    alerts = []
    for site in store.load_sites():
        state, prev = None, None
        for rec in store.history(site["id"]):
            result = {"ok": True, "record": rec, "changes": diff_records(prev, rec)}
            alert, state = notify.evaluate(site, result, state, now=datetime.fromisoformat(rec["checked_at"]))
            if alert:
                alerts.append(alert)
            prev = rec
    alerts.sort(key=lambda a: a["time"])
    store.alerts_file.write_text(json.dumps(alerts, ensure_ascii=False, indent=2), encoding="utf-8")
    return len(alerts)


def _write(store, url, recs):
    path = store.history_dir / f"{site_id(url)}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(recs, ensure_ascii=False, indent=2), encoding="utf-8")


def main():
    store = Store(DEMO)
    store.history_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc).replace(microsecond=0)

    if "--real" in sys.argv:
        for s in REAL_SITES:
            s = {**s, "id": site_id(s["url"])}
            p = store.history_dir / f"{s['id']}.json"
            if p.exists():
                p.unlink()
            for _ in range(2):
                r = scan_site(store, s)
                print(("✓ " if r["ok"] else "✗ ") + s["name"] + ("" if r["ok"] else f" {r['error']}"))

    make_fake(store, now)
    store.save_sites([{**s, "id": site_id(s["url"])} for s in REAL_SITES + FAKE_SITES])
    print("알림 기록:", make_alerts(store), "건")
    missing = [s["name"] for s in REAL_SITES if not (store.history_dir / f"{site_id(s['url'])}.json").exists()]
    print("시연 데이터 생성 완료:", DEMO)
    if missing:
        print("실제 사이트 기록 없음(--real 로 받으세요):", ", ".join(missing))


if __name__ == "__main__":
    main()
