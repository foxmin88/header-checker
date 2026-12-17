"""fetch 결과를 받아 모든 검사를 실행하고 요약을 만든다.

A~F 한 글자 등급 대신 '핵심 3개 중 몇 개 충족' + CSP 상태를 중심으로 요약한다.
score/percent 는 참고용으로만 남겨 둔다.
"""
from datetime import datetime, timezone
from urllib.parse import urlparse

from . import headers as h
from .cookies import check_cookies, parse_cookie
from .fetcher import fetch
from .tls import cert_status, get_cert

# 변화 비교와 기록에 쓰는 헤더 (값까지 저장)
TRACKED_HEADERS = (
    "strict-transport-security", "content-security-policy",
    "content-security-policy-report-only", "x-frame-options",
    "x-content-type-options", "referrer-policy", "permissions-policy",
    "x-xss-protection", "server", "x-powered-by",
)

META_CSP_KEY = "(meta) content-security-policy"  # 변화 비교용 기록 키

STATUS_LABEL = {"pass": "있음", "warn": "개선 권장", "fail": "없음", "info": "참고"}
TIER_LABEL = {"core": "핵심", "csp": "CSP", "low": "낮은 비중", "info": "참고"}


def run_checks(headers: dict, set_cookies: list, is_https: bool,
               host: str | None = None, meta_csp: str | None = None) -> list:
    results = [
        h.check_hsts(headers, is_https, host),
        h.check_nosniff(headers),
        h.check_frame_protection(headers),
        h.check_csp(headers, meta_csp),
        h.check_permissions_policy(headers),
        h.check_info_leak(headers),
    ]
    cookie_result = check_cookies(set_cookies, is_https)
    if cookie_result:
        results.append(cookie_result)
    results += [h.check_referrer_policy(headers), h.check_xxss(headers)]
    for r in results:
        r["status_label"] = STATUS_LABEL[r["status"]]
        r["tier_label"] = TIER_LABEL[r["tier"]]
    return results


def summarize(results: list) -> dict:
    core = [r for r in results if r["tier"] == "core"]
    core_passed = sum(r["status"] == "pass" for r in core)
    csp = next(r for r in results if r["id"] == "csp")
    if core_passed == len(core):
        verdict, level = "핵심 항목 모두 충족", "good"
    elif core_passed == len(core) - 1:
        verdict, level = "핵심 항목 1개 보완 필요", "warn"
    else:
        verdict, level = f"핵심 항목 {len(core) - core_passed}개 보완 필요", "bad"

    total = sum(r["points"] for r in results)
    max_total = sum(r["max"] for r in results)
    return {
        "verdict": verdict, "level": level,
        "core_passed": core_passed, "core_total": len(core),
        "csp_status": csp["status"], "csp_label": STATUS_LABEL[csp["status"]],
        "score": total, "max_score": max_total,
        "percent": round(total / max_total * 100, 1) if max_total else 0,
    }


def _cookie_summary(set_cookies):
    """쿠키는 값(세션 ID 등)을 저장하지 않고 이름과 속성만 남긴다."""
    out = []
    for raw in set_cookies:
        c = parse_cookie(raw)
        flags = [k for k in ("secure", "httponly") if k in c["attrs"]]
        if "samesite" in c["attrs"]:
            flags.append("samesite=" + c["attrs"]["samesite"])
        out.append("; ".join([c["name"]] + flags))
    return out


def analyze(url: str, with_cert: bool = True) -> dict:
    fetched = fetch(url)
    is_https = fetched.final_url.lower().startswith("https://")
    parsed = urlparse(fetched.final_url)
    results = run_checks(fetched.headers, fetched.set_cookies, is_https,
                         host=parsed.hostname, meta_csp=fetched.meta_csp)

    cert = None
    if with_cert and is_https:
        cert = get_cert(parsed.hostname, parsed.port or 443, ip=fetched.ip)  # 헤더를 받은 서버와 같은 IP

    tracked = {k: fetched.headers[k] for k in TRACKED_HEADERS if k in fetched.headers}
    if fetched.meta_csp:
        tracked[META_CSP_KEY] = fetched.meta_csp

    return {
        "url": url,
        "final_url": fetched.final_url,
        "status_code": fetched.status,
        "redirects": fetched.redirects,
        "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        **summarize(results),
        "checks": results,
        "headers": tracked,
        "cookies": _cookie_summary(fetched.set_cookies),
        "cert": cert,
        "cert_status": cert_status(cert),
    }
