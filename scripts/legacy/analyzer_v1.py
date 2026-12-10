"""[비교용 보관] 평가 기준 수정 전(v1) 점수 계산. docs/accuracy.md 를 만들 때만 쓴다."""
from . import headers_v1 as h
from .cookies_v1 import check_cookies


def grade_for(percent: float) -> str:
    for threshold, grade in ((90, "A"), (80, "B"), (65, "C"), (50, "D")):
        if percent >= threshold:
            return grade
    return "F"


def run_checks(headers: dict, set_cookies: list, is_https: bool) -> list:
    results = [
        h.check_hsts(headers, is_https),
        h.check_csp(headers),
        h.check_frame_protection(headers),
        h.check_nosniff(headers),
        h.check_referrer_policy(headers),
        h.check_permissions_policy(headers),
        h.check_info_leak(headers),
    ]
    cookie_result = check_cookies(set_cookies, is_https)
    if cookie_result:
        results.append(cookie_result)
    return results


def summarize(results: list) -> dict:
    total = sum(r["points"] for r in results)
    max_total = sum(r["max"] for r in results)
    percent = round(total / max_total * 100, 1) if max_total else 0
    return {"score": total, "max_score": max_total,
            "percent": percent, "grade": grade_for(percent)}
