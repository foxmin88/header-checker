"""두 검사 기록(이전, 현재)을 비교해 달라진 점을 목록으로 만든다.

각 변화: {"kind", "field", "before", "after", "impact", "message"}
  kind   : header(헤더 추가/삭제/값 변경) / check(항목 상태 변화) / cert(인증서) / site(주소·응답코드)
  impact : bad(나빠짐) / good(좋아짐) / neutral(중립)
"""
import re

# 사라지면 나빠지는 보안 헤더 (server, x-powered-by 는 정보 노출용이라 제외)
SECURITY_HEADERS = {
    "strict-transport-security", "content-security-policy",
    "content-security-policy-report-only", "x-frame-options",
    "x-content-type-options", "referrer-policy", "permissions-policy",
    "(meta) content-security-policy",
}
STATUS_RANK = {"fail": 0, "warn": 1, "pass": 2}
_NONCE = re.compile(r"'nonce-[^']*'", re.I)


def _normalize(value):
    """요청마다 바뀌는 CSP nonce 값은 비교에서 무시한다 (매번 '값이 바뀜'으로 잡히는 것 방지)."""
    return _NONCE.sub("'nonce-*'", value) if isinstance(value, str) else value


def _change(kind, field, before, after, impact, message):
    return {"kind": kind, "field": field, "before": before, "after": after,
            "impact": impact, "message": message}


def diff_headers(prev: dict, cur: dict) -> list:
    out = []
    for key in sorted(set(prev) | set(cur)):
        a, b = prev.get(key), cur.get(key)
        if _normalize(a) == _normalize(b):
            continue
        sec = key in SECURITY_HEADERS
        if a is None:
            out.append(_change("header", key, None, b, "good" if sec else "neutral", f"{key} 헤더가 추가됨"))
        elif b is None:
            out.append(_change("header", key, a, None, "bad" if sec else "neutral", f"{key} 헤더가 사라짐"))
        else:
            out.append(_change("header", key, a, b, "neutral", f"{key} 값이 바뀜"))
    return out


def diff_checks(prev: list, cur: list) -> list:
    """항목 상태(있음/없음/개선 권장)가 바뀐 것만. info 항목은 제외."""
    before = {c["id"]: c for c in prev}
    out = []
    for c in cur:
        p = before.get(c["id"])
        if not p or p["status"] == c["status"] or c["status"] == "info":
            continue
        diff = STATUS_RANK.get(c["status"], 1) - STATUS_RANK.get(p["status"], 1)
        impact = "good" if diff > 0 else "bad" if diff < 0 else "neutral"
        out.append(_change("check", c["id"], p["status"], c["status"], impact,
                           f"{c['name']}: {p.get('status_label', p['status'])} → {c.get('status_label', c['status'])}"))
    return out


def diff_cert(prev: dict | None, cur: dict | None) -> list:
    if not prev and not cur:
        return []
    if not prev or not cur:
        return [_change("cert", "presence", bool(prev), bool(cur), "neutral",
                        "인증서 정보가 새로 생김" if cur else "인증서 정보를 가져오지 못함")]
    out = []
    if prev.get("verified") and not cur.get("verified"):
        out.append(_change("cert", "verified", True, False, "bad", cur.get("error") or "인증서 검증 실패"))
    elif not prev.get("verified") and cur.get("verified"):
        out.append(_change("cert", "verified", False, True, "good", "인증서 검증이 다시 정상"))
    if prev.get("fingerprint_sha256") and cur.get("fingerprint_sha256") \
            and prev["fingerprint_sha256"] != cur["fingerprint_sha256"]:
        out.append(_change("cert", "fingerprint", prev["fingerprint_sha256"][:16], cur["fingerprint_sha256"][:16],
                           "neutral", "인증서가 교체됨 (지문 변경)"))
    if prev.get("issuer") != cur.get("issuer") and cur.get("issuer"):
        out.append(_change("cert", "issuer", prev.get("issuer"), cur.get("issuer"), "neutral",
                           f"발급 기관 변경: {prev.get('issuer')} → {cur.get('issuer')}"))
    if prev.get("not_after") != cur.get("not_after") and cur.get("not_after"):
        later = (cur["not_after"] or "") > (prev.get("not_after") or "")
        out.append(_change("cert", "not_after", (prev.get("not_after") or "")[:10], cur["not_after"][:10],
                           "good" if later else "bad",
                           f"만료일 변경: {(prev.get('not_after') or '?')[:10]} → {cur['not_after'][:10]}"))
    return out


def diff_records(prev: dict | None, cur: dict) -> list:
    """이전 기록이 없으면 빈 목록 (첫 검사)."""
    if not prev:
        return []
    out = []
    if prev.get("final_url") != cur.get("final_url"):
        out.append(_change("site", "final_url", prev.get("final_url"), cur.get("final_url"), "neutral",
                           "최종 주소(리다이렉트 결과)가 바뀜"))
    if prev.get("status_code") != cur.get("status_code"):
        out.append(_change("site", "status_code", prev.get("status_code"), cur.get("status_code"), "neutral",
                           f"응답 코드 변경: {prev.get('status_code')} → {cur.get('status_code')}"))
    out += diff_headers(prev.get("headers") or {}, cur.get("headers") or {})
    out += diff_checks(prev.get("checks") or [], cur.get("checks") or [])
    out += diff_cert(prev.get("cert"), cur.get("cert"))
    return out
