"""보안 헤더 검사 규칙. 각 함수는 결과 dict 하나를 반환한다.

항목 구분(tier) — 같은 '없음'이라도 의미가 다르므로 나눠서 보여준다.
  core : 효과가 크고 한 줄로 넣을 수 있는 핵심 항목 (HSTS, nosniff, 프레임 삽입 차단)
  csp  : 가장 효과가 크지만 사이트 구조에 맞춰 설계해야 해서 도입이 어려운 항목
  low  : 있으면 좋지만 비중이 낮은 항목 (Permissions-Policy, 버전 노출, 쿠키)
  info : 감점하지 않고 참고로만 보여주는 항목 (Referrer-Policy, X-XSS-Protection)

status: pass(있음) / warn(개선 권장) / fail(없음) / info(참고)
"""

from . import preload

# 항목별 배점. info 항목은 0점이라 점수에 영향이 없다.
WEIGHTS = {
    "hsts": 10, "nosniff": 10, "frame": 10,   # core
    "csp": 20,                                # csp
    "permissions": 3, "leak": 2,              # low
    "referrer": 0, "xxss": 0,                 # info
}


def _result(id_, tier, name, status, points, message, fix="", value=None):
    return {
        "id": id_, "tier": tier, "name": name, "status": status,
        "points": points, "max": WEIGHTS.get(id_, 0),
        "message": message, "fix": fix, "value": value,
    }


def check_hsts(headers, is_https, host=None):
    name = "Strict-Transport-Security (HSTS)"
    value = headers.get("strict-transport-security")
    if not is_https:
        return _result("hsts", "core", name, "fail", 0,
                       "HTTPS를 쓰지 않아 HSTS를 적용할 수 없습니다.",
                       "사이트 전체를 HTTPS로 전환하세요.", value)
    pre = preload.lookup(host)
    pre_note = ""
    if pre:
        scope = f"{pre['domain']} (서브도메인 포함)" if pre["include_subdomains"] and pre["domain"] != host else pre["domain"]
        pre_note = f"브라우저 내장 HSTS 목록(preload)에 {scope} 이(가) 등록되어 있습니다."
    if not value:
        if pre:
            return _result("hsts", "core", name, "pass", 10,
                           "HSTS 헤더는 없지만 " + pre_note + " 브라우저가 처음부터 HTTPS로만 접속합니다.",
                           value="(preload) " + pre["domain"])
        return _result("hsts", "core", name, "fail", 0,
                       "HSTS 헤더가 없고, 브라우저 내장 HSTS 목록(preload)에도 없습니다.",
                       "Strict-Transport-Security: max-age=31536000; includeSubDomains")
    max_age = 0
    for part in value.split(";"):
        part = part.strip().lower()
        if part.startswith("max-age="):
            try:
                max_age = int(part.split("=", 1)[1].strip('"'))
            except ValueError:
                pass
    if max_age < 15552000:  # 180일
        if pre:
            return _result("hsts", "core", name, "pass", 10,
                           f"max-age가 짧지만({max_age}초) " + pre_note, value=value)
        return _result("hsts", "core", name, "warn", 5,
                       f"max-age가 짧습니다 ({max_age}초, 권장 180일 이상).",
                       "max-age를 31536000(1년)으로 늘리세요.", value)
    note = "" if "includesubdomains" in value.lower() else " (includeSubDomains 없음: 서브도메인은 각자 설정 필요)"
    if pre:
        note += " " + pre_note
    return _result("hsts", "core", name, "pass", 10, "HTTPS 강제가 설정되어 있습니다." + note, value=value)


def check_nosniff(headers):
    name = "X-Content-Type-Options"
    value = headers.get("x-content-type-options")
    if (value or "").strip().lower() == "nosniff":
        return _result("nosniff", "core", name, "pass", 10, "MIME 스니핑이 차단됩니다.", value=value)
    return _result("nosniff", "core", name, "fail", 0, "nosniff 설정이 없습니다.",
                   "X-Content-Type-Options: nosniff", value)


def check_frame_protection(headers):
    name = "프레임 삽입 차단 (X-Frame-Options / frame-ancestors)"
    csp = headers.get("content-security-policy", "").lower()
    xfo = headers.get("x-frame-options")
    value = xfo
    if "frame-ancestors" in csp:
        directive = next(d.strip() for d in csp.split(";") if "frame-ancestors" in d)
        if directive.split()[1:] == ["*"]:
            return _result("frame", "core", name, "fail", 0,
                           "frame-ancestors *  는 모든 사이트의 삽입을 허용합니다.",
                           "frame-ancestors 'self' 로 바꾸세요.", directive)
        return _result("frame", "core", name, "pass", 10,
                       "CSP frame-ancestors로 다른 사이트의 iframe 삽입이 제한됩니다.", value=directive)
    if (xfo or "").strip().lower() in ("deny", "sameorigin"):
        return _result("frame", "core", name, "pass", 10,
                       "X-Frame-Options로 다른 사이트의 iframe 삽입이 제한됩니다.", value=value)
    return _result("frame", "core", name, "fail", 0, "프레임 삽입 차단 설정이 없습니다.",
                   "X-Frame-Options: SAMEORIGIN 또는 CSP frame-ancestors 'self'", value)


def check_csp(headers, meta_csp=None):
    name = "Content-Security-Policy (CSP)"
    value = headers.get("content-security-policy")
    report_only = headers.get("content-security-policy-report-only")
    via = ""
    if not value and meta_csp:
        # HTML <meta http-equiv="Content-Security-Policy"> 도 브라우저가 적용한다
        # (단, frame-ancestors·report-uri 는 meta 에서 무시되므로 프레임 차단에는 쓰지 않음)
        value, via = meta_csp, " (HTML meta 태그로 설정)"
    if not value:
        if report_only:
            return _result("csp", "csp", name, "warn", 5,
                           "보고 전용(Report-Only) CSP만 있습니다. 위반을 기록만 하고 차단하지는 않습니다.",
                           "검증이 끝나면 Content-Security-Policy 헤더로 전환하세요.", report_only)
        return _result("csp", "csp", name, "fail", 0,
                       "CSP가 없습니다. XSS 피해를 크게 줄이는 헤더지만, 사이트가 쓰는 스크립트 출처를 "
                       "모두 파악해야 해서 도입이 어렵습니다.",
                       "먼저 Content-Security-Policy-Report-Only 로 시작해 위반 보고를 모으세요.")
    # 스크립트에 실제로 적용되는 규칙: script-src 가 있으면 그것, 없으면 default-src
    # (style-src 의 'unsafe-inline' 은 위험도가 낮아 문제로 보지 않는다)
    directives = {}
    for d in value.lower().split(";"):
        parts = d.split()
        if parts:
            directives.setdefault(parts[0], parts[1:])
    script_rule_name = "script-src" if "script-src" in directives else "default-src"
    script_rule = directives.get(script_rule_name)
    problems = []
    if script_rule is not None:
        uses_nonce = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in script_rule)
        if "'unsafe-inline'" in script_rule and not uses_nonce:
            problems.append(f"{script_rule_name} 'unsafe-inline'")
        if "'unsafe-eval'" in script_rule:
            problems.append(f"{script_rule_name} 'unsafe-eval'")
        if any(s in ("*", "https:", "http:") for s in script_rule):
            problems.append(f"{script_rule_name} 와일드카드")
    if script_rule is None:
        return _result("csp", "csp", name, "warn", 10,
                       "CSP가 있지만 스크립트 출처(default-src/script-src)를 제한하지 않습니다." + via,
                       "default-src 또는 script-src 를 추가하세요.", value)
    if problems:
        return _result("csp", "csp", name, "warn", 12,
                       "CSP가 있지만 효과를 약하게 만드는 설정이 있습니다: " + ", ".join(problems) + via,
                       "unsafe-inline/eval 대신 nonce 또는 hash를 사용하세요.", value)
    return _result("csp", "csp", name, "pass", 20, "CSP로 스크립트 출처가 제한됩니다." + via, value=value)


def check_permissions_policy(headers):
    name = "Permissions-Policy"
    value = headers.get("permissions-policy") or headers.get("feature-policy")
    if value:
        return _result("permissions", "low", name, "pass", 3,
                       "카메라·마이크 등 브라우저 기능 사용 범위가 제한됩니다.", value=value)
    return _result("permissions", "low", name, "warn", 0,
                   "Permissions-Policy가 없습니다. (비중 낮음)",
                   "Permissions-Policy: camera=(), microphone=(), geolocation=()")


def check_info_leak(headers):
    name = "서버 버전 노출"
    leaks = []
    for key in ("server", "x-powered-by", "x-aspnet-version"):
        value = headers.get(key)
        # 버전 숫자까지 노출되는 경우만 문제로 본다 (예: nginx/1.18.0)
        if value and any(ch.isdigit() for ch in value):
            leaks.append(f"{key}: {value}")
    if leaks:
        return _result("leak", "low", name, "warn", 0,
                       "소프트웨어 버전이 노출됩니다: " + ", ".join(leaks),
                       "Server / X-Powered-By 헤더에서 버전 정보를 제거하세요.", ", ".join(leaks))
    return _result("leak", "low", name, "pass", 2, "버전 정보가 노출되지 않습니다.")


def check_referrer_policy(headers):
    """브라우저 기본값(strict-origin-when-cross-origin)이 이미 안전하므로 감점하지 않는다."""
    name = "Referrer-Policy"
    value = headers.get("referrer-policy")
    v = (value or "").strip().lower()
    if not v:
        msg = "설정 없음 → 브라우저 기본값(strict-origin-when-cross-origin)이 적용됩니다."
    elif "unsafe-url" in v or "no-referrer-when-downgrade" in v:
        msg = f"'{v}': 외부 사이트로 전체 URL이 전달될 수 있습니다. URL에 민감정보가 없다면 문제 없습니다."
    else:
        msg = f"'{v}' 로 설정되어 있습니다."
    return _result("referrer", "info", name, "info", 0, msg, value=value)


def check_xxss(headers):
    """X-XSS-Protection 은 주요 브라우저에서 폐기됐다. 없어도 감점하지 않는다."""
    name = "X-XSS-Protection (폐기됨)"
    value = headers.get("x-xss-protection")
    v = (value or "").strip()
    if not v:
        msg = "없음 → 정상입니다. 주요 브라우저가 이미 지원을 중단한 헤더입니다."
    elif v.startswith("0"):
        msg = "0 (비활성) → 권장 설정입니다."
    else:
        msg = f"'{v}' → 최신 브라우저는 무시합니다. 0으로 두거나 제거해도 됩니다."
    return _result("xxss", "info", name, "info", 0, msg, value=value)
