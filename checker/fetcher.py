"""URL에 요청을 보내 응답 헤더를 가져온다. 리다이렉트도 매 단계마다 SSRF 검사.

HTML 이면 본문 앞부분(256KB)만 읽어 <meta> 로 설정된 CSP 를 찾는다."""
from html.parser import HTMLParser
from urllib.parse import urljoin

import requests

from .ssrf import UnsafeURL, validate_url

MAX_REDIRECTS = 3
TIMEOUT = 5
USER_AGENT = "header-checker/0.1 (+security header audit)"
MAX_BODY = 256 * 1024  # meta 태그는 <head> 에 있으므로 앞부분만 읽는다


class _MetaCSP(HTMLParser):
    """<meta http-equiv="Content-Security-Policy" content="..."> 를 찾는다."""

    def __init__(self):
        super().__init__()
        self.values = []

    def handle_starttag(self, tag, attrs):
        if tag != "meta":
            return
        a = {k.lower(): (v or "") for k, v in attrs}
        if a.get("http-equiv", "").strip().lower() == "content-security-policy" and a.get("content"):
            self.values.append(a["content"].strip())


def find_meta_csp(html: str) -> str | None:
    parser = _MetaCSP()
    try:
        parser.feed(html)
    except Exception:  # noqa: BLE001  깨진 HTML 이어도 검사는 계속
        pass
    return "; ".join(parser.values) or None


class FetchResult:
    def __init__(self, final_url, status, headers, set_cookies, redirects, meta_csp=None):
        self.meta_csp = meta_csp        # HTML meta 태그로 설정된 CSP (없으면 None)
        self.final_url = final_url
        self.status = status
        self.headers = headers          # 키는 소문자
        self.set_cookies = set_cookies  # Set-Cookie 원문 리스트
        self.redirects = redirects      # 거쳐온 URL 리스트


def fetch(url: str) -> FetchResult:
    current = validate_url(url)
    chain = [current]

    for _ in range(MAX_REDIRECTS + 1):
        resp = requests.get(
            current,
            headers={"User-Agent": USER_AGENT},
            timeout=TIMEOUT,
            allow_redirects=False,  # 직접 따라가며 검증
            stream=True,            # 본문은 읽지 않는다
        )
        try:
            location = resp.headers.get("Location")
            if resp.is_redirect and location:
                current = validate_url(urljoin(current, location))
                chain.append(current)
                continue

            headers = {k.lower(): v for k, v in resp.headers.items()}
            raw = resp.raw.headers
            cookies = raw.getlist("Set-Cookie") if hasattr(raw, "getlist") else []
            meta_csp = None
            if "html" in headers.get("content-type", "").lower():
                try:
                    body = b""
                    while len(body) < MAX_BODY:  # </head> 를 만나면 바로 멈춘다
                        chunk = resp.raw.read(16 * 1024, decode_content=True)
                        if not chunk:
                            break
                        body += chunk
                        if b"</head" in body.lower():
                            break
                    meta_csp = find_meta_csp(body.decode(resp.encoding or "utf-8", errors="ignore"))
                except Exception:  # noqa: BLE001  본문을 못 읽어도 헤더 검사는 진행
                    meta_csp = None
            return FetchResult(current, resp.status_code, headers, cookies, chain, meta_csp)
        finally:
            resp.close()

    raise UnsafeURL("리다이렉트가 너무 많습니다.")
