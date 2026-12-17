"""URL에 요청을 보내 응답 헤더를 가져온다. 리다이렉트도 매 단계마다 SSRF 검사.

DNS rebinding 방어: 요청은 도메인이 아닌 SSRF 검사를 통과한 IP로 보낸다 (ssrf.resolve).
도메인은 Host 헤더, TLS SNI, 인증서 이름 확인에만 쓰므로 일반 접속과 같은 응답·같은 인증서 검증.

HTML 이면 본문 앞부분(256KB)만 읽어 <meta> 로 설정된 CSP 를 찾는다."""
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse, urlunparse

import requests
from requests.adapters import HTTPAdapter

from .ssrf import Target, UnsafeURL, resolve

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


class _PinnedAdapter(HTTPAdapter):
    """IP로 연결하면서 TLS SNI와 인증서 이름 확인은 원래 도메인으로 하게 한다."""

    def __init__(self, hostname: str):
        self._hostname = hostname
        super().__init__(max_retries=0)

    def build_connection_pool_key_attributes(self, request, verify, cert=None):
        host_params, pool_kwargs = super().build_connection_pool_key_attributes(request, verify, cert)
        if host_params["scheme"] == "https":
            pool_kwargs["server_hostname"] = self._hostname   # SNI
            pool_kwargs["assert_hostname"] = self._hostname   # 인증서의 이름이 도메인과 맞는지
        return host_params, pool_kwargs


def _pinned_get(target: Target) -> tuple[requests.Session, requests.Response]:
    """target.url 을 target.ip 로 직접 요청한다. DNS를 다시 조회하지 않는다."""
    parsed = urlparse(target.url)
    ip = f"[{target.ip}]" if ":" in target.ip else target.ip
    port = f":{parsed.port}" if parsed.port else ""
    ip_url = urlunparse(parsed._replace(netloc=ip + port))
    host = f"[{target.host}]" if ":" in target.host else target.host  # IPv6 주소를 직접 쓴 URL

    session = requests.Session()
    session.trust_env = False  # 환경변수 프록시를 쓰면 프록시가 DNS를 다시 조회하므로 사용 안 함
    session.mount(f"{target.scheme}://", _PinnedAdapter(target.host))
    try:
        resp = session.get(
            ip_url,
            headers={"User-Agent": USER_AGENT, "Host": host + port},
            timeout=TIMEOUT,
            allow_redirects=False,  # 직접 따라가며 검증
            stream=True,            # 본문은 필요한 만큼만 읽는다
        )
    except Exception:
        session.close()
        raise
    return session, resp


class FetchResult:
    def __init__(self, final_url, status, headers, set_cookies, redirects, meta_csp=None, ip=None):
        self.meta_csp = meta_csp        # HTML meta 태그로 설정된 CSP (없으면 None)
        self.ip = ip                    # 최종 응답을 받은 IP (인증서 수집도 같은 IP로)
        self.final_url = final_url
        self.status = status
        self.headers = headers          # 키는 소문자
        self.set_cookies = set_cookies  # Set-Cookie 원문 리스트
        self.redirects = redirects      # 거쳐온 URL 리스트


def fetch(url: str) -> FetchResult:
    target = resolve(url)
    chain = [target.url]

    for _ in range(MAX_REDIRECTS + 1):
        session, resp = _pinned_get(target)
        current = target.url
        try:
            location = resp.headers.get("Location")
            if resp.is_redirect and location:
                target = resolve(urljoin(current, location))  # 다음 주소도 검사 + IP 고정
                chain.append(target.url)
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
            return FetchResult(current, resp.status_code, headers, cookies, chain, meta_csp, target.ip)
        finally:
            resp.close()
            session.close()

    raise UnsafeURL("리다이렉트가 너무 많습니다.")
