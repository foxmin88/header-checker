"""SSRF 방어: 사용자가 준 URL이 내부망/로컬을 가리키지 못하게 막는다.

DNS rebinding 방어: 도메인을 IP로 바꾸는 일은 resolve() 에서 한 번만 하고,
실제 연결(fetcher.py, tls.py)은 여기서 검사를 통과한 IP로 직접 한다.
검사 후 연결 직전에 DNS 응답이 내부 주소로 바뀌어도 그 주소로는 연결되지 않는다.
"""
import ipaddress
import os
import socket
from dataclasses import dataclass
from urllib.parse import urlparse


class UnsafeURL(ValueError):
    """검사하면 안 되는 URL일 때 발생."""


@dataclass(frozen=True)
class Target:
    """검사를 통과한 연결 대상. 연결은 host 가 아닌 ip 로 한다."""
    url: str
    scheme: str
    host: str   # 도메인 (Host 헤더, TLS SNI, 인증서 이름 확인에 사용)
    port: int
    ip: str     # 실제로 연결할 IP (검사를 통과한 주소)


def _is_blocked_ip(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    if addr.version == 6 and addr.ipv4_mapped:  # ::ffff:127.0.0.1 같은 우회 형태
        addr = addr.ipv4_mapped
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local   # 169.254.x.x (클라우드 메타데이터 주소 포함)
        or addr.is_reserved
        or addr.is_multicast
        or addr.is_unspecified
    )


def _allow_private() -> bool:
    # 내 로컬 서버를 테스트하고 싶을 때만 ALLOW_PRIVATE=1 로 허용
    return os.environ.get("ALLOW_PRIVATE") == "1"


def check_ip(ip: str) -> str:
    """이미 알고 있는 IP 하나를 검사한다. 안전하면 그대로 반환."""
    if not _allow_private() and _is_blocked_ip(ip):
        raise UnsafeURL("내부망/로컬 주소는 검사할 수 없습니다.")
    return ip


def resolve(url: str) -> Target:
    """URL을 검사하고, 연결에 쓸 IP를 하나 골라 고정한다.

    도메인이 가리키는 IP 중 하나라도 내부망 주소면 거부한다.
    여러 개면 IPv4를 우선 선택 (IPv6 연결이 안 되는 환경에서도 동작하도록).
    """
    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https"):
        raise UnsafeURL("http:// 또는 https:// 주소만 검사할 수 있습니다.")
    if not parsed.hostname:
        raise UnsafeURL("호스트 이름이 없는 URL입니다.")
    if parsed.username or parsed.password:
        raise UnsafeURL("URL에 계정 정보를 포함할 수 없습니다.")
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        raise UnsafeURL("포트 번호가 올바르지 않습니다.")

    try:
        infos = socket.getaddrinfo(parsed.hostname, port, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError):
        raise UnsafeURL("도메인을 찾을 수 없습니다.")

    ips = []
    for info in infos:
        ip = info[4][0].split("%", 1)[0]  # IPv6 영역 표시(%en0) 제거
        if ip not in ips:
            ips.append(check_ip(ip))
    if not ips:
        raise UnsafeURL("도메인을 찾을 수 없습니다.")

    ipv4 = [ip for ip in ips if ipaddress.ip_address(ip).version == 4]
    return Target(url=url, scheme=parsed.scheme, host=parsed.hostname, port=port,
                  ip=(ipv4 or ips)[0])


def validate_url(url: str) -> str:
    """안전한 URL이면 그대로 반환, 아니면 UnsafeURL 발생."""
    resolve(url)
    return url
