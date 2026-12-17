"""TLS 인증서 정보 수집: 만료일, 남은 일수, 발급자, 지문(fingerprint)."""
import hashlib
import socket
import ssl
from datetime import datetime, timezone

import certifi

from .ssrf import check_ip, resolve

TIMEOUT = 5
EXPIRY_WARN_DAYS = 30


def _name(rdns, key):
    for rdn in rdns or ():
        for k, v in rdn:
            if k == key:
                return v
    return None


def days_left(not_after_iso: str, now: datetime | None = None) -> int:
    """만료까지 남은 일수. 이미 지났으면 음수."""
    now = now or datetime.now(timezone.utc)
    end = datetime.fromisoformat(not_after_iso)
    return (end - now).days


def get_cert(host: str, port: int = 443, ip: str | None = None) -> dict:
    """인증서 정보를 dict로 반환한다. 연결이나 검증에 실패해도 예외 대신 error 필드를 채운다.

    ip 를 주면 (헤더를 받은 IP) DNS를 다시 조회하지 않고 그 IP로 접속한다.
    없으면 직접 조회해 검사를 통과한 IP로 접속한다. 어느 쪽이든 내부망 주소는 차단 (SSRF, DNS rebinding).
    """
    ip = check_ip(ip) if ip else resolve(f"https://{host}:{port}/").ip
    # python.org 설치본은 시스템 인증서를 못 찾는 경우가 있어 requests와 같은 certifi 묶음을 쓴다
    ctx = ssl.create_default_context(cafile=certifi.where())
    try:
        with socket.create_connection((ip, port), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                der = tls.getpeercert(binary_form=True)
                version = tls.version()
    except ssl.SSLCertVerificationError as e:
        return {"host": host, "verified": False,
                "error": f"인증서 검증 실패: {e.verify_message or e.reason}"}
    except (OSError, ssl.SSLError) as e:
        return {"host": host, "verified": False, "error": f"TLS 연결 실패: {e.__class__.__name__}"}

    not_after = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
    not_before = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notBefore"]), timezone.utc)
    return {
        "host": host,
        "verified": True,
        "error": None,
        "subject": _name(cert.get("subject"), "commonName"),
        "issuer": _name(cert.get("issuer"), "organizationName") or _name(cert.get("issuer"), "commonName"),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "fingerprint_sha256": hashlib.sha256(der).hexdigest(),
        "tls_version": version,
    }


def cert_status(cert: dict | None, now: datetime | None = None) -> dict:
    """화면 표시용 요약: 남은 일수와 상태(ok/soon/expired/error/none)."""
    if not cert:
        return {"state": "none", "days_left": None, "label": "HTTPS 아님"}
    if cert.get("error"):
        return {"state": "error", "days_left": None, "label": cert["error"]}
    d = days_left(cert["not_after"], now)
    if d < 0:
        return {"state": "expired", "days_left": d, "label": f"만료됨 ({-d}일 지남)"}
    if d <= EXPIRY_WARN_DAYS:
        return {"state": "soon", "days_left": d, "label": f"{d}일 남음 (만료 임박)"}
    return {"state": "ok", "days_left": d, "label": f"{d}일 남음"}
