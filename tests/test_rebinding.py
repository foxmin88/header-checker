"""DNS rebinding 방어 테스트.

공격 상황: 공격자의 도메인이 첫 DNS 조회(SSRF 검사)에는 공인 IP를, 그다음 조회(실제 연결)에는 127.0.0.1 을 응답.
방어: 검사할 때 고른 IP로만 연결하므로 두 번째 조회 자체가 일어나지 않아야 한다.
"""
import os
import socket
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

import requests

from checker.fetcher import fetch
from checker.ssrf import UnsafeURL, resolve
from checker.tls import get_cert

PUBLIC = "93.184.216.34"
_real_getaddrinfo = socket.getaddrinfo


def _info(ip, port):
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    return (family, socket.SOCK_STREAM, 6, "", (ip, port))


class RebindingDNS:
    """evil.example 을 조회할 때마다 다른 답: 첫 번째는 공인 IP, 이후는 127.0.0.1."""

    def __init__(self, host="evil.example"):
        self.host, self.calls = host, 0

    def __call__(self, host, port, *args, **kwargs):
        if host != self.host:
            return _real_getaddrinfo(host, port, *args, **kwargs)
        self.calls += 1
        return [_info(PUBLIC if self.calls == 1 else "127.0.0.1", port)]


class ResolvePicksCheckedIP(unittest.TestCase):
    def setUp(self):
        os.environ.pop("ALLOW_PRIVATE", None)

    def test_returns_pinned_ip(self):
        with mock.patch("socket.getaddrinfo", lambda h, p, **k: [_info(PUBLIC, p)]):
            t = resolve("https://example.com/path")
        self.assertEqual((t.host, t.port, t.ip, t.scheme), ("example.com", 443, PUBLIC, "https"))

    def test_prefers_ipv4(self):
        answers = lambda h, p, **k: [_info("2606:2800:220:1::1", p), _info(PUBLIC, p)]
        with mock.patch("socket.getaddrinfo", answers):
            self.assertEqual(resolve("http://example.com").ip, PUBLIC)

    def test_any_private_answer_rejects(self):
        answers = lambda h, p, **k: [_info(PUBLIC, p), _info("10.0.0.1", p)]
        with mock.patch("socket.getaddrinfo", answers):
            with self.assertRaises(UnsafeURL):
                resolve("http://example.com")

    def test_ipv4_mapped_loopback_rejected(self):
        with mock.patch("socket.getaddrinfo", lambda h, p, **k: [_info("::ffff:127.0.0.1", p)]):
            with self.assertRaises(UnsafeURL):
                resolve("http://example.com")


class FetchUsesCheckedIP(unittest.TestCase):
    """연결을 가로채 실제로 어느 주소에 접속하려 했는지 기록한다 (인터넷 불필요)."""

    def setUp(self):
        os.environ.pop("ALLOW_PRIVATE", None)

    def test_fetch_connects_to_checked_ip_not_rebound_ip(self):
        dns, tried = RebindingDNS(), []

        def fake_connect(address, *args, **kwargs):
            tried.append(address)
            raise OSError("테스트: 실제 연결 안 함")

        with mock.patch("socket.getaddrinfo", dns), \
                mock.patch("urllib3.util.connection.create_connection", fake_connect):
            with self.assertRaises(requests.exceptions.ConnectionError):
                fetch("http://evil.example/")
        self.assertEqual(tried, [(PUBLIC, 80)])  # 127.0.0.1 로는 시도조차 안 함
        self.assertEqual(dns.calls, 1)            # DNS는 검사할 때 한 번만 조회

    def test_cert_connects_to_checked_ip_not_rebound_ip(self):
        dns, tried = RebindingDNS(), []

        def fake_connect(address, *args, **kwargs):
            tried.append(address)
            raise OSError("테스트: 실제 연결 안 함")

        with mock.patch("socket.getaddrinfo", dns), \
                mock.patch("checker.tls.socket.create_connection", fake_connect):
            cert = get_cert("evil.example")
        self.assertFalse(cert["verified"])
        self.assertEqual(tried, [(PUBLIC, 443)])
        self.assertEqual(dns.calls, 1)

    def test_cert_with_given_ip_skips_dns(self):
        tried = []

        def fake_connect(address, *args, **kwargs):
            tried.append(address)
            raise OSError

        with mock.patch("socket.getaddrinfo", side_effect=AssertionError("DNS 조회 금지")), \
                mock.patch("checker.tls.socket.create_connection", fake_connect):
            get_cert("example.com", 443, ip=PUBLIC)
        self.assertEqual(tried, [(PUBLIC, 443)])

    def test_cert_with_private_ip_rejected(self):
        with self.assertRaises(UnsafeURL):
            get_cert("example.com", 443, ip="127.0.0.1")


class _Handler(BaseHTTPRequestHandler):
    seen = []

    def do_GET(self):  # noqa: N802
        _Handler.seen.append((self.path, self.headers.get("Host")))
        if self.path == "/start":
            self.send_response(302)
            self.send_header("Location", f"http://pinned.test:{self.server.server_port}/end")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()

    def log_message(self, *args):
        pass


class PinnedRequestEndToEnd(unittest.TestCase):
    """로컬 서버로 실제 요청: IP로 접속해도 Host 헤더는 원래 도메인, 리다이렉트도 같은 방식."""

    def setUp(self):
        _Handler.seen = []
        self.server = HTTPServer(("127.0.0.1", 0), _Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        os.environ["ALLOW_PRIVATE"] = "1"  # 로컬 서버 접속 허용 (rebinding 고정 자체는 그대로 동작)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        os.environ.pop("ALLOW_PRIVATE", None)

    def test_host_header_and_redirect(self):
        port = self.server.server_port
        dns = lambda h, p, *a, **k: [_info("127.0.0.1", p)] if h == "pinned.test" else _real_getaddrinfo(h, p, *a, **k)
        with mock.patch("socket.getaddrinfo", dns):
            f = fetch(f"http://pinned.test:{port}/start")
        self.assertEqual(f.status, 200)
        self.assertEqual(f.final_url, f"http://pinned.test:{port}/end")  # 기록에는 도메인 주소
        self.assertEqual(f.ip, "127.0.0.1")
        self.assertEqual(f.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(_Handler.seen, [("/start", f"pinned.test:{port}"), ("/end", f"pinned.test:{port}")])


if __name__ == "__main__":
    unittest.main()
