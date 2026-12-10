"""HSTS preload 인식, HTML meta CSP 인식 테스트 (인터넷 불필요)."""
import os
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from checker import headers as h
from checker.fetcher import fetch, find_meta_csp
from checker.preload import lookup

PAGE = b"""<!doctype html><html><head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self'">
<title>t</title></head><body>hello</body></html>"""


class PreloadTests(unittest.TestCase):
    def test_exact_domain(self):
        self.assertEqual(lookup("github.com")["domain"], "github.com")

    def test_subdomain_inherits_when_include_subdomains(self):
        self.assertEqual(lookup("ko.wikipedia.org")["domain"], "wikipedia.org")

    def test_tld_preload(self):
        self.assertEqual(lookup("anything.dev")["domain"], "dev")

    def test_not_preloaded(self):
        self.assertIsNone(lookup("www.naver.com"))
        self.assertIsNone(lookup(None))

    def test_hsts_missing_but_preloaded_passes(self):
        r = h.check_hsts({}, True, "something.dev")
        self.assertEqual(r["status"], "pass")
        self.assertIn("preload", r["message"])

    def test_hsts_missing_not_preloaded_fails(self):
        self.assertEqual(h.check_hsts({}, True, "www.naver.com")["status"], "fail")

    def test_http_still_fails_even_if_preloaded(self):
        self.assertEqual(h.check_hsts({}, False, "something.dev")["status"], "fail")


class MetaCSPTests(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(find_meta_csp(PAGE.decode()), "default-src 'self'; script-src 'self'")

    def test_parse_none(self):
        self.assertIsNone(find_meta_csp("<html><head><meta charset='utf-8'></head></html>"))

    def test_broken_html_does_not_crash(self):
        self.assertIsNone(find_meta_csp("<html><head><meta http-equiv="))

    def test_check_csp_uses_meta(self):
        r = h.check_csp({}, "default-src 'self'")
        self.assertEqual(r["status"], "pass")
        self.assertIn("meta", r["message"])

    def test_header_wins_over_meta(self):
        r = h.check_csp({"content-security-policy": "default-src 'self'"}, "default-src *")
        self.assertNotIn("meta", r["message"])

    def test_meta_frame_ancestors_not_counted(self):
        # meta 태그의 frame-ancestors 는 브라우저가 무시하므로 프레임 차단으로 인정하지 않는다
        self.assertEqual(h.check_frame_protection({})["status"], "fail")


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(PAGE)

    def log_message(self, *args):
        pass


class FetchMetaIntegration(unittest.TestCase):
    """로컬 서버를 띄워 실제 fetch 경로로 meta CSP 를 읽는지 확인."""

    def setUp(self):
        self.server = HTTPServer(("127.0.0.1", 0), _Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        os.environ["ALLOW_PRIVATE"] = "1"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        os.environ.pop("ALLOW_PRIVATE", None)

    def test_fetch_reads_meta_csp(self):
        port = self.server.server_address[1]
        f = fetch(f"http://127.0.0.1:{port}/")
        self.assertEqual(f.meta_csp, "default-src 'self'; script-src 'self'")


if __name__ == "__main__":
    unittest.main()
