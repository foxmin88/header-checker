import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from checker.diff import diff_cert, diff_headers, diff_records
from checker.monitor import dashboard, site_detail
from checker.store import Store, site_id
from checker.tls import cert_status


def _cert(fp="aa" * 32, issuer="CA One", days=90):
    end = datetime.now(timezone.utc) + timedelta(days=days, hours=1)
    return {"verified": True, "error": None, "issuer": issuer,
            "fingerprint_sha256": fp, "not_after": end.isoformat()}


class DiffTests(unittest.TestCase):
    def test_header_removed_is_bad(self):
        ch = diff_headers({"x-frame-options": "DENY"}, {})
        self.assertEqual((ch[0]["impact"], ch[0]["field"]), ("bad", "x-frame-options"))

    def test_header_added_is_good(self):
        ch = diff_headers({}, {"content-security-policy": "default-src 'self'"})
        self.assertEqual(ch[0]["impact"], "good")

    def test_header_value_changed(self):
        ch = diff_headers({"referrer-policy": "no-referrer"}, {"referrer-policy": "unsafe-url"})
        self.assertEqual(ch[0]["before"], "no-referrer")
        self.assertEqual(ch[0]["after"], "unsafe-url")

    def test_csp_nonce_change_ignored(self):
        a = {"content-security-policy-report-only": "script-src 'nonce-abc123' 'strict-dynamic'"}
        b = {"content-security-policy-report-only": "script-src 'nonce-zzz999' 'strict-dynamic'"}
        self.assertEqual(diff_headers(a, b), [])

    def test_server_header_removed_is_neutral(self):
        self.assertEqual(diff_headers({"server": "nginx"}, {})[0]["impact"], "neutral")

    def test_cert_replaced(self):
        ch = diff_cert(_cert(), _cert(fp="bb" * 32, issuer="CA Two", days=200))
        fields = {c["field"] for c in ch}
        self.assertEqual(fields, {"fingerprint", "issuer", "not_after"})

    def test_same_record_no_changes(self):
        rec = {"final_url": "https://a", "status_code": 200, "headers": {"x": "1"},
               "checks": [], "cert": _cert()}
        self.assertEqual(diff_records(rec, dict(rec)), [])

    def test_first_record_no_changes(self):
        self.assertEqual(diff_records(None, {"headers": {}}), [])


class CertStatusTests(unittest.TestCase):
    def test_soon(self):
        self.assertEqual(cert_status(_cert(days=12))["state"], "soon")

    def test_ok(self):
        self.assertEqual(cert_status(_cert(days=120))["state"], "ok")

    def test_expired(self):
        self.assertEqual(cert_status(_cert(days=-3))["state"], "expired")

    def test_error(self):
        self.assertEqual(cert_status({"error": "x"})["state"], "error")


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_site_id(self):
        self.assertEqual(site_id("https://www.Naver.com/"), "www.naver.com")
        self.assertEqual(site_id("example.com:8443/app"), "example.com-8443-app")

    def test_add_and_duplicate(self):
        self.store.add_site("example.com")
        with self.assertRaises(ValueError):
            self.store.add_site("https://example.com/")
        self.assertEqual(len(self.store.load_sites()), 1)

    def test_bad_id_rejected(self):
        with self.assertRaises(ValueError):
            self.store.history("../etc/passwd")

    def test_history_and_dashboard(self):
        site = self.store.add_site("example.com", "예시")
        base = {"final_url": "https://example.com/", "status_code": 200, "checks": [],
                "verdict": "v", "level": "good", "core_passed": 3, "core_total": 3,
                "csp_status": "fail", "csp_label": "없음", "cert": _cert()}
        self.store.append(site["id"], {**base, "checked_at": "2026-12-01T00:00:00+00:00",
                                       "headers": {"x-frame-options": "DENY"}})
        self.store.append(site["id"], {**base, "checked_at": "2026-12-02T00:00:00+00:00",
                                       "headers": {}})
        row = dashboard(self.store)[0]
        self.assertEqual(row["records"], 2)
        self.assertEqual(row["changes"][0]["message"], "x-frame-options 헤더가 사라짐")
        detail = site_detail(self.store, site["id"])
        self.assertTrue(detail["timeline"][-1]["first"])


if __name__ == "__main__":
    unittest.main()
