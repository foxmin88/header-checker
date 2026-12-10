"""결과 내보내기: JSON·CSV 내용, CSV 인젝션 방지, 다운로드 API (인터넷 불필요)."""
import csv
import io
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from checker.export import _safe_cell, export_all, export_csv, export_site
from checker.store import Store


def _record(day, headers):
    end = datetime.now(timezone.utc) + timedelta(days=20)
    return {
        "checked_at": f"2026-12-0{day}T00:00:00+00:00", "final_url": "https://example.com/",
        "status_code": 200, "verdict": "핵심 항목 모두 충족", "level": "good",
        "core_passed": 3, "core_total": 3, "csp_status": "fail", "csp_label": "없음",
        "checks": [
            {"id": "hsts", "tier": "core", "name": "HSTS", "status": "pass", "status_label": "있음"},
            {"id": "nosniff", "tier": "core", "name": "nosniff", "status": "pass", "status_label": "있음"},
            {"id": "frame", "tier": "core", "name": "프레임", "status": "pass", "status_label": "있음"},
        ],
        "headers": headers,
        "cert": {"verified": True, "error": None, "issuer": "CA", "fingerprint_sha256": "aa" * 32,
                 "not_after": end.isoformat()},
    }


class ExportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(self.tmp.name)
        site = self.store.add_site("example.com", "=HYPERLINK(\"http://evil\")")
        self.sid = site["id"]
        self.store.append(self.sid, _record(1, {"x-frame-options": "DENY"}))
        self.store.append(self.sid, _record(2, {}))

    def tearDown(self):
        self.tmp.cleanup()

    def test_export_all(self):
        data = export_all(self.store)
        self.assertEqual(len(data["sites"]), 1)
        self.assertEqual(data["sites"][0]["changes"][0]["message"], "x-frame-options 헤더가 사라짐")

    def test_export_site_has_all_records(self):
        data = export_site(self.store, self.sid)
        self.assertEqual(len(data["records"]), 2)
        self.assertIsNone(export_site(self.store, "nope"))

    def test_csv_bom_and_columns(self):
        text = export_csv(self.store)
        self.assertTrue(text.startswith("﻿"))
        rows = list(csv.reader(io.StringIO(text.lstrip("﻿"))))
        self.assertEqual(rows[0][0], "사이트")
        row = dict(zip(rows[0], rows[1]))
        self.assertEqual(row["HSTS"], "있음")
        self.assertEqual(row["인증서 남은 일수"], "19")
        self.assertEqual(row["나빠진 변화 수"], "1")

    def test_csv_injection_blocked(self):
        rows = list(csv.reader(io.StringIO(export_csv(self.store).lstrip("﻿"))))
        self.assertTrue(rows[1][0].startswith("'="))

    def test_safe_cell(self):
        self.assertEqual(_safe_cell("+cmd"), "'+cmd")
        self.assertEqual(_safe_cell(-3), "-3")
        self.assertEqual(_safe_cell(None), "")
        self.assertEqual(_safe_cell("네이버"), "네이버")


class ExportAPITests(unittest.TestCase):
    """오프라인 모드(demo/) 데이터로 다운로드 API 확인."""

    @classmethod
    def setUpClass(cls):
        import app as app_module
        cls.app_module = app_module
        cls.orig_store = app_module.store
        app_module.store = Store(demo=True)
        cls.client = app_module.app.test_client()

    @classmethod
    def tearDownClass(cls):
        cls.app_module.store = cls.orig_store

    def test_json_download(self):
        r = self.client.get("/api/export.json")
        self.assertEqual(r.status_code, 200)
        self.assertIn("attachment", r.headers["Content-Disposition"])
        self.assertGreater(len(json.loads(r.data)["sites"]), 0)

    def test_csv_download(self):
        r = self.client.get("/api/export.csv")
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.headers["Content-Type"].startswith("text/csv"))
        self.assertTrue(r.data.startswith(b"\xef\xbb\xbf"))

    def test_site_download_and_404(self):
        self.assertEqual(self.client.get("/api/sites/shop.example.com/export.json").status_code, 200)
        self.assertEqual(self.client.get("/api/sites/nope/export.json").status_code, 404)
        self.assertEqual(self.client.get("/api/sites/..%2Fx/export.json").status_code, 404)


if __name__ == "__main__":
    unittest.main()
