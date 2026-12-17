"""알림 판단: 알릴 일 고르기, 반복 방지, 검사와의 연결, 알림 기록·API, 화면 표시 안전성 (인터넷 불필요)."""
import io
import re
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from unittest import mock

from checker import notify
from checker.analyzer import run_checks, summarize
from checker.monitor import scan_round
from checker.store import MAX_ALERTS, ROOT, Store

NOW = datetime(2026, 12, 17, 0, 0, tzinfo=timezone.utc)
SITE = {"id": "example.com", "name": "예시", "url": "https://example.com"}


def _cert(days, fp="aa", error=None, now=NOW):
    if error:
        return {"verified": False, "error": error}
    return {"verified": True, "error": None, "issuer": "CA", "fingerprint_sha256": fp * 32,
            "not_after": (now + timedelta(days=days, hours=1)).isoformat()}


def _ok(changes=(), days=90, **cert_kw):
    return {"ok": True, "record": {"cert": _cert(days, **cert_kw)}, "changes": list(changes)}


def _change(impact="bad", message="x-frame-options 헤더가 사라짐"):
    return {"kind": "header", "field": "x", "before": None, "after": None, "impact": impact, "message": message}


class CertKeyTests(unittest.TestCase):
    def test_buckets(self):
        cases = {40: None, 30: "soon-30", 15: "soon-30", 14: "soon-14", 8: "soon-14", 7: "soon-7",
                 3: "soon-3", 1: "soon-1", 0: "soon-1"}
        for days, key in cases.items():
            self.assertEqual(notify.cert_key({"state": "soon" if days <= 30 else "ok", "days_left": days}), key, days)
        self.assertEqual(notify.cert_key({"state": "expired", "days_left": -2}), "expired")
        self.assertEqual(notify.cert_key({"state": "error"}), "error")
        self.assertIsNone(notify.cert_key({"state": "none"}))


class EvaluateTests(unittest.TestCase):
    def test_nothing_to_report(self):
        alert, st = notify.evaluate(SITE, _ok(), None, NOW)
        self.assertIsNone(alert)
        self.assertEqual(st, {"failing": False, "cert": None})

    def test_changes_become_alert(self):
        alert, _ = notify.evaluate(SITE, _ok([_change("bad"), _change("good", "nosniff 추가")]), None, NOW)
        self.assertEqual(alert["level"], "bad")
        self.assertEqual([l["impact"] for l in alert["lines"]], ["bad", "good"])
        self.assertEqual(alert["site"]["id"], "example.com")

    def test_cert_steps_alert_once_each(self):
        st, sent = None, []
        for days in (25, 20, 16, 13, 13, 6, 90, 29):  # 90: 인증서 갱신 → 단계 초기화
            alert, st = notify.evaluate(SITE, _ok(days=days), st, NOW)
            sent.append(alert["lines"][0]["text"] if alert else None)
        self.assertEqual(sent, ["인증서 25일 남음 (만료 임박)", None, None, "인증서 13일 남음 (만료 임박)", None,
                                "인증서 6일 남음 (만료 임박)", None, "인증서 29일 남음 (만료 임박)"])

    def test_expired_is_bad(self):
        alert, st = notify.evaluate(SITE, _ok(days=-3), None, NOW)
        self.assertEqual((alert["level"], st["cert"]), ("bad", "expired"))

    def test_failure_once_then_recovery(self):
        down = {"ok": False, "error": "연결 실패 (ConnectionError)"}
        a1, st = notify.evaluate(SITE, down, None, NOW)
        a2, st = notify.evaluate(SITE, down, st, NOW)
        a3, st = notify.evaluate(SITE, _ok(), st, NOW)
        a4, st = notify.evaluate(SITE, _ok(), st, NOW)
        self.assertEqual(a1["lines"][0]["text"], "검사 실패: 연결 실패 (ConnectionError)")
        self.assertIsNone(a2)
        self.assertEqual(a3["lines"][0]["impact"], "good")
        self.assertIsNone(a4)

    def test_cert_error_not_duplicated_with_diff_line(self):
        msg = "인증서 검증 실패: certificate has expired"
        res = _ok([_change("bad", msg)], error=msg)
        alert, st = notify.evaluate(SITE, res, {"cert": None}, NOW)
        self.assertEqual([l["text"] for l in alert["lines"]], [msg])
        self.assertEqual(st["cert"], "error")


RUN_NOW = datetime.now(timezone.utc).replace(microsecond=0)  # 같은 인증서는 만료 시각이 매번 같아야 함


def _report(headers, cert_days=90):
    checks = run_checks(headers, [], True)
    return {"url": "https://example.com", "final_url": "https://example.com/", "status_code": 200,
            "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), **summarize(checks),
            "checks": checks, "headers": dict(headers), "cookies": [], "cert": _cert(cert_days, now=RUN_NOW)}


GOOD = {"strict-transport-security": "max-age=31536000", "x-content-type-options": "nosniff",
        "x-frame-options": "DENY"}


class ScanRoundTests(unittest.TestCase):
    """검사 → 기록 → 알림 판단이 한 번에, 같은 변화는 한 번만."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(self.tmp.name)
        self.store.add_site("example.com", "예시")

    def tearDown(self):
        self.tmp.cleanup()

    def _round(self, report):
        with mock.patch("checker.monitor.analyze", return_value=report):
            return scan_round(self.store)

    def test_change_alerted_once(self):
        broken = {k: v for k, v in GOOD.items() if k != "x-frame-options"}
        r1 = self._round(_report(GOOD))
        r2 = self._round(_report(broken))
        r3 = self._round(_report(broken))
        self.assertEqual([len(r["alerts"]) for r in (r1, r2, r3)], [0, 1, 0])
        saved = self.store.alerts()
        self.assertEqual(len(saved), 1)
        self.assertEqual(saved[0]["level"], "bad")
        self.assertIn("x-frame-options 헤더가 사라짐", [l["text"] for l in saved[0]["lines"]])
        self.assertEqual(len(self.store.history("example.com")), 3)

    def test_removed_site_state_dropped(self):
        self.store.add_site("example.org", "다른 곳")
        self._round(_report(GOOD))
        self.assertEqual(set(self.store.alert_state()), {"example.com", "example.org"})
        self.store.remove_site("example.org")
        self._round(_report(GOOD))
        self.assertEqual(set(self.store.alert_state()), {"example.com"})

    def test_first_scan_with_expiring_cert(self):
        r = self._round(_report(GOOD, cert_days=10))
        self.assertEqual(r["alerts"][0]["lines"][0]["text"], "인증서 10일 남음 (만료 임박)")
        self.assertEqual(self.store.alert_state()["example.com"]["cert"], "soon-14")

    def test_alert_log_keeps_latest(self):
        items = [{"time": f"2026-12-17T00:{i // 60:02d}:{i % 60:02d}+00:00", "site": dict(SITE), "level": "info",
                  "lines": [{"impact": "neutral", "text": str(i)}]} for i in range(MAX_ALERTS + 50)]
        self.store.append_alerts(items[:100])
        self.store.append_alerts(items[100:])
        saved = self.store.alerts()
        self.assertEqual(len(saved), MAX_ALERTS)
        self.assertEqual(saved[0]["lines"][0]["text"], str(MAX_ALERTS + 49))  # 최신 순
        self.assertEqual(saved[-1]["lines"][0]["text"], "50")                 # 오래된 50건은 삭제
        self.assertEqual(len(self.store.alerts(limit=30)), 30)


class CliOutputTests(unittest.TestCase):
    def test_new_alert_summary(self):
        import watch
        alert = {"site": {"name": "예시"}, "level": "bad",
                 "lines": [{"impact": "bad", "text": "x-frame-options 헤더가 사라짐"}, {"impact": "bad", "text": "-"}]}
        out = io.StringIO()
        with redirect_stdout(out):
            watch.print_alerts([alert])
            watch.print_alerts([])
        text = out.getvalue()
        self.assertIn("새 알림 1건", text)
        self.assertIn("[위험] 예시 — x-frame-options 헤더가 사라짐 외 1건", text)
        self.assertIn("새 알림: 없음", text)


class AlertAPITests(unittest.TestCase):
    """오프라인 모드 데이터로 알림 API 확인."""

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

    def test_alerts_list(self):
        data = self.client.get("/api/alerts").get_json()
        self.assertEqual(list(data), ["alerts"])
        self.assertGreater(len(data["alerts"]), 0)
        times = [a["time"] for a in data["alerts"]]
        self.assertEqual(times, sorted(times, reverse=True))  # 최신 순

    def test_schedule_off_by_default(self):
        self.assertEqual(self.client.get("/api/sites").get_json()["schedule"], {"enabled": False})

    def test_no_external_sending(self):
        # 메일·메신저 발송 기능 없음 (이전 설계의 시험 발송 API 도 없음)
        self.assertEqual(self.client.post("/api/notify/test", json={}).status_code, 404)


class DashboardPageTests(unittest.TestCase):
    """대시보드 스크립트: 외부에서 온 값은 글자로만 넣고, 화면을 막는 alert() 창은 쓰지 않음."""

    def test_script_safety(self):
        html = (ROOT / "static" / "dashboard.html").read_text(encoding="utf-8")
        script = html[html.index("<script>"):]
        self.assertNotIn("innerHTML", script)
        self.assertIsNone(re.search(r"\balert\s*\(", script))


if __name__ == "__main__":
    unittest.main()
