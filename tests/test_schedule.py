"""자동 예약 검사: 주기 해석, 반복 실행, 오류가 나도 계속 실행, 중지."""
import io
import threading
import time
import unittest
from contextlib import redirect_stdout
from unittest import mock

from checker.schedule import Scheduler, describe, parse_interval


class IntervalTests(unittest.TestCase):
    def test_parse(self):
        cases = {"1m": 60, "30m": 1800, "1h": 3600, "2d": 172800, "90s": 90, "600": 600, " 1H ": 3600}
        for text, seconds in cases.items():
            self.assertEqual(parse_interval(text), seconds, text)

    def test_off(self):
        for text in (None, "", "0", "off"):
            self.assertIsNone(parse_interval(text))

    def test_invalid_or_too_short(self):
        for text in ("10s", "59", "1w", "abc", "-5m", "1.5h"):
            with self.assertRaises(ValueError, msg=text):
                parse_interval(text)

    def test_describe(self):
        self.assertEqual([describe(s) for s in (60, 1800, 3600, 86400, 90)], ["1분", "30분", "1시간", "1일", "90초"])


def _wait_until(cond, timeout=3.0):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.01)
    return False


class SchedulerTests(unittest.TestCase):
    def test_runs_immediately_and_repeats(self):
        calls = []
        sch = Scheduler(lambda: calls.append(time.time()), 0.05).start()
        try:
            self.assertTrue(_wait_until(lambda: len(calls) >= 3))
        finally:
            sch.stop()
        st = sch.status()
        self.assertTrue(st["enabled"])
        self.assertGreaterEqual(st["runs"], 3)
        self.assertIsNotNone(st["last_run"])
        self.assertIsNotNone(st["next_run"])

    def test_error_does_not_stop_loop(self):
        calls = []

        def job():
            calls.append(1)
            if len(calls) == 1:
                raise RuntimeError("일시적 오류")

        sch = Scheduler(job, 0.05).start()
        try:
            self.assertTrue(_wait_until(lambda: len(calls) >= 3))
        finally:
            sch.stop()
        self.assertIsNone(sch.status()["last_error"])  # 이후 실행이 성공하면 오류 표시 해제

    def test_runs_do_not_overlap(self):
        active, overlaps, done = [0], [], threading.Event()

        def slow():
            active[0] += 1
            if active[0] > 1:
                overlaps.append(1)
            time.sleep(0.08)  # 주기(0.02초)보다 오래 걸리는 작업
            active[0] -= 1
            if len(overlaps) or sch.runs >= 2:
                done.set()

        sch = Scheduler(slow, 0.02).start()
        try:
            done.wait(3)
        finally:
            sch.stop()
        self.assertEqual(overlaps, [])

    def test_stop(self):
        sch = Scheduler(lambda: None, 60).start()
        self.assertTrue(_wait_until(lambda: sch.runs >= 1))
        started = time.time()
        sch.stop()
        self.assertLess(time.time() - started, 1)  # 60초를 기다리지 않고 바로 멈춤
        self.assertFalse(sch._thread.is_alive())


class WatchRunTests(unittest.TestCase):
    """CLI 반복 검사(watch.py run): 주기 지정, 새 알림이 있을 때만 터미널 벨."""

    def _run(self, args, new_alerts=0):
        import watch
        out = io.StringIO()
        stop_after_first = mock.Mock(sleep=mock.Mock(side_effect=KeyboardInterrupt))  # 첫 대기에서 Ctrl+C
        with mock.patch.object(watch, "cmd_scan", return_value=new_alerts) as scan, \
                mock.patch.object(watch, "time", stop_after_first), redirect_stdout(out):
            watch.cmd_run(None, args)
        return out.getvalue(), scan.call_count

    def test_interval_and_bell(self):
        text, calls = self._run(["--every", "30m"])
        self.assertIn("30분마다", text)
        self.assertEqual(calls, 1)
        self.assertNotIn("\a", text)  # 새 알림 없음 → 벨 없음
        text, _ = self._run(["--every=1h"], new_alerts=2)
        self.assertIn("1시간마다", text)
        self.assertIn("\a", text)     # 새 알림 → 터미널 벨
        self.assertIn("중지했습니다", text)

    def test_missing_or_bad_interval(self):
        for args in ([], ["--every", "10s"]):
            with self.assertRaises(SystemExit, msg=args):
                self._run(args)


if __name__ == "__main__":
    unittest.main()
