"""자동 예약 검사: 정해진 주기마다 작업(전체 검사)을 실행한다.

  시작하면 바로 한 번 실행, 그 뒤 '이전 실행이 끝난 시점 + 주기'마다 실행 → 실행이 겹치지 않음
  작업 중 오류가 나도 멈추지 않고 다음 주기에 다시 실행
"""
import re
import sys
import threading
from datetime import datetime, timedelta, timezone

MIN_SECONDS = 60  # 너무 잦은 검사로 대상 사이트에 부담을 주지 않도록 최소 1분
_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def parse_interval(text) -> int | None:
    """'30m', '1h', '1d', '90s', '600'(초) → 초. 비어 있거나 'off' 면 None. 잘못된 값이면 ValueError."""
    if text is None:
        return None
    text = str(text).strip().lower()
    if text in ("", "0", "off", "none"):
        return None
    m = re.fullmatch(r"(\d+)\s*([smhd]?)", text)
    if not m:
        raise ValueError(f"주기 형식이 올바르지 않습니다: {text} (예: 30m, 1h, 1d)")
    seconds = int(m.group(1)) * _UNITS[m.group(2) or "s"]
    if seconds < MIN_SECONDS:
        raise ValueError(f"주기는 {MIN_SECONDS}초 이상이어야 합니다: {text}")
    return seconds


def describe(seconds: int) -> str:
    """3600 → '1시간', 1800 → '30분', 90 → '90초'."""
    for unit, label in ((86400, "일"), (3600, "시간"), (60, "분")):
        if seconds and seconds % unit == 0:
            return f"{seconds // unit}{label}"
    return f"{seconds}초"


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


class Scheduler:
    """job() 을 백그라운드 스레드에서 주기적으로 실행한다."""

    def __init__(self, job, every_seconds: float):
        self.job = job
        self.every = every_seconds
        self._stop = threading.Event()
        self._thread = None
        self.running = False
        self.runs = 0
        self.last_run = None     # 마지막 실행 시작 시각
        self.next_run = None     # 다음 실행 예정 시각
        self.last_error = None

    def start(self):
        self.next_run = _now()
        self._thread = threading.Thread(target=self._loop, name="auto-scan", daemon=True)
        self._thread.start()
        return self

    def stop(self, timeout: float | None = 5):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout)

    def _loop(self):
        while not self._stop.is_set():
            self.running, self.last_run = True, _now()
            try:
                self.job()
                self.last_error = None
            except Exception as e:  # noqa: BLE001  한 번 실패해도 다음 주기에 다시 실행
                self.last_error = f"{e.__class__.__name__}: {e}"
                print(f" * 자동 검사 오류: {self.last_error}", file=sys.stderr, flush=True)
            finally:
                self.running = False
                self.runs += 1
            self.next_run = _now() + timedelta(seconds=self.every)
            self._stop.wait(self.every)

    def status(self) -> dict:
        iso = lambda d: d.isoformat() if d else None  # noqa: E731
        return {
            "enabled": True, "every_seconds": self.every, "every_label": describe(int(self.every)),
            "running": self.running, "runs": self.runs, "last_run": iso(self.last_run),
            "next_run": iso(self.next_run), "last_error": self.last_error,
        }
