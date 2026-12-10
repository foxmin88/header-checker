"""검사 결과 내보내기: 전체 요약 JSON, 사이트별 기록 JSON, 요약 CSV."""
import csv
import io
from datetime import datetime, timezone

from .monitor import dashboard
from .store import Store
from .tls import cert_status

CORE_IDS = ("hsts", "nosniff", "frame")
STATE = {"pass": "있음", "warn": "개선 권장", "fail": "없음", "info": "참고"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def export_all(store: Store) -> dict:
    """모든 사이트의 최신 상태와 직전 대비 변화."""
    return {"exported_at": _now(), "demo": store.demo, "sites": dashboard(store)}


def export_site(store: Store, sid: str) -> dict | None:
    """사이트 하나의 전체 검사 기록 (저장된 원본 그대로)."""
    site = next((s for s in store.load_sites() if s["id"] == sid), None)
    if not site:
        return None
    history = store.history(sid)
    latest = history[-1] if history else None
    return {
        "exported_at": _now(),
        "demo": store.demo,
        "site": site,
        "cert_status": cert_status(latest.get("cert")) if latest else cert_status(None),
        "records": history,
    }


def _safe_cell(value) -> str:
    """엑셀에서 수식으로 실행되지 않도록 =,+,-,@ 로 시작하는 값 앞에 ' 를 붙인다 (CSV 인젝션 방지)."""
    if isinstance(value, (int, float)):  # 숫자(예: 만료 지난 -3일)는 그대로
        return str(value)
    text = "" if value is None else str(value)
    if text and text[0] in "=+-@\t\r":
        return "'" + text
    return text


CSV_COLUMNS = [
    "사이트", "URL", "마지막 검사(UTC)", "판정", "HSTS", "nosniff", "프레임 삽입 차단", "CSP",
    "인증서 남은 일수", "인증서 만료일", "인증서 상태", "기록 수", "직전 대비 변화 수", "나빠진 변화 수", "변화 내용",
]


def export_csv(store: Store) -> str:
    """사이트별 요약 한 줄씩. 엑셀에서 한글이 깨지지 않도록 UTF-8 BOM 을 붙인다."""
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(CSV_COLUMNS)
    for row in dashboard(store):
        lt = row["latest"] or {}
        core = {c["id"]: STATE.get(c["status"], c["status"]) for c in lt.get("core", [])}
        cs = row["cert_status"]
        not_after = None
        if lt:
            rec = store.history(row["id"])[-1]
            not_after = ((rec.get("cert") or {}).get("not_after") or "")[:10] or None
        changes = row["changes"]
        w.writerow([_safe_cell(v) for v in (
            row["name"], row["url"], lt.get("checked_at"), lt.get("verdict"),
            core.get("hsts"), core.get("nosniff"), core.get("frame"), lt.get("csp_label"),
            cs.get("days_left"), not_after, cs.get("label"), row["records"],
            len(changes), sum(c["impact"] == "bad" for c in changes),
            " / ".join(c["message"] for c in changes),
        )])
    return "﻿" + buf.getvalue()


def filename(kind: str, sid: str | None = None) -> str:
    stamp = datetime.now().strftime("%Y%m%d-%H%M")
    return f"header-checker-{sid + '-' if sid else ''}{stamp}.{kind}"
