"""알림 판단: 검사 결과에서 알릴 일만 골라 알림 기록을 만든다.
기록은 data/alerts.json 에 쌓이고, 웹 화면(새 알림 상자, 최근 알림 목록)과 CLI 가 표시한다. 메일·메신저 발송은 없음.

알릴 일 (사이트별, 검사 한 번마다 판단)
  변화       직전 검사 대비 달라진 점 (diff.py 결과 전부) — 같은 변화는 다음 검사와 비교되지 않으므로 한 번만 알림
  인증서     만료 30·14·7·3·1일 전 단계에 처음 들어설 때, 만료됐을 때, 검증 오류가 처음 생겼을 때 — 단계마다 한 번
  연결 실패  실패가 처음 생겼을 때 한 번, 다시 연결되면 '복구' 한 번

단계와 실패 여부는 data/alert_state.json 에 사이트별로 저장해 같은 알림을 반복하지 않는다.
"""
from datetime import datetime, timezone

from .tls import cert_status

CERT_STEPS = (30, 14, 7, 3, 1)   # 인증서 만료 알림 단계 (남은 일수)
MARK = {"bad": "[-]", "warn": "[!]", "good": "[+]", "neutral": "[~]"}
LEVEL_LABEL = {"bad": "위험", "warn": "주의", "info": "정보"}


# ---------------- 알릴 일 고르기 ----------------
def cert_key(status: dict) -> str | None:
    """인증서 상태를 알림 단계로: 31일 이상·HTTPS 아님 → None, 15~30일 → 'soon-30', … 0~1일 → 'soon-1'."""
    state = status.get("state")
    if state in ("expired", "error"):
        return state
    if state == "soon":
        days = status["days_left"]
        return f"soon-{min(s for s in CERT_STEPS if days <= s)}"
    return None


def evaluate(site: dict, result: dict, state: dict | None, now: datetime | None = None):
    """사이트 하나의 검사 결과로 알림을 만든다. (알림 또는 None, 새 상태) 반환.

    result: monitor.scan_site 결과 ({"ok", "error"} 또는 {"ok", "record", "changes"})
    state : 이 사이트의 지난 알림 상태 {"failing": bool, "cert": 단계}
    """
    now = now or datetime.now(timezone.utc)
    st = dict(state or {})
    lines = []

    if not result.get("ok"):
        if not st.get("failing"):
            lines.append(("bad", f"검사 실패: {result.get('error') or '연결할 수 없음'}"))
        st["failing"] = True
    else:
        if st.get("failing"):
            lines.append(("good", "다시 검사됨 (연결 복구)"))
        st["failing"] = False
        for c in result.get("changes") or []:
            lines.append((c["impact"], c["message"]))
        cs = cert_status((result.get("record") or {}).get("cert"), now)
        key = cert_key(cs)
        if key and key != st.get("cert"):
            text = cs["label"] if key == "error" else f"인증서 {cs['label']}"
            if all(t != text for _, t in lines):  # diff 가 이미 같은 문장(검증 실패)을 냈으면 생략
                lines.append(("warn" if key.startswith("soon") else "bad", text))
        st["cert"] = key

    if not lines:
        return None, st
    impacts = {i for i, _ in lines}
    level = "bad" if "bad" in impacts else "warn" if "warn" in impacts else "info"
    alert = {
        "time": now.isoformat(timespec="seconds"),
        "site": {"id": site["id"], "name": site["name"], "url": site["url"]},
        "level": level,
        "lines": [{"impact": i, "text": t} for i, t in lines],
    }
    return alert, st
