"""등록된 사이트를 검사해 기록하고, 화면에 보여줄 요약(최신 상태 + 지난번 대비 변화)을 만든다."""
import requests

from . import notify
from .analyzer import analyze
from .diff import diff_records
from .ssrf import UnsafeURL
from .store import Store
from .tls import cert_status

# 기록 하나에 저장하는 필드 (analyze 결과 중 화면·비교에 필요한 것만)
RECORD_FIELDS = (
    "checked_at", "url", "final_url", "status_code", "verdict", "level",
    "core_passed", "core_total", "csp_status", "csp_label", "score", "max_score",
    "percent", "checks", "headers", "cookies", "cert",
)


def scan_site(store: Store, site: dict) -> dict:
    """사이트 하나를 검사해 기록하고 {site, ok, changes | error} 를 반환한다."""
    try:
        report = analyze(site["url"])
    except UnsafeURL as e:
        return {"site": site, "ok": False, "error": f"검사할 수 없는 URL: {e}"}
    except requests.exceptions.SSLError:
        return {"site": site, "ok": False, "error": "TLS 인증서 오류로 연결할 수 없습니다."}
    except requests.exceptions.RequestException as e:
        return {"site": site, "ok": False, "error": f"연결 실패 ({e.__class__.__name__})"}

    record = {k: report.get(k) for k in RECORD_FIELDS}
    history = store.history(site["id"])
    changes = diff_records(history[-1] if history else None, record)
    store.append(site["id"], record)
    return {"site": site, "ok": True, "first": not history, "changes": changes, "record": record}


def scan_round(store: Store, sites: list | None = None) -> dict:
    """사이트들을 검사·저장하고 알릴 일을 골라 기록한다. 수동 검사와 자동 검사 모두 이 함수를 쓴다.

    (수동 검사에서 찾은 변화도 기록해야 한다: 다음 검사는 이번 기록과 비교하므로 같은 변화를 다시 찾지 않음)
    반환: {"results": [scan_site 결과], "alerts": [새 알림]}
    """
    with store.lock():
        full = sites is None
        sites = store.load_sites() if full else sites
        results = [scan_site(store, s) for s in sites]
        state = store.alert_state()
        if full:  # 전체 검사 때 목록에서 삭제된 사이트의 알림 상태 정리
            ids = {s["id"] for s in sites}
            state = {k: v for k, v in state.items() if k in ids}
        new_alerts = []
        for site, res in zip(sites, results):
            alert, state[site["id"]] = notify.evaluate(site, res, state.get(site["id"]))
            if alert:
                new_alerts.append(alert)
        store.append_alerts(new_alerts)
        store.save_alert_state(state)
    return {"results": results, "alerts": new_alerts}


def scan_all(store: Store) -> list:
    return scan_round(store)["results"]


def site_summary(store: Store, site: dict) -> dict:
    """대시보드 한 줄: 최신 기록 요약 + 직전 기록 대비 변화."""
    history = store.history(site["id"])
    latest = history[-1] if history else None
    prev = history[-2] if len(history) > 1 else None
    out = {"id": site["id"], "name": site["name"], "url": site["url"],
           "records": len(history), "latest": None, "changes": [], "cert_status": cert_status(None)}
    if latest:
        out["latest"] = {k: latest.get(k) for k in (
            "checked_at", "final_url", "status_code", "verdict", "level",
            "core_passed", "core_total", "csp_status", "csp_label")}
        out["latest"]["core"] = [
            {"id": c["id"], "name": c["name"], "status": c["status"], "status_label": c.get("status_label")}
            for c in latest.get("checks", []) if c["tier"] == "core"]
        out["changes"] = diff_records(prev, latest)
        out["prev_checked_at"] = prev["checked_at"] if prev else None
        # 남은 일수는 '지금' 기준으로 다시 계산한다
        out["cert_status"] = cert_status(latest.get("cert"))
    return out


def dashboard(store: Store) -> list:
    return [site_summary(store, s) for s in store.load_sites()]


def site_detail(store: Store, sid: str) -> dict | None:
    site = next((s for s in store.load_sites() if s["id"] == sid), None)
    if not site:
        return None
    history = store.history(sid)
    timeline = []
    for i, rec in enumerate(history):
        prev = history[i - 1] if i > 0 else None
        timeline.append({"checked_at": rec["checked_at"], "verdict": rec.get("verdict"),
                         "level": rec.get("level"), "changes": diff_records(prev, rec),
                         "first": prev is None})
    latest = history[-1] if history else None
    return {"site": site, "latest": latest,
            "cert_status": cert_status(latest.get("cert")) if latest else cert_status(None),
            "timeline": list(reversed(timeline))}
