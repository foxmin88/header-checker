"""보안 헤더·인증서 변화 감시 서버.

실행:  python app.py               → http://127.0.0.1:5050  (감시 대시보드)
       python app.py --every 1h   → + 1시간마다 자동 검사 (최소 1m)
       python app.py --demo        → 오프라인 시연 모드 (demo/ 의 저장된 기록 사용, 인터넷 불필요)
알림:  검사할 때마다 알릴 일(변화, 인증서 만료 단계, 검사 실패·복구)을 기록 → 대시보드가 새 알림 상자로 표시

화면:  /         감시 대시보드 (여러 사이트, 지난번 대비 변화, 인증서 남은 일수)
       /single   URL 하나 즉시 검사 (기존 화면)
API :  GET  /check?url=https://example.com    URL 하나 검사 (기존 API, 저장하지 않음)
       GET  /api/sites                        대시보드 데이터
       GET  /api/sites/<id>                   사이트 상세 + 변화 기록
       POST /api/sites  {"url", "name"}       사이트 등록
       DELETE /api/sites/<id>                 사이트 삭제
       POST /api/scan                         전체 검사 후 기록 저장, 알림 판단
       POST /api/sites/<id>/scan              한 사이트만 검사
       GET  /api/export.json                  전체 요약 내보내기 (JSON 파일)
       GET  /api/export.csv                   전체 요약 내보내기 (CSV 파일, 엑셀용)
       GET  /api/sites/<id>/export.json       사이트 전체 검사 기록 내보내기 (JSON 파일)
       GET  /api/alerts                       최근 알림 기록
"""
import os
import sys
import time
from collections import defaultdict, deque

import json

import requests
from flask import Flask, Response, jsonify, request, send_from_directory

from checker import analyze
from checker.export import export_all, export_csv, export_site, filename
from checker.monitor import dashboard, scan_round, site_detail
from checker.schedule import Scheduler, parse_interval
from checker.ssrf import UnsafeURL
from checker.store import Store

app = Flask(__name__, static_folder="static", static_url_path="/static")
DEMO = "--demo" in sys.argv or os.environ.get("HC_DEMO") == "1"
store = Store(demo=DEMO)
scheduler = None  # 자동 검사 (python app.py --every 1h 로 켠 경우)


def _every_arg() -> str | None:
    """--every 1h 또는 --every=1h 의 값."""
    for i, a in enumerate(sys.argv):
        if a == "--every" and i + 1 < len(sys.argv):
            return sys.argv[i + 1]
        if a.startswith("--every="):
            return a.split("=", 1)[1]
    return None

# --- 아주 단순한 IP별 요청 제한 (분당 10회, 메모리 기반) ---
RATE_LIMIT = 10
WINDOW_SECONDS = 60
_hits = defaultdict(deque)


def too_many_requests(ip: str) -> bool:
    now = time.time()
    q = _hits[ip]
    while q and now - q[0] > WINDOW_SECONDS:
        q.popleft()
    if len(q) >= RATE_LIMIT:
        return True
    q.append(now)
    return False


def demo_block():
    return jsonify(error="오프라인 시연 모드에서는 새로 검사하거나 목록을 바꿀 수 없습니다. 저장된 기록만 보여줍니다."), 403


def json_only():
    """다른 사이트의 폼 전송으로 POST/DELETE 가 실행되지 않도록 JSON 요청만 받는다."""
    if request.method in ("POST", "DELETE") and not request.is_json:
        return jsonify(error="Content-Type: application/json 요청만 받습니다."), 415
    return None


# ---------------- 화면 ----------------
@app.get("/")
def index():
    return send_from_directory("static", "dashboard.html")


@app.get("/single")
def single():
    return send_from_directory("static", "index.html")


# ---------------- 기존 API: URL 하나 검사 ----------------
@app.get("/check")
def check():
    if DEMO:
        return demo_block()
    if too_many_requests(request.remote_addr or "unknown"):
        return jsonify(error="요청이 너무 많습니다. 잠시 후 다시 시도하세요."), 429

    url = (request.args.get("url") or "").strip()
    if not url:
        return jsonify(error="url 파라미터가 필요합니다. 예: /check?url=https://example.com"), 400
    if "://" not in url:
        url = "https://" + url

    try:
        return jsonify(analyze(url))
    except UnsafeURL as e:
        return jsonify(error=str(e)), 400
    except requests.exceptions.SSLError:
        return jsonify(error="TLS 인증서 오류로 연결할 수 없습니다."), 502
    except requests.exceptions.RequestException:
        return jsonify(error="사이트에 연결할 수 없습니다."), 502


# ---------------- 감시 API ----------------
@app.get("/api/sites")
def api_sites():
    schedule = scheduler.status() if scheduler else {"enabled": False}
    return jsonify(demo=DEMO, sites=dashboard(store), schedule=schedule)


@app.get("/api/alerts")
def api_alerts():
    return jsonify(alerts=store.alerts(limit=30))


@app.get("/api/sites/<sid>")
def api_site(sid):
    try:
        d = site_detail(store, sid)
    except ValueError:
        d = None
    if not d:
        return jsonify(error="사이트를 찾을 수 없습니다."), 404
    return jsonify(d)


@app.post("/api/sites")
def api_add_site():
    if (err := json_only()):
        return err
    if DEMO:
        return demo_block()
    body = request.get_json(silent=True) or {}
    url = (body.get("url") or "").strip()
    if not url:
        return jsonify(error="url이 필요합니다."), 400
    try:
        site = store.add_site(url, (body.get("name") or "").strip() or None)
    except ValueError as e:
        return jsonify(error=str(e)), 400
    return jsonify(site), 201


@app.delete("/api/sites/<sid>")
def api_remove_site(sid):
    if (err := json_only()):
        return err
    if DEMO:
        return demo_block()
    try:
        ok = store.remove_site(sid)
    except ValueError:
        ok = False
    return (jsonify(ok=True), 200) if ok else (jsonify(error="사이트를 찾을 수 없습니다."), 404)


def _scan(sites):
    """검사 + 알림 판단 (자동 검사와 같은 경로)."""
    out = scan_round(store, sites)
    results = [{"id": r["site"]["id"], "name": r["site"]["name"], "ok": r["ok"],
                "error": r.get("error"), "changes": len(r.get("changes", []))} for r in out["results"]]
    return {"results": results, "alerts": len(out["alerts"])}


@app.post("/api/scan")
def api_scan_all():
    if (err := json_only()):
        return err
    if DEMO:
        return demo_block()
    if too_many_requests(request.remote_addr or "unknown"):
        return jsonify(error="요청이 너무 많습니다. 잠시 후 다시 시도하세요."), 429
    return jsonify(_scan(None))


@app.post("/api/sites/<sid>/scan")
def api_scan_one(sid):
    if (err := json_only()):
        return err
    if DEMO:
        return demo_block()
    if too_many_requests(request.remote_addr or "unknown"):
        return jsonify(error="요청이 너무 많습니다. 잠시 후 다시 시도하세요."), 429
    site = next((s for s in store.load_sites() if s["id"] == sid), None)
    if not site:
        return jsonify(error="사이트를 찾을 수 없습니다."), 404
    return jsonify(_scan([site]))


# ---------------- 내보내기 (오프라인 모드에서도 동작) ----------------
def _download(body: str, mimetype: str, name: str) -> Response:
    return Response(body, mimetype=mimetype,
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


def _json_text(data) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2)


@app.get("/api/export.json")
def api_export_json():
    return _download(_json_text(export_all(store)), "application/json", filename("json"))


@app.get("/api/export.csv")
def api_export_csv():
    return _download(export_csv(store), "text/csv", filename("csv"))


@app.get("/api/sites/<sid>/export.json")
def api_export_site(sid):
    try:
        data = export_site(store, sid)
    except ValueError:
        data = None
    if not data:
        return jsonify(error="사이트를 찾을 수 없습니다."), 404
    return _download(_json_text(data), "application/json", filename("json", sid))


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5050"))
    try:
        every = parse_interval(_every_arg())
    except ValueError as e:
        sys.exit(f"오류: {e}")
    print(f" * {'오프라인 시연 모드 (demo/ 데이터)' if DEMO else '감시 모드'}  →  http://127.0.0.1:{port}")
    if every and DEMO:
        print(" * 오프라인 시연 모드에서는 자동 검사를 하지 않습니다.")
    elif every:
        scheduler = Scheduler(lambda: scan_round(store), every).start()
        print(f" * 자동 검사: {scheduler.status()['every_label']}마다 (시작하자마자 한 번 실행)")
    app.run(host="127.0.0.1", port=port)
