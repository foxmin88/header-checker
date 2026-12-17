"""여러 사이트의 헤더·인증서 변화 감시 (터미널).

  python watch.py list                 등록된 사이트와 최신 상태
  python watch.py add <url> [이름]      사이트 등록
  python watch.py remove <id>          사이트 삭제
  python watch.py scan                 전체 검사 → 기록 저장 → 지난번과 달라진 점·새 알림 출력
  python watch.py run --every 1h       자동 검사: 주기마다 scan 반복, 새 알림이 있으면 터미널 벨 (중지: Ctrl+C, 최소 1m)
  python watch.py show <id>            사이트 상세 (항목별 상태, 변화 기록)
  python watch.py alerts [-n 20]       최근 알림 기록
  python watch.py export [id] [--csv] [-o 파일]
                                       결과 내보내기: id 없으면 전체 요약 JSON, id 있으면 그 사이트 전체 기록 JSON,
                                       --csv 면 전체 요약 CSV. -o 가 없으면 화면(표준 출력)에 출력

  --demo  를 붙이면 demo/ 폴더의 시연 데이터를 사용 (인터넷 불필요, scan·run 불가)
"""
import sys
import time
from datetime import datetime, timedelta

import json

from checker import notify
from checker.export import export_all, export_csv, export_site
from checker.monitor import dashboard, scan_round, site_detail
from checker.schedule import describe, parse_interval
from checker.store import Store
from checker.tls import cert_status

IMPACT = {"bad": "[-]", "good": "[+]", "neutral": "[~]"}
STATE = {"pass": "있음", "warn": "권장", "fail": "없음", "info": "참고"}


def print_changes(changes, indent="    "):
    if not changes:
        print(f"{indent}변화 없음")
    for c in changes:
        print(f"{indent}{IMPACT[c['impact']]} {c['message']}")


def cmd_list(store):
    rows = dashboard(store)
    if not rows:
        print("등록된 사이트가 없습니다.  python watch.py add <url>")
        return
    for r in rows:
        lt = r["latest"]
        if not lt:
            print(f"- {r['name']} ({r['id']})  아직 검사 기록 없음")
            continue
        core = " ".join(f"{c['id']}:{STATE[c['status']]}" for c in lt["core"])
        print(f"- {r['name']} ({r['id']})")
        print(f"    {lt['verdict']} | {core} | CSP:{lt['csp_label']} | 인증서 {r['cert_status']['label']}")
        print(f"    마지막 검사 {lt['checked_at']}  (기록 {r['records']}개)")
        print_changes(r["changes"], "      ")


def print_alerts(alerts):
    if not alerts:
        print("\n새 알림: 없음")
        return
    print(f"\n새 알림 {len(alerts)}건 (전체 내용: python watch.py alerts)")
    for a in alerts:
        more = f" 외 {len(a['lines']) - 1}건" if len(a["lines"]) > 1 else ""
        print(f"  [{notify.LEVEL_LABEL[a['level']]}] {a['site']['name']} — {a['lines'][0]['text']}{more}")


def cmd_scan(store):
    """전체 검사. 새 알림 수 반환 (등록된 사이트가 없으면 None)."""
    sites = store.load_sites()
    if not sites:
        print("등록된 사이트가 없습니다.  python watch.py add <url>")
        return None
    print(f"{len(sites)}개 사이트 검사 중...\n")
    out = scan_round(store)
    for res in out["results"]:
        s = res["site"]
        if not res["ok"]:
            print(f"✗ {s['name']}: {res['error']}")
            continue
        rec = res["record"]
        print(f"✓ {s['name']}  {rec['verdict']} | CSP:{rec['csp_label']} | 인증서 {cert_status(rec['cert'])['label']}")
        if res["first"]:
            print("    첫 검사 (비교할 이전 기록 없음)")
        else:
            print_changes(res["changes"])
    print_alerts(out["alerts"])
    return len(out["alerts"])


def cmd_run(store, rest):
    """주기마다 scan 반복. 이전 검사가 끝난 시점부터 주기를 센다."""
    value = None
    for i, a in enumerate(rest):
        if a == "--every" and i + 1 < len(rest):
            value = rest[i + 1]
        elif a.startswith("--every="):
            value = a.split("=", 1)[1]
    try:
        every = parse_interval(value)
    except ValueError as e:
        print(e)
        sys.exit(1)
    if not every:
        print("주기를 지정하세요. 예: python watch.py run --every 1h  (단위 s, m, h, d / 최소 1m)")
        sys.exit(1)
    print(f"자동 검사: {describe(every)}마다 · 새 알림이 있으면 터미널 벨 · 중지: Ctrl+C")
    try:
        while True:
            print(f"\n===== {datetime.now():%Y-%m-%d %H:%M:%S} =====")
            new = cmd_scan(store)
            if new is None:
                print("(사이트를 등록하면 다음 주기부터 검사합니다)")
            elif new:
                print("\a", end="", flush=True)  # 터미널 벨 (소리 또는 깜빡임): 새 알림이 있을 때만
            print(f"\n다음 검사: {datetime.now() + timedelta(seconds=every):%H:%M:%S}")
            time.sleep(every)
    except KeyboardInterrupt:
        print("\n자동 검사를 중지했습니다.")


def cmd_alerts(store, rest):
    limit = 20
    if "-n" in rest and rest.index("-n") + 1 < len(rest):
        try:
            limit = max(1, int(rest[rest.index("-n") + 1]))
        except ValueError:
            print("-n 뒤에는 숫자가 필요합니다. 예: python watch.py alerts -n 50")
            sys.exit(1)
    items = store.alerts(limit=limit)
    if not items:
        print("알림 기록이 없습니다.")
        return
    for a in items:
        print(f"{a['time']}  [{notify.LEVEL_LABEL[a['level']]}] {a['site']['name']} ({a['site']['id']})")
        for line in a["lines"]:
            print(f"    {notify.MARK.get(line['impact'], '[~]')} {line['text']}")


def cmd_show(store, sid):
    d = site_detail(store, sid)
    if not d:
        print(f"사이트를 찾을 수 없습니다: {sid}")
        sys.exit(1)
    lt = d["latest"]
    print(f"\n{d['site']['name']}  {d['site']['url']}")
    if not lt:
        print("아직 검사 기록이 없습니다.")
        return
    print(f"{lt['verdict']} | 인증서 {d['cert_status']['label']}"
          + (f" ({lt['cert'].get('issuer')})" if lt.get("cert") and lt["cert"].get("issuer") else ""))
    print()
    for c in lt["checks"]:
        print(f"  [{c.get('tier_label', c['tier']):5}] {STATE[c['status']]:2}  {c['name']}")
        print(f"            {c['message']}")
    print("\n변화 기록 (최신 순)")
    for t in d["timeline"]:
        print(f"  {t['checked_at']}  {t['verdict']}")
        if t["first"]:
            print("      첫 검사")
        else:
            print_changes(t["changes"], "      ")
    print()


def cmd_export(store, rest):
    out_path = None
    if "-o" in rest:
        i = rest.index("-o")
        if i + 1 >= len(rest):
            print("-o 뒤에 저장할 파일 이름이 필요합니다.")
            sys.exit(1)
        out_path = rest[i + 1]
        rest = rest[:i] + rest[i + 2:]
    as_csv = "--csv" in rest
    rest = [a for a in rest if a != "--csv"]

    if as_csv:
        text = export_csv(store)
    elif rest:
        data = export_site(store, rest[0])
        if not data:
            print(f"사이트를 찾을 수 없습니다: {rest[0]}")
            sys.exit(1)
        text = json.dumps(data, ensure_ascii=False, indent=2)
    else:
        text = json.dumps(export_all(store), ensure_ascii=False, indent=2)

    if out_path:
        with open(out_path, "w", encoding="utf-8", newline="") as f:
            f.write(text)
        print(f"저장했습니다: {out_path}")
    else:
        sys.stdout.write(text.lstrip("\ufeff") + "\n")


def main():
    args = [a for a in sys.argv[1:] if a != "--demo"]
    demo = "--demo" in sys.argv
    store = Store(demo=demo)
    if not args:
        print(__doc__)
        return
    cmd, rest = args[0], args[1:]
    if cmd == "list":
        cmd_list(store)
    elif cmd in ("scan", "run"):
        if demo:
            print("시연 모드에서는 새로 검사하지 않습니다. 저장된 기록을 보려면 list / show / alerts 를 쓰세요.")
            sys.exit(1)
        if cmd == "scan":
            cmd_scan(store)
        else:
            cmd_run(store, rest)
    elif cmd == "alerts":
        cmd_alerts(store, rest)
    elif cmd == "add" and rest:
        try:
            s = store.add_site(rest[0], " ".join(rest[1:]) or None)
        except ValueError as e:
            print(e)
            sys.exit(1)
        print(f"등록했습니다: {s['name']} ({s['id']})")
    elif cmd == "remove" and rest:
        print("삭제했습니다." if store.remove_site(rest[0]) else "해당 ID가 없습니다.")
    elif cmd == "export":
        cmd_export(store, rest)
    elif cmd == "show" and rest:
        cmd_show(store, rest[0])
    else:
        print(__doc__)
        sys.exit(1)


if __name__ == "__main__":
    main()
