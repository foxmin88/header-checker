"""터미널에서 바로 점검:  python cli.py https://example.com"""
import json
import sys

import requests

from checker import analyze
from checker.ssrf import UnsafeURL

ICON = {"pass": "[있음]", "warn": "[권장]", "fail": "[없음]", "info": "[참고]"}


def main():
    if len(sys.argv) < 2:
        print("사용법: python cli.py <url> [--json]")
        sys.exit(1)

    url = sys.argv[1]
    if "://" not in url:
        url = "https://" + url

    try:
        report = analyze(url)
    except UnsafeURL as e:
        print(f"검사할 수 없는 URL: {e}")
        sys.exit(2)
    except requests.exceptions.SSLError:
        print("요청 실패: TLS 인증서 오류로 연결할 수 없습니다.")
        sys.exit(3)
    except requests.exceptions.Timeout:
        print("요청 실패: 응답 시간이 초과되었습니다.")
        sys.exit(3)
    except requests.exceptions.RequestException as e:
        print(f"요청 실패: 사이트에 연결할 수 없습니다. ({e.__class__.__name__})")
        sys.exit(3)

    if "--json" in sys.argv:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return

    print(f"\n{report['final_url']}  (HTTP {report['status_code']})")
    print(f"{report['verdict']}  |  핵심 {report['core_passed']}/{report['core_total']}  |  "
          f"CSP {report['csp_label']}  |  인증서 {report['cert_status']['label']}\n")
    for c in report["checks"]:
        print(f"{ICON[c['status']]} [{c['tier_label']}] {c['name']}")
        print(f"       {c['message']}")
        if c["status"] in ("fail", "warn") and c["fix"]:
            print(f"       → {c['fix']}")
    print()


if __name__ == "__main__":
    main()
