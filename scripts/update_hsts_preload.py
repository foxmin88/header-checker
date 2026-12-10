"""크롬 HSTS preload 목록을 받아 checker/data/hsts_preload.txt.gz 로 저장한다.

  python scripts/update_hsts_preload.py              크로미움 저장소에서 최신 목록 다운로드 (인터넷 필요)
  python scripts/update_hsts_preload.py <파일경로>    이미 받아 둔 transport_security_state_static.json 사용

저장 형식: 한 줄에 "도메인<TAB>서브도메인포함(1/0)". HTTPS 강제(mode=force-https) 항목만 남긴다.
검사할 때는 이 파일만 읽으므로 인터넷이 없어도 동작한다.
"""
import gzip
import json
import sys
import urllib.request
from datetime import date
from pathlib import Path

SOURCE = ("https://raw.githubusercontent.com/chromium/chromium/main/"
          "net/http/transport_security_state_static.json")
OUT = Path(__file__).resolve().parent.parent / "checker" / "data" / "hsts_preload.txt.gz"


def main():
    if len(sys.argv) > 1:
        raw = Path(sys.argv[1]).read_text(encoding="utf-8")
    else:
        with urllib.request.urlopen(SOURCE, timeout=60) as r:  # noqa: S310 (고정된 공식 주소)
            raw = r.read().decode("utf-8")

    # 원본은 // 주석이 섞인 JSON 이라 주석 줄을 지우고 읽는다
    body = "\n".join(line for line in raw.splitlines() if not line.lstrip().startswith("//"))
    entries = json.loads(body)["entries"]

    lines = []
    for e in entries:
        if e.get("mode") != "force-https":
            continue
        lines.append(f"{e['name'].lower()}\t{1 if e.get('include_subdomains') else 0}")

    OUT.parent.mkdir(parents=True, exist_ok=True)
    header = f"# chromium HSTS preload (force-https), {date.today()} 기준, {len(lines)}개\n"
    with gzip.open(OUT, "wt", encoding="utf-8") as f:
        f.write(header + "\n".join(lines) + "\n")
    print(f"{len(lines)}개 저장 → {OUT} ({OUT.stat().st_size // 1024} KB)")


if __name__ == "__main__":
    main()
