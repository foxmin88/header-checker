"""브라우저 내장 HSTS 목록(preload) 조회.

preload 목록에 있는 도메인은 HSTS 헤더를 보내지 않아도 브라우저가 처음부터 HTTPS로만 접속한다.
목록은 checker/data/hsts_preload.txt.gz (scripts/update_hsts_preload.py 로 갱신)에서 읽는다.
"""
import gzip
from functools import lru_cache
from pathlib import Path

DATA = Path(__file__).resolve().parent / "data" / "hsts_preload.txt.gz"


@lru_cache(maxsize=1)
def _load() -> tuple[dict, str]:
    entries, info = {}, ""
    if not DATA.exists():
        return entries, "preload 목록 파일 없음"
    with gzip.open(DATA, "rt", encoding="utf-8") as f:
        for line in f:
            if line.startswith("#"):
                info = line[1:].strip()
                continue
            name, _, sub = line.rstrip("\n").partition("\t")
            if name:
                entries[name] = sub == "1"
    return entries, info


def lookup(host: str | None) -> dict | None:
    """host 자신 또는 서브도메인 포함으로 등록된 상위 도메인이 있으면 {"domain", "include_subdomains"}."""
    if not host:
        return None
    entries, _ = _load()
    host = host.lower().rstrip(".")
    labels = host.split(".")
    for i in range(len(labels)):
        candidate = ".".join(labels[i:])
        if candidate in entries and (i == 0 or entries[candidate]):
            return {"domain": candidate, "include_subdomains": entries[candidate]}
    return None


def list_info() -> str:
    return _load()[1]
