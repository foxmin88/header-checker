"""감시 대상 사이트 목록과 검사 기록을 JSON 파일로 저장/조회한다.

  sites.json                 감시할 사이트 목록 (직접 편집하거나 watch.py add 로 추가)
  data/history/<id>.json     사이트별 검사 기록 (오래된 것 → 최신 순)

오프라인 시연 모드에서는 demo/ 아래의 같은 구조를 읽는다.
"""
import json
import os
import re
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
MAX_RECORDS = 50  # 사이트별 보관 개수


class Store:
    def __init__(self, base: Path | str | None = None, demo: bool = False):
        if base is None:
            base = ROOT / "demo" if demo else ROOT
        self.base = Path(base)
        self.demo = demo
        self.sites_file = self.base / "sites.json"
        self.history_dir = self.base / "data" / "history"

    # ---------- 사이트 목록 ----------
    def load_sites(self) -> list[dict]:
        if not self.sites_file.exists():
            return []
        with open(self.sites_file, encoding="utf-8") as f:
            sites = json.load(f).get("sites", [])
        for s in sites:
            s.setdefault("id", site_id(s["url"]))
            s.setdefault("name", urlparse(s["url"]).hostname)
        return sites

    def save_sites(self, sites: list[dict]) -> None:
        self.sites_file.parent.mkdir(parents=True, exist_ok=True)
        clean = [{"name": s["name"], "url": s["url"]} for s in sites]
        _write_json(self.sites_file, {"sites": clean})

    def add_site(self, url: str, name: str | None = None) -> dict:
        url = normalize_url(url)
        sites = self.load_sites()
        sid = site_id(url)
        if any(s["id"] == sid for s in sites):
            raise ValueError(f"이미 등록된 사이트입니다: {url}")
        site = {"id": sid, "name": name or urlparse(url).hostname, "url": url}
        sites.append(site)
        self.save_sites(sites)
        return site

    def remove_site(self, sid: str) -> bool:
        sites = self.load_sites()
        left = [s for s in sites if s["id"] != sid]
        if len(left) == len(sites):
            return False
        self.save_sites(left)
        return True

    # ---------- 검사 기록 ----------
    def _history_path(self, sid: str) -> Path:
        if not re.fullmatch(r"[a-z0-9._-]+", sid):
            raise ValueError("잘못된 사이트 ID")
        return self.history_dir / f"{sid}.json"

    def history(self, sid: str) -> list[dict]:
        path = self._history_path(sid)
        if not path.exists():
            return []
        with open(path, encoding="utf-8") as f:
            return json.load(f)

    def append(self, sid: str, record: dict) -> None:
        records = self.history(sid)
        records.append(record)
        self.history_dir.mkdir(parents=True, exist_ok=True)
        _write_json(self._history_path(sid), records[-MAX_RECORDS:])


def normalize_url(url: str) -> str:
    url = url.strip()
    if "://" not in url:
        url = "https://" + url
    return url


def site_id(url: str) -> str:
    """https://www.naver.com/abc → www.naver.com (경로가 있으면 뒤에 붙인다)"""
    p = urlparse(normalize_url(url))
    sid = (p.hostname or "") + (f"-{p.port}" if p.port else "")
    path = p.path.strip("/")
    if path:
        sid += "-" + path
    return re.sub(r"[^a-z0-9._-]+", "-", sid.lower()).strip("-")


def _write_json(path: Path, data) -> None:
    tmp = path.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)  # 쓰는 도중 끊겨도 기존 파일이 깨지지 않게
