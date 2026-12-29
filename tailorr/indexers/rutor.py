"""Индексер RuTor (rutor.is / rutor.info): HTTP + разбор HTML."""

from __future__ import annotations

import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from urllib.parse import quote, urlsplit

from ..categories import RUTOR_CATEGORIES, category_name, rutor_ids_for
from ..htmltree import Element, parse_html
from ..http_client import HTTPError, ProxyHTTPClient
from ..logging_utils import Logger, sanitize_text
from ..models import Release, SearchQuery
from .base import (
    MSK,
    IndexerError,
    extract_infohash,
    make_download_url,
    parse_bytes_human,
)

MONTHS = {
    "янв": 1,
    "фев": 2,
    "мар": 3,
    "апр": 4,
    "май": 5,
    "мая": 5,
    "июн": 6,
    "июл": 7,
    "авг": 8,
    "сен": 9,
    "окт": 10,
    "ноя": 11,
    "дек": 12,
}


class RutorIndexer:
    id = "rutor"
    name = "RuTor"
    tracker_type = "public"

    def __init__(
        self,
        config,
        logger: Logger,
        http: ProxyHTTPClient,
        metrics=None,
    ):
        self.config = config
        self.logger = logger
        self.http = http
        self.metrics = metrics
        self.base_url = (getattr(config, "rutor_base_url", "") or "https://rutor.is").rstrip("/")
        self.fallback_url = (
            getattr(config, "rutor_fallback_url", "") or "https://rutor.info"
        ).rstrip("/")
        self._last_request = 0.0
        self._min_interval = float(getattr(config, "rutor_min_interval_s", 1.0) or 0.0)
        self._interval_lock = threading.Lock()

    def _wait_interval(self) -> None:
        if self._min_interval <= 0:
            return
        with self._interval_lock:
            now = time.monotonic()
            wait = self._last_request + self._min_interval - now
            if wait > 0:
                time.sleep(wait)
            self._last_request = time.monotonic()

    def _headers(self) -> dict[str, str]:
        return {
            "User-Agent": (
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36"
            ),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
            "Referer": self.base_url + "/",
        }

    def _fetch(self, url: str) -> str:
        # rutor.is периодически отдаёт 502 на популярные запросы/пачки запросов;
        # зеркало rutor.info — тот же контент. Делаем до двух попыток на каждом
        # домене (пауза 0.3 с) и переключаемся на запасной домен.
        candidates = [url]
        if self.fallback_url and self.fallback_url != self.base_url and url.startswith(self.base_url):
            candidates.append(self.fallback_url + url[len(self.base_url):])
        last_error = "unknown error"
        for candidate in candidates:
            for attempt in range(2):
                self._wait_interval()
                try:
                    resp = self.http.request(
                        "GET",
                        candidate,
                        headers=self._headers(),
                        allowed_hosts=self.config.allowed_hosts,
                        timeout=20.0,
                    )
                except HTTPError as exc:
                    last_error = sanitize_text(exc, 200)
                    time.sleep(0.3)
                    continue
                if resp.status == 200:
                    return resp.text()
                last_error = f"RuTor returned HTTP {resp.status}"
                if resp.status not in (429, 500, 502, 503, 504):
                    break
                time.sleep(0.3)
        raise IndexerError(f"RuTor request failed: {last_error}")

    def search(self, query: SearchQuery) -> list[Release]:
        q = (query.q or "").strip()
        if not q:
            return []
        if query.categories:
            cat_ids = rutor_ids_for(query.categories)
            if not cat_ids:
                return []
        else:
            cat_ids = [0]
        out: list[Release] = []
        seen: set[str] = set()
        need = max(1, query.limit + query.offset)

        def fetch_cat(cat_id: int):
            url = f"{self.base_url}/search/0/{cat_id}/0/0/{quote(q, safe='')}"
            try:
                return cat_id, self._fetch(url), None
            except Exception as exc:  # одна категория не должна ломать остальные
                return cat_id, "", exc

        if len(cat_ids) == 1:
            results = [fetch_cat(cat_ids[0])]
        else:
            with ThreadPoolExecutor(max_workers=min(2, len(cat_ids))) as pool:
                results = list(pool.map(fetch_cat, cat_ids))
        errors = []
        for cat_id, html, err in results:
            if err is not None:
                errors.append(f"{cat_id}: {sanitize_text(err, 120)}")
                continue
            for rel in self.parse_search(html, cat_id):
                key = rel.guid or rel.title
                if key in seen:
                    continue
                seen.add(key)
                out.append(rel)
                if len(out) >= need:
                    break
        if errors and not out:
            raise IndexerError("RuTor request failed: " + "; ".join(errors[:3]))
        if errors:
            self.logger.warn("rutor_partial_error", errors="; ".join(errors[:3]))
        out.sort(key=lambda r: r.publish_ts(), reverse=True)
        offset = max(0, query.offset)
        return out[offset : offset + max(1, query.limit)]

    def parse_search(self, html: str, rutor_cat_id: int) -> list[Release]:
        root = parse_html(html)
        releases: list[Release] = []
        for tr in root.find_all("tr"):
            magnet_el = None
            details_el = None
            download_el = None
            for a in tr.find_all("a"):
                href = a.get("href")
                if href.startswith("magnet:") and magnet_el is None:
                    magnet_el = a
                elif href.startswith("/torrent/") and details_el is None:
                    details_el = a
                elif "download" in href and download_el is None:
                    download_el = a
            if not magnet_el or not details_el:
                continue
            magnet = magnet_el.get("href")
            title = details_el.text()
            if not title:
                continue
            details_href = details_el.get("href")
            details = "https://rutor.info" + details_href
            dl_href = download_el.get("href") if download_el else ""
            if dl_href.startswith("//"):
                dl_href = "https:" + dl_href
            elif dl_href.startswith("/"):
                dl_href = "https://d.rutor.info" + dl_href
            m_id = re.search(r"/download/(\d+)", dl_href)
            torrent_id = m_id.group(1) if m_id else ""
            if not torrent_id:
                m_topic = re.search(r"/torrent/(\d+)", details_href)
                if m_topic:
                    torrent_id = m_topic.group(1)
                    dl_href = f"https://d.rutor.info/download/{torrent_id}"
            publish = self._parse_date(tr)
            size = self._parse_size(tr)
            seeders, peers = self._parse_peers(tr)
            if rutor_cat_id in RUTOR_CATEGORIES and rutor_cat_id != 0:
                cat_name, cats = RUTOR_CATEGORIES[rutor_cat_id]
            else:
                cats = self._infer_categories(title)
                cat_name = category_name(cats[0])
            link = make_download_url(
                self.config.public_base_url,
                self.config.api_key,
                self.id,
                torrent_id,
            ) if torrent_id else magnet
            releases.append(
                Release(
                    indexer=self.id,
                    indexer_name=self.name,
                    tracker_id=self.id,
                    title=title,
                    guid=dl_href or details,
                    details=details,
                    link=link,
                    size=size,
                    seeders=seeders,
                    peers=seeders + peers,
                    publish_date=publish,
                    categories=cats,
                    tracker_category=rutor_cat_id,
                    category_desc=cat_name,
                    magnet=magnet,
                    infohash=extract_infohash(magnet),
                    description=title,
                    tracker_type=self.tracker_type,
                )
            )
        return releases

    @staticmethod
    def _parse_date(tr: Element) -> str:
        for td in tr.find_all("td"):
            text = td.text().strip()
            m = re.match(r"^(\d{1,2})\s+([А-Яа-яЁё]{3,4})\s+(\d{2,4})$", text)
            if not m:
                continue
            day = int(m.group(1))
            month = MONTHS.get(m.group(2).lower()[:3])
            year = int(m.group(3))
            if year < 100:
                year += 2000
            if month:
                try:
                    return datetime(year, month, day, tzinfo=MSK).isoformat()
                except ValueError:
                    pass
        return ""

    @staticmethod
    def _parse_size(tr: Element) -> int:
        for td in tr.find_all("td"):
            text = td.text().strip()
            if re.search(r"\d+(?:[.,]\d+)?\s*(?:B|KB|MB|GB|TB)\b", text, re.I):
                return parse_bytes_human(text)
        return 0

    @staticmethod
    def _parse_peers(tr: Element) -> tuple[int, int]:
        seeders = 0
        peers = 0
        green = tr.find("span", cls="green")
        red = tr.find("span", cls="red")
        if green is not None:
            m = re.search(r"(\d+)", green.text())
            if m:
                seeders = int(m.group(1))
        if red is not None:
            m = re.search(r"(\d+)", red.text())
            if m:
                peers = int(m.group(1))
        if green is not None or red is not None:
            return seeders, peers
        tds = tr.find_all("td")
        if tds:
            nums = re.findall(r"\d+", tds[-1].text())
            if len(nums) >= 2:
                seeders, peers = int(nums[0]), int(nums[1])
        return seeders, peers

    @staticmethod
    def _infer_categories(title: str) -> list[int]:
        low = title.lower()
        if re.search(r"\b(?:s\d{1,2}e\d{1,3}|сезон|серии|сериал|выпуск)\b", low):
            return [5000]
        if re.search(r"\b(?:19|20)\d{2}\b", low) and re.search(
            r"bdrip|web-?dl|webrip|hdrip|dvdrip|hdtv|2160|1080|720|blu-?ray|remux",
            low,
        ):
            return [2000]
        if re.search(r"\b(?:mp3|flac|lossless|discography|альбом)\b", low):
            return [3000]
        return [8000]

    def download(self, identifier: str) -> tuple[bytes, str]:
        m = re.search(r"(\d+)", identifier or "")
        if not m:
            raise IndexerError("RuTor: invalid torrent id")
        torrent_id = m.group(1)
        last_error = "unknown error"
        for host in ("d.rutor.info", "rutor.info", "rutor.is"):
            url = f"https://{host}/download/{torrent_id}"
            for attempt in range(2):
                self._wait_interval()
                try:
                    resp = self.http.request(
                        "GET",
                        url,
                        headers=self._headers(),
                        allowed_hosts=self.config.allowed_hosts,
                        timeout=20.0,
                    )
                except HTTPError as exc:
                    last_error = sanitize_text(exc, 200)
                    time.sleep(0.3)
                    continue
                if resp.status == 200 and resp.body:
                    return resp.body, f"rutor-{torrent_id}.torrent"
                last_error = f"RuTor download returned HTTP {resp.status}"
                if resp.status not in (429, 500, 502, 503, 504):
                    break
                time.sleep(0.3)
        raise IndexerError(f"RuTor download failed: {last_error}")
