"""Сервисный слой tailorr: поиск, Torznab, отдача .torrent, здоровье."""

from __future__ import annotations

import re
import threading
import time
from typing import Any
from urllib.parse import parse_qsl

from xml.sax.saxutils import escape, quoteattr

from . import VERSION
from .categories import RUTOR_CATEGORIES, RUTRACKER_CATEGORIES, TORZNAB_NAMES
from .indexers import IndexerError, RutorIndexer, RuTrackerIndexer
from .indexers.base import parse_iso_to_rfc, release_json, rfc2822
from .logging_utils import Logger, sanitize_text
from .metrics import Metrics
from .models import SearchQuery

INDEXER_ALIASES = {
    "all": ["rutracker", "rutor"],
    "status:healthy": ["rutracker", "rutor"],
    "rutracker": ["rutracker"],
    "rutor": ["rutor"],
}

MAX_LIMIT = 100


class Cache:
    def __init__(self, ttl_s: int):
        self.ttl_s = ttl_s
        self._lock = threading.Lock()
        self._data: dict[tuple, tuple[float, list]] = {}

    def get(self, key: tuple):
        if self.ttl_s <= 0:
            return None
        with self._lock:
            item = self._data.get(key)
            if not item:
                return None
            ts, value = item
            if time.time() - ts > self.ttl_s:
                self._data.pop(key, None)
                return None
            return value

    def put(self, key: tuple, value: list) -> None:
        if self.ttl_s <= 0:
            return
        with self._lock:
            now = time.time()
            if len(self._data) > 256:
                for k, (ts, _v) in list(self._data.items()):
                    if now - ts > self.ttl_s:
                        self._data.pop(k, None)
            self._data[key] = (now, value)


class IndexerService:
    def __init__(self, config, logger: Logger, manager, http, metrics: Metrics | None = None):
        self.config = config
        self.logger = logger
        self.manager = manager
        self.http = http
        self.metrics = metrics or Metrics()
        self.metrics.started_at = time.time()
        self.cache = Cache(config.cache_ttl_s)
        self.indexers = {
            "rutracker": RuTrackerIndexer(config, logger, manager, http, metrics=self.metrics),
            "rutor": RutorIndexer(config, logger, http, metrics=self.metrics),
        }
        self._status_lock = threading.Lock()
        self._status: dict[str, dict[str, Any]] = {
            k: {"last_ok": None, "last_error": None, "last_error_at": None}
            for k in self.indexers
        }

    # ------------------------------------------------------------ helpers

    def authorized(self, params: dict[str, list[str]], headers=None) -> bool:
        if not self.config.api_key:
            return True
        key = (self._first(params, "apikey") or "").strip()
        if not key and headers is not None:
            key = headers.get("X-API-Key", "").strip()
        return key == self.config.api_key

    @staticmethod
    def _first(params: dict[str, list[str]], name: str, default: str = "") -> str:
        vals = params.get(name)
        if not vals:
            return default
        return vals[0]

    @staticmethod
    def parse_categories(params: dict[str, list[str]]) -> list[int]:
        raw: list[str] = []
        for name in ("Category[]", "Category", "categories", "cat"):
            raw.extend(params.get(name, []))
        out: list[int] = []
        for chunk in raw:
            for piece in str(chunk).split(","):
                piece = piece.strip()
                if piece.isdigit():
                    val = int(piece)
                    if val not in out:
                        out.append(val)
        return out

    def _resolve_indexers(self, key: str) -> list[str] | None:
        return INDEXER_ALIASES.get(key)

    def _mark_ok(self, idx: str) -> None:
        with self._status_lock:
            self._status[idx] = {"last_ok": time.time(), "last_error": None, "last_error_at": None}

    def _mark_error(self, idx: str, exc: Exception) -> None:
        with self._status_lock:
            st = self._status.setdefault(
                idx, {"last_ok": None, "last_error": None, "last_error_at": None}
            )
            st["last_error"] = sanitize_text(exc, 300)
            st["last_error_at"] = time.time()

    def _search_one(self, idx: str, query: SearchQuery):
        key = (
            idx,
            query.q,
            tuple(sorted(query.categories)),
            query.season,
            query.episode,
            query.limit,
            query.offset,
        )
        cached = self.cache.get(key)
        if cached is not None:
            self.metrics.inc("cache_hits")
            return cached
        self.metrics.inc("searches_total")
        try:
            rows = self.indexers[idx].search(query)
            self.cache.put(key, rows)
            self.metrics.inc("searches_ok")
            self._mark_ok(idx)
            return rows
        except Exception as exc:
            self.metrics.inc("searches_error")
            self._mark_error(idx, exc)
            self.logger.warn("indexer_search_failed", indexer=idx, error=sanitize_text(exc, 300))
            raise

    # ------------------------------------------------------------ Jackett JSON (Lampa)

    def results_json(self, indexer_key: str, params: dict[str, list[str]]) -> tuple[int, dict[str, Any]]:
        selected = self._resolve_indexers(indexer_key)
        if selected is None:
            return 404, {"error": "Indexer not found"}
        q = SearchQuery(
            q=self._first(params, "Query") or self._first(params, "query") or self._first(params, "q"),
            categories=self.parse_categories(params),
            limit=MAX_LIMIT,
            offset=0,
        )
        all_results = []
        indexers_info = []
        for idx in selected:
            started = time.monotonic()
            inst = self.indexers[idx]
            try:
                rows = self._search_one(idx, q)
                err = None
                status = 2
            except Exception as exc:
                rows = []
                err = sanitize_text(exc, 300)
                status = 0
            all_results.extend(rows)
            indexers_info.append(
                {
                    "ID": idx,
                    "Name": inst.name,
                    "Status": status,
                    "Results": len(rows),
                    "Error": err,
                    "ElapsedTime": int((time.monotonic() - started) * 1000),
                }
            )
        all_results.sort(key=lambda r: r.publish_ts(), reverse=True)
        # при ошибке обоих индекеров всё равно 200 с пустой выдачей и Error в Indexers,
        # как Jackett — Lampa корректно обрабатывает частичные ошибки.
        return 200, {
            "Results": [release_json(r) for r in all_results],
            "Indexers": indexers_info,
        }

    # ------------------------------------------------------------ Torznab XML

    def torznab(self, indexer_key: str, params: dict[str, list[str]]) -> tuple[int, str, bytes]:
        selected = self._resolve_indexers(indexer_key)
        if selected is None:
            return 404, "application/xml; charset=utf-8", self._torznab_error(100, "Indexer not found")
        t = (self._first(params, "t") or "search").lower()
        if t == "caps":
            return 200, "application/xml; charset=utf-8", self._caps_xml().encode("utf-8")
        if t == "indexers":
            return 200, "application/xml; charset=utf-8", self._indexers_xml(selected).encode("utf-8")
        if t == "get":
            ident = self._first(params, "id")
            if not ident:
                return 200, "application/xml; charset=utf-8", self._torznab_error(100, "Missing id")
            chosen = selected[0]
            if indexer_key in ("all", "status:healthy"):
                chosen = "rutracker" if ("rutracker" in ident or "forum/" in ident or re_looks_like_dl(ident)) else "rutor"
            try:
                data, filename = self.indexers[chosen].download(ident)
                self.metrics.inc("downloads_total")
                self.metrics.inc("downloads_ok")
                return 200, "application/x-bittorrent", data
            except Exception as exc:
                self.metrics.inc("downloads_error")
                self.logger.warn("download_failed", indexer=chosen, error=sanitize_text(exc, 250))
                return 200, "application/xml; charset=utf-8", self._torznab_error(100, sanitize_text(exc, 200))
        if t not in ("search", "tvsearch", "movie", "moviesearch", "music", "musicsearch", "audio"):
            return 200, "application/xml; charset=utf-8", self._torznab_error(100, f"Unsupported t={t}")
        q_text = self._first(params, "q") or self._first(params, "Query")
        try:
            limit = int(self._first(params, "limit", "100"))
        except ValueError:
            limit = 100
        limit = max(1, min(limit, MAX_LIMIT))
        try:
            offset = int(self._first(params, "offset", "0"))
        except ValueError:
            offset = 0
        offset = max(0, offset)
        season = None
        try:
            if self._first(params, "season"):
                season = int(self._first(params, "season"))
        except ValueError:
            season = None
        episode = self._first(params, "ep")
        categories = self.parse_categories(params)
        query = SearchQuery(
            q=q_text,
            categories=categories,
            season=season,
            episode=episode,
            limit=limit,
            offset=offset,
        )
        rows = []
        errors = []
        for idx in selected:
            try:
                part = self._search_one(idx, query)
                rows.extend(part)
            except Exception as exc:
                errors.append(sanitize_text(exc, 200))
        rows.sort(key=lambda r: r.publish_ts(), reverse=True)
        # дедупликация по (indexer, guid)
        seen = set()
        uniq = []
        for r in rows:
            k = (r.indexer, r.guid)
            if k in seen:
                continue
            seen.add(k)
            uniq.append(r)
        page = uniq[offset : offset + limit]
        xml = self._rss_xml(page, offset, len(uniq), q_text)
        return 200, "application/xml; charset=utf-8", xml.encode("utf-8")

    def _rss_xml(self, rows, offset: int, total: int, q: str) -> str:
        base = (self.config.public_base_url or "").rstrip("/")
        parts = [
            '<?xml version="1.0" encoding="UTF-8"?>',
            '<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom" '
            'xmlns:torznab="http://torznab.com/schemas/2015/feed">',
            "<channel>",
            "<title>tailorr</title>",
            "<description>tailorr — RuTracker + RuTor</description>",
            f'<link>{escape(base)}/</link>',
            f'<atom:link href={quoteattr(base + "/api/v2.0/indexers/all/results/torznab/api")} '
            'rel="self" type="application/rss+xml" />',
            f'<newznab:response xmlns:newznab="http://www.newznab.com/DTD/2010/feeds/attributes/" '
            f'offset="{offset}" total="{total}" />',
        ]
        for r in rows:
            link = r.link or r.magnet or r.details
            enclosure = link
            cats = r.categories or [r.primary_category()]
            item = [
                "<item>",
                f"<title>{escape(r.title)}</title>",
                f"<guid isPermaLink=\"false\">{escape(r.guid)}</guid>",
                f"<link>{escape(link)}</link>",
                f"<comments>{escape(r.details)}</comments>",
                f"<pubDate>{escape(parse_iso_to_rfc(r.publish_date))}</pubDate>",
                f"<size>{int(r.size)}</size>",
                f"<description>{escape(r.description or r.title)}</description>",
                f"<jackettindexer>{escape(r.indexer_name)}</jackettindexer>",
            ]
            for c in cats:
                item.append(f'<category>{int(c)}</category>')
            item.append(
                f'<enclosure url={quoteattr(enclosure)} length="{int(r.size)}" '
                'type="application/x-bittorrent" />'
            )
            attrs = [
                ("category", str(cats[0])),
                ("seeders", str(int(r.seeders))),
                ("peers", str(int(r.peers))),
                ("grabs", str(int(r.grabs))),
                ("downloadvolumefactor", "1"),
                ("uploadvolumefactor", "1"),
            ]
            if r.magnet:
                attrs.append(("magneturl", r.magnet))
            if r.infohash:
                attrs.append(("infohash", r.infohash))
            for name, value in attrs:
                item.append(
                    f'<torznab:attr name={quoteattr(name)} value={quoteattr(value)} />'
                )
            item.append("</item>")
            parts.append("".join(item))
        parts.append("</channel></rss>")
        return "".join(parts)

    def _indexers_xml(self, selected: list[str]) -> str:
        parts = [
            '<?xml version="1.0" encoding="UTF-8"?>',
            "<indexers>",
        ]
        for idx in selected:
            if idx not in self.indexers:
                continue
            inst = self.indexers[idx]
            parts.append(
                f'<indexer id="{idx}" name={quoteattr(inst.name)} '
                f'description={quoteattr(inst.name)} type={quoteattr(getattr(inst, "tracker_type", "public"))} '
                'language="ru-RU" configured="true" />'
            )
        parts.append("</indexers>")
        return "".join(parts)

    def _caps_xml(self) -> str:
        cats: set[int] = set()
        for cat, _name in RUTRACKER_CATEGORIES.values():
            cats.add(int(cat))
        for _name, clist in RUTOR_CATEGORIES.values():
            for cat in clist:
                cats.add(int(cat))
        # добавляем родительские категории
        for c in list(cats):
            if 2000 <= c < 8000:
                cats.add((c // 1000) * 1000)
        tree: dict[int, list[int]] = {}
        for c in sorted(cats):
            if c % 1000 == 0:
                tree.setdefault(c, [])
        for c in sorted(cats):
            parent = (c // 1000) * 1000
            if c % 1000 != 0 and parent in tree:
                tree[parent].append(c)
        parts = [
            '<?xml version="1.0" encoding="UTF-8"?>',
            "<caps>",
            '<server title="tailorr" />',
            '<limits default="100" max="100" />',
            "<searching>",
            '<search available="yes" supportedParams="q" />',
            '<tv-search available="yes" supportedParams="q,season,ep" />',
            '<movie-search available="yes" supportedParams="q" />',
            '<music-search available="yes" supportedParams="q" />',
            '<audio-search available="yes" supportedParams="q" />',
            "</searching>",
            "<categories>",
        ]
        for parent, kids in tree.items():
            parts.append(
                f'<category id="{parent}" name={quoteattr(TORZNAB_NAMES.get(parent, str(parent)))}>'
            )
            for kid in kids:
                parts.append(
                    f'<subcat id="{kid}" name={quoteattr(TORZNAB_NAMES.get(kid, str(kid)))} />'
                )
            parts.append("</category>")
        parts.extend(["</categories>", "</caps>"])
        return "".join(parts)

    @staticmethod
    def _torznab_error(code: int, description: str) -> bytes:
        return (
            '<?xml version="1.0" encoding="UTF-8"?>'
            f'<error code="{code}" description={quoteattr(description)} />'
        ).encode("utf-8")

    # ------------------------------------------------------------ download (Lampa JSON)

    def download_public(self, indexer_key: str, params: dict[str, list[str]]) -> tuple[int, str, bytes, str]:
        ident = self._first(params, "id") or self._first(params, "path")
        if not ident:
            return 400, "text/plain; charset=utf-8", b"missing id", ""
        if indexer_key not in self.indexers:
            if indexer_key in ("all", "status:healthy"):
                indexer_key = "rutor" if ident.isdigit() else "rutracker"
            else:
                return 404, "text/plain; charset=utf-8", b"indexer not found", ""
        self.metrics.inc("downloads_total")
        try:
            data, name = self.indexers[indexer_key].download(ident)
            self.metrics.inc("downloads_ok")
            return 200, "application/x-bittorrent", data, name
        except Exception as exc:
            self.metrics.inc("downloads_error")
            self.logger.warn("download_failed", indexer=indexer_key, error=sanitize_text(exc, 250))
            return 500, "text/plain; charset=utf-8", sanitize_text(exc, 300).encode("utf-8"), ""

    def warmup(self, attempts: int = 3, delay_s: float = 15.0) -> None:
        """Фоновая попытка заранее залогиниться в RuTracker (прогрев challenge)."""
        idx = self.indexers.get("rutracker")
        if idx is None:
            return
        for attempt in range(1, max(1, attempts) + 1):
            try:
                self.manager.egress.check()
                with idx._lock:
                    state = idx._state()
                    if not idx._has_login_cookie(state):
                        idx._login()
                self.logger.info("warmup_ok")
                self._mark_ok("rutracker")
                return
            except Exception as exc:
                self.logger.warn(
                    "warmup_failed", attempt=attempt, error=sanitize_text(exc, 250)
                )
                if attempt < attempts:
                    time.sleep(delay_s)

    # ------------------------------------------------------------ health

    def health(self) -> dict[str, Any]:
        try:
            egress = self.manager.egress.snapshot()
        except Exception:
            egress = None
        browser_info: dict[str, Any] = {"running": False}
        try:
            browser = getattr(self.manager, "_browser", None)
            if browser is not None and getattr(browser, "alive", False):
                browser_info = {
                    "running": True,
                    "session": getattr(self.manager, "_active_session", None),
                }
        except Exception:
            pass
        with self._status_lock:
            status = {k: dict(v) for k, v in self._status.items()}
        return {
            "status": "ok",
            "msg": "tailorr is ready!",
            "version": VERSION,
            "uptime_s": int(time.time() - self.metrics.started_at) if self.metrics.started_at else 0,
            "browser": browser_info,
            "egress": egress,
            "indexers": status,
            "metrics": self.metrics.snapshot(),
        }


def re_looks_like_dl(ident: str) -> bool:
    return bool(re.search(r"\.php\?", ident or ""))
