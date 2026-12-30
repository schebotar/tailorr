"""Индексер RuTracker: браузер (Cloudflare/логин) + HTTP через WARP с cookies."""

from __future__ import annotations

import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from urllib.parse import parse_qs, quote, urlencode, urljoin, urlsplit

from ..categories import RUTRACKER_CATEGORIES, category_name, rutracker_ids_for
from ..htmltree import parse_html
from ..http_client import HTTPError, ProxyHTTPClient
from ..logging_utils import Logger, sanitize_text
from ..models import Release, SearchQuery
from .base import (
    MSK,
    IndexerError,
    make_download_url,
    parse_bytes_human,
)


_DOWNLOAD_HREF_RE = re.compile(r"^[A-Za-z0-9_.-]+\.php\?[A-Za-z0-9_=&;%.\-]+$")
_TOPIC_RE = re.compile(r"(?:[?&]t=|/topic/(\d+)|^(\d+)$)")


class RuTrackerIndexer:
    id = "rutracker"
    name = "RuTracker.org"
    tracker_type = "semi-private"

    def __init__(
        self,
        config,
        logger: Logger,
        manager,
        http: ProxyHTTPClient,
        metrics=None,
    ):
        self.config = config
        self.logger = logger
        self.manager = manager
        self.http = http
        self.metrics = metrics
        # Зеркала RuTracker (rutracker.org / rutracker.net) периодически по
        # очереди отвечают ~20 с/таймаутом через WARP; рабочий домен меняется.
        # Храним cookies/логин для каждого домена и переключаемся автоматически.
        self.hosts: list[str] = []
        for raw in (
            getattr(config, "rutracker_base_url", "") or "https://rutracker.org",
            getattr(config, "rutracker_fallback_url", "") or "https://rutracker.net",
        ):
            h = str(raw).strip().rstrip("/")
            if h and h not in self.hosts:
                self.hosts.append(h)
        if not self.hosts:
            self.hosts = ["https://rutracker.org"]
        self._preferred_host = self.hosts[0]
        self.username = getattr(config, "rutracker_username", "")
        self.password = getattr(config, "rutracker_password", "")
        self._lock = threading.RLock()
        self._login_lock = threading.Lock()
        self._last_http = 0.0
        self._min_interval = float(getattr(config, "rutracker_min_interval_s", 2.0) or 0.0)
        self._topic_hrefs: dict[str, str] = {}
        self._last_login_by_host: dict[str, float] = {}

    # ------------------------------------------------------------ helpers

    def _ordered_hosts(self) -> list[str]:
        return [self._preferred_host] + [h for h in self.hosts if h != self._preferred_host]

    @staticmethod
    def _cookie_host(c: dict) -> str:
        return str(c.get("domain") or "").lstrip(".").lower()

    @staticmethod
    def _host_matches(cookie_host: str, hostname: str) -> bool:
        if not cookie_host:
            return False
        return hostname == cookie_host or hostname.endswith("." + cookie_host)

    def _headers(self, state, url: str, accept: str = "text/html,application/xhtml+xml,*/*;q=0.8") -> dict[str, str]:
        target_host = (urlsplit(url).hostname or "").lower()
        cookies = []
        for c in getattr(state, "cookies", []) or []:
            name = str(c.get("name") or "")
            if not name:
                continue
            if not self._host_matches(self._cookie_host(c), target_host):
                continue
            cookies.append(f"{name}={c.get('value', '')}")
        headers = {
            "User-Agent": getattr(state, "user_agent", "")
            or (
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36"
            ),
            "Accept": accept,
            "Accept-Language": "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
            "Referer": self._origin(url) + "/forum/index.php",
        }
        if cookies:
            headers["Cookie"] = "; ".join(cookies)
        return headers

    @staticmethod
    def _origin(url: str) -> str:
        p = urlsplit(url)
        return f"{p.scheme}://{p.netloc}" if p.scheme and p.netloc else url.rstrip("/")

    def _state(self):
        return self.manager.store.get(None, create_default=True)

    def _has_login_cookie(self, state, host: str | None = None) -> bool:
        hostname = (urlsplit(host or self._preferred_host).hostname or "").lower()
        return any(
            str(c.get("name")) == "bb_session"
            and self._host_matches(self._cookie_host(c), hostname)
            for c in getattr(state, "cookies", []) or []
        )

    @staticmethod
    def _is_challenge(resp) -> bool:
        if resp.status in (403, 503) and (
            resp.header("cf-mitigated").lower() == "challenge"
            or "just a moment" in resp.text()[:4000].lower()
        ):
            return True
        text = resp.text()[:4000].lower()
        return "just a moment..." in text and "cf-chl" in resp.text().lower()

    @staticmethod
    def _is_login_page(html: str) -> bool:
        return ("login_username" in html and "login_password" in html) or (
            "login.php" in html and "Вход" in html and "logged-in-username" not in html
        )

    @staticmethod
    def _is_logged_in(html: str) -> bool:
        return bool(
            re.search(r'id=["\']logged-in-username["\']', html)
            or "logged-in-username" in html
        )

    def _wait_http(self) -> None:
        if self._min_interval <= 0:
            return
        wait = self._last_http + self._min_interval - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        self._last_http = time.monotonic()

    def _http_get(self, url: str, state, accept: str = "text/html,application/xhtml+xml,*/*;q=0.8"):
        self._wait_http()
        return self.http.request(
            "GET",
            url,
            headers=self._headers(state, url, accept),
            allowed_hosts=self.config.allowed_hosts,
            timeout=12.0,
        )

    def _browser_request(self, method: str, url: str, fields: list[tuple[str, str]] | None = None, timeout_s: float = 150.0) -> dict:
        request = {
            "method": method,
            "url": url,
            "headers": {},
            "cookies": [],
            "post_data": fields or [],
            "return_only_cookies": False,
            "return_screenshot": False,
            "wait_seconds": 0.0,
            "session_id": None,
        }
        deadline = time.monotonic() + timeout_s
        self.logger.info("rutracker_browser_request", method=method, url=sanitize_text(url, 120))
        result = self.manager.perform_request(request, deadline)
        return result.get("solution") or {}

    # ------------------------------------------------------------ login

    @staticmethod
    def _has_captcha(html: str) -> bool:
        # Капча на форме входа RuTracker: поле cap_code_*/cap_sid или картинка
        # static.rutracker.cc/captcha/. Слово «captcha» в JS/разметке — не признак.
        return bool(
            re.search(
                r'name=["\']cap_code_|name=["\']cap_sid|static\.rutracker\.cc/captcha/',
                html,
            )
        )

    @staticmethod
    def _page_title(html: str) -> str:
        m = re.search(r"<title>(.*?)</title>", html, re.I | re.S)
        if not m:
            return ""
        return re.sub(r"\s+", " ", m.group(1)).strip()[:160]

    def _close_browser(self) -> None:
        fn = getattr(self.manager, "close_browser", None)
        if callable(fn):
            try:
                fn()
            except Exception:
                pass

    def _ensure_login(self, host: str | None = None) -> None:
        host = (host or self._preferred_host).rstrip("/")
        if self._has_login_cookie(self._state(), host):
            return
        with self._login_lock:
            if not self._has_login_cookie(self._state(), host):
                self._login(host)

    def _login(self, host: str | None = None) -> None:
        host = (host or self._preferred_host).rstrip("/")
        try:
            self._login_inner(host)
        finally:
            self._close_browser()

    def _login_inner(self, host: str) -> None:
        if not self.username or not self.password:
            raise IndexerError("RuTracker: RUTRACKER_USERNAME/RUTRACKER_PASSWORD не заданы")
        if time.monotonic() - self._last_login_by_host.get(host, 0.0) < 5.0:
            raise IndexerError("RuTracker login failed recently")
        self._last_login_by_host[host] = time.monotonic()
        self.logger.info("rutracker_login_start", host=urlsplit(host).hostname)
        # Сначала GET login.php через браузер: это отделяет Cloudflare challenge
        # от POST с паролем (иначе CF-челлендж на POST может не повторить форму).
        login_url = host + "/forum/login.php"
        try:
            get_sol = self._browser_request("GET", login_url)
        except Exception as exc:
            self.logger.error("rutracker_login_failed", stage="get_login", error=sanitize_text(exc, 250))
            raise IndexerError(f"RuTracker login failed: {sanitize_text(exc, 200)}") from exc
        get_html = str(get_sol.get("response") or "")
        if self._is_logged_in(get_html):
            self._preferred_host = host
            self.logger.info("rutracker_login_ok", stage="already")
            return
        if self._has_captcha(get_html):
            self.logger.error(
                "rutracker_captcha_required",
                stage="get_login",
                title=self._page_title(get_html),
                url=sanitize_text(str(get_sol.get("url") or ""), 160),
            )
            raise IndexerError("RuTracker требует капчу при входе (нужен ручной вход/другой IP)")
        fields = [
            ("login_username", self.username),
            ("login_password", self.password),
            ("login", "Login"),
        ]
        try:
            sol = self._browser_request("POST", login_url, fields)
        except Exception as exc:
            self.logger.error("rutracker_login_failed", stage="post_login", error=sanitize_text(exc, 250))
            raise IndexerError(f"RuTracker login failed: {sanitize_text(exc, 200)}") from exc
        html = str(sol.get("response") or "")
        if self._has_captcha(html):
            self.logger.error(
                "rutracker_captcha_required",
                stage="post_login",
                title=self._page_title(html),
                url=sanitize_text(str(sol.get("url") or ""), 160),
                has_login_user="login_username" in html,
            )
            raise IndexerError("RuTracker требует капчу при входе (нужен ручной вход/другой IP)")
        if not self._is_logged_in(html):
            self.logger.error(
                "rutracker_login_failed",
                stage="post_login",
                reason="not logged in",
                title=self._page_title(html),
                url=sanitize_text(str(sol.get("url") or ""), 160),
                has_login_user="login_username" in html,
                has_captcha=self._has_captcha(html),
            )
            raise IndexerError("RuTracker login failed: нет признака успешного входа")
        self._preferred_host = host
        self.logger.info("rutracker_login_ok")

    # ------------------------------------------------------------ search

    @staticmethod
    def _normalize_query(q: str) -> str:
        q = (q or "").strip()
        if not q:
            return ""
        # как Jackett: любые разделители -> % (wildcard RuTracker)
        return re.sub(r"[^a-zA-Zа-яА-ЯёЁ0-9]+", "%", q)

    def _build_urls(self, query: SearchQuery) -> list[str]:
        search = self._normalize_query(query.q)
        if query.season and query.season > 0:
            search += " ТВ | Сезон: " + str(query.season)
        if query.episode:
            search += " Серии: " + str(query.episode)
        if query.categories:
            tracker_ids = rutracker_ids_for(query.categories)
            if not tracker_ids:
                return []
            chunks = [tracker_ids[i : i + 200] for i in range(0, len(tracker_ids), 200)]
        else:
            chunks = [None]
        urls = []
        for chunk in chunks:
            params = {"nm": search}
            if chunk:
                params["f"] = ",".join(str(x) for x in chunk)
            urls.append("/forum/tracker.php?" + urlencode(params, quote_via=quote))
        return urls

    def _ensure_logged_in_any(self) -> None:
        last_error: Exception | None = None
        for host in self._ordered_hosts():
            try:
                self._ensure_login(host)
                return
            except Exception as exc:
                last_error = exc
        if last_error is not None:
            raise last_error

    def search(self, query: SearchQuery) -> list[Release]:
        with self._lock:
            urls = self._build_urls(query)
            if not urls:
                return []
            self._ensure_logged_in_any()
            releases: list[Release] = []
            seen: set[str] = set()
            errors: list[str] = []
            if len(urls) == 1:
                results = [(urls[0], self._search_one(urls[0]), None)]
            else:
                def fetch(u: str):
                    try:
                        return u, self._search_one(u), None
                    except Exception as exc:
                        return u, [], exc

                with ThreadPoolExecutor(max_workers=min(3, len(urls))) as pool:
                    results = list(pool.map(fetch, urls))
            for url, rows, err in results:
                if err is not None:
                    errors.append(sanitize_text(err, 160))
                    continue
                for rel in rows:
                    key = rel.guid or rel.details
                    if key in seen:
                        continue
                    seen.add(key)
                    releases.append(rel)
            if errors and not releases:
                raise IndexerError("RuTracker: " + "; ".join(errors[:2]))
            if errors:
                self.logger.warn("rutracker_partial_error", errors="; ".join(errors[:2]))
            releases.sort(key=lambda r: r.publish_ts(), reverse=True)
            offset = max(0, query.offset)
            return releases[offset : offset + max(1, query.limit)]

    def _search_one(self, path: str) -> list[Release]:
        last_error = "не удалось выполнить поиск"
        for host in self._ordered_hosts():
            hostname = urlsplit(host).hostname or host
            url = host + path
            for attempt in range(2):
                try:
                    self._ensure_login(host)
                except Exception as exc:
                    last_error = sanitize_text(exc, 200)
                    self.logger.warn(
                        "rutracker_host_failed", host=hostname, stage="login", error=last_error
                    )
                    break
                state = self._state()
                try:
                    resp = self._http_get(url, state)
                except HTTPError as exc:
                    last_error = sanitize_text(exc, 200)
                    self.logger.warn(
                        "rutracker_host_failed", host=hostname, stage="http", error=last_error
                    )
                    break
                html = resp.body.decode("cp1251", "replace")
                if self._is_challenge(resp):
                    self.logger.warn(
                        "rutracker_challenge_refresh",
                        host=hostname,
                        attempt=attempt + 1,
                    )
                    sol = {}
                    try:
                        sol = self._browser_request("GET", url)
                    except Exception as exc:
                        last_error = sanitize_text(exc, 200)
                        break
                    finally:
                        self._close_browser()
                    html = str(sol.get("response") or "")
                    if self._is_login_page(html):
                        try:
                            self._login(host)
                        except Exception as exc:
                            last_error = sanitize_text(exc, 200)
                            break
                        continue
                    self._preferred_host = host
                    if self._is_logged_in(html):
                        return self.parse_search(html)
                    rows = self.parse_search(html)
                    if rows:
                        return rows
                    continue
                if resp.status != 200:
                    last_error = f"HTTP {resp.status}"
                    if resp.status in (429, 500, 502, 503, 504):
                        break
                    continue
                if self._is_login_page(html) or (
                    not self._is_logged_in(html) and "tracker.php" in str(resp.url)
                ):
                    self.logger.info("rutracker_login_required", host=hostname)
                    try:
                        self._login(host)
                    except Exception as exc:
                        last_error = sanitize_text(exc, 200)
                        break
                    continue
                self._preferred_host = host
                return self.parse_search(html)
        raise IndexerError(f"RuTracker: {last_error}")

    def parse_search(self, html: str) -> list[Release]:
        root = parse_html(html)
        table = root.find("table", attrs={"id": "tor-tbl"})
        if table is None:
            return []
        releases: list[Release] = []
        for tr in table.find_all("tr"):
            tds = tr.find_all("td")
            if len(tds) < 10:
                continue
            dl_a = tr.find("a", cls="tr-dl")
            if dl_a is None:
                continue
            details_a = tr.find("a", cls="tLink")
            if details_a is None:
                continue
            title = details_a.text().strip()
            if not title:
                continue
            details_href = details_a.get("href", "")
            details = urljoin(self._preferred_host + "/forum/", details_href)
            dl_href = dl_a.get("href", "").strip()
            if not _DOWNLOAD_HREF_RE.match(dl_href):
                continue
            # категория по ссылке раздела f=...
            cat_id = 0
            f_td = tr.find("td", cls="f-name-col")
            if f_td is not None:
                for a in f_td.find_all("a"):
                    href = a.get("href", "")
                    m = re.search(r"[?&]f=(\d+)", href)
                    if m:
                        cat_id = int(m.group(1))
                        break
            cat_info = RUTRACKER_CATEGORIES.get(cat_id)
            if cat_info:
                torznab_cat, cat_desc = cat_info
            else:
                torznab_cat, cat_desc = 8000, category_name(8000)
            size = 0
            tor_td = tr.find("td", cls="tor-size")
            if tor_td is not None:
                raw_size = tor_td.get("data-ts_text", "").strip()
                if raw_size:
                    try:
                        size = int(float(raw_size))
                    except ValueError:
                        size = parse_bytes_human(raw_size)
                if not size:
                    size = parse_bytes_human(tor_td.text())
            seeders = self._cell_int(tds[6], skip_days=True)
            leechers = self._cell_int(tds[7])
            grabs = self._cell_int(tds[8])
            publish = ""
            ts_text = tds[9].get("data-ts_text", "").strip()
            if ts_text:
                try:
                    publish = datetime.fromtimestamp(int(float(ts_text)), tz=MSK).isoformat()
                except ValueError:
                    publish = ""
            uploader_el = tr.find("td", cls="u-name-col")
            uploader = uploader_el.text().strip() if uploader_el else ""
            description = (f"Uploader: {uploader}<br>" if uploader else "") + title
            topic_id = ""
            m_topic = re.search(r"[?&]t=(\d+)", details_href)
            if m_topic:
                topic_id = m_topic.group(1)
                self._topic_hrefs[topic_id] = dl_href
            link = make_download_url(
                self.config.public_base_url,
                self.config.api_key,
                self.id,
                dl_href,
            )
            releases.append(
                Release(
                    indexer=self.id,
                    indexer_name=self.name,
                    tracker_id=self.id,
                    title=title,
                    guid=details,
                    details=details,
                    link=link,
                    size=size,
                    seeders=seeders,
                    peers=leechers + seeders,
                    grabs=grabs,
                    publish_date=publish,
                    categories=[torznab_cat],
                    tracker_category=cat_id,
                    category_desc=cat_desc,
                    magnet="",
                    infohash="",
                    description=description,
                    tracker_type=self.tracker_type,
                )
            )
        return releases

    @staticmethod
    def _cell_int(td, skip_days: bool = False) -> int:
        text = td.text().strip()
        if skip_days and "дн" in text.lower():
            return 0
        b = td.find("b")
        source = b.text() if b is not None else text
        m = re.search(r"\d+", source)
        return int(m.group(0)) if m else 0

    # ------------------------------------------------------------ download

    def _resolve_download_href(self, identifier: str) -> str:
        ident = (identifier or "").strip()
        if _DOWNLOAD_HREF_RE.match(ident):
            return ident
        # наш публичный URL или viewtopic.php?t=... / числовой id
        m = re.search(r"[?&]id=([^&]+)", ident)
        if m:
            from urllib.parse import unquote

            val = unquote(m.group(1))
            if _DOWNLOAD_HREF_RE.match(val):
                return val
        topic = None
        m_t = re.search(r"[?&]t=(\d+)", ident)
        if m_t:
            topic = m_t.group(1)
        elif re.fullmatch(r"\d+", ident):
            topic = ident
        if topic:
            if topic in self._topic_hrefs:
                return self._topic_hrefs[topic]
            return f"dl.php?t={topic}"
        raise IndexerError("RuTracker: invalid download identifier")

    def download(self, identifier: str) -> tuple[bytes, str]:
        with self._lock:
            href = self._resolve_download_href(identifier)
            last_error = "не удалось скачать .torrent"
            for host in self._ordered_hosts():
                hostname = urlsplit(host).hostname or host
                url = urljoin(host + "/forum/", href)
                for attempt in range(2):
                    try:
                        self._ensure_login(host)
                    except Exception as exc:
                        last_error = sanitize_text(exc, 200)
                        break
                    state = self._state()
                    try:
                        resp = self._http_get(
                            url, state, accept="application/x-bittorrent,*/*;q=0.8"
                        )
                    except HTTPError as exc:
                        last_error = sanitize_text(exc, 200)
                        self.logger.warn(
                            "rutracker_host_failed",
                            host=hostname,
                            stage="download",
                            error=last_error,
                        )
                        break
                    if (
                        resp.status == 200
                        and resp.body
                        and not self._is_challenge(resp)
                        and "text/html" not in resp.header("content-type").lower()
                    ):
                        self._preferred_host = host
                        name = ""
                        cd = resp.header("content-disposition")
                        m = re.search(r"filename\*?=(?:UTF-8''|)?\"?([^\";]+)", cd, re.I)
                        if m:
                            from urllib.parse import unquote

                            name = unquote(m.group(1)).strip('"')
                        if not name:
                            m_t = re.search(r"t=(\d+)", href)
                            name = f"rutracker-{m_t.group(1) if m_t else 'torrent'}.torrent"
                        return resp.body, name
                    html = resp.body.decode("cp1251", "replace")
                    if self._is_login_page(html):
                        try:
                            self._login(host)
                        except Exception as exc:
                            last_error = sanitize_text(exc, 200)
                            break
                        continue
                    if self._is_challenge(resp):
                        try:
                            self._browser_request("GET", host + "/forum/index.php")
                        except Exception as exc:
                            last_error = sanitize_text(exc, 200)
                            break
                        finally:
                            self._close_browser()
                        continue
                    last_error = f"HTTP {resp.status}"
                    break
            raise IndexerError(f"RuTracker download failed: {last_error}")
