"""Управляемый Chromium (headful под Xvfb, CDP) и логика сессий/запросов."""

from __future__ import annotations

import base64
import json
import os
import shlex
import signal
import subprocess
import threading
import time
import urllib.request
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from .cdp import CDPClient, CDPError, CDPTimeout, WebSocketError
from .challenge import (
    TargetTracker,
    WidgetState,
    find_turnstile_widget,
    get_target_info,
    human_click,
    is_challenge_state,
)
from .config import Config
from .logging_utils import Logger, sanitize_text
from .proxy import EgressChecker, LocalProxyBridge, ProxyError
from .security import build_post_form_expression, sanitize_url_for_log
from .sessions import DEFAULT_SESSION_ID, SessionError, SessionState, SessionStore


class BrowserError(Exception):
    pass


class ChallengeFailed(BrowserError):
    def __init__(
        self,
        stage: str,
        title: str = "",
        cf_ray: str = "",
        diagnostic: str = "",
        message: str = "",
    ):
        self.stage = stage
        self.title = title
        self.cf_ray = cf_ray
        self.diagnostic = diagnostic
        msg = message or (
            f"Error solving the challenge: timeout (stage={stage}"
            + (f", title={sanitize_text(title, 120)}" if title else "")
            + (f", cf_ray={cf_ray}" if cf_ray else "")
            + ")"
        )
        super().__init__(msg)


class RequestTimeout(BrowserError):
    pass


def parse_screen(screen: str) -> tuple[int, int, int]:
    parts = screen.lower().split("x")
    if len(parts) != 3:
        return 1920, 1080, 24
    try:
        return int(parts[0]), int(parts[1]), int(parts[2])
    except ValueError:
        return 1920, 1080, 24


class XvfbManager:
    def __init__(self, config: Config, logger: Logger):
        self.config = config
        self.logger = logger
        self._proc: subprocess.Popen | None = None
        self._lock = threading.Lock()
        self._log_path = os.path.join(config.data_dir, "logs", "xvfb.log")
        os.makedirs(os.path.dirname(self._log_path), mode=0o700, exist_ok=True)
        num = config.display[1:].split(".")[0]
        self._socket_path = f"/tmp/.X11-unix/X{num}"

    def ensure(self) -> None:
        with self._lock:
            if self._proc is not None and self._proc.poll() is None and os.path.exists(
                self._socket_path
            ):
                return
            self._stop_locked()
            try:
                if os.path.exists(self._socket_path):
                    os.unlink(self._socket_path)
            except OSError:
                pass
            try:
                log_fh = open(self._log_path, "ab")
            except OSError:
                log_fh = subprocess.DEVNULL  # type: ignore[assignment]
            try:
                self._proc = subprocess.Popen(
                    [
                        "Xvfb",
                        self.config.display,
                        "-screen",
                        "0",
                        self.config.xvfb,
                        "-nolisten",
                        "tcp",
                        "-ac",
                        "-br",
                    ],
                    stdout=log_fh,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )
            finally:
                if log_fh is not subprocess.DEVNULL:
                    try:
                        log_fh.close()
                    except Exception:
                        pass
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                if self._proc.poll() is not None:
                    break
                if os.path.exists(self._socket_path):
                    return
                time.sleep(0.05)
            rc = self._proc.poll()
            self._stop_locked()
            raise BrowserError(f"Xvfb failed to start (display {self.config.display}, rc={rc})")

    def _stop_locked(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except Exception:
                try:
                    proc.terminate()
                except Exception:
                    pass
            try:
                proc.wait(timeout=2)
            except Exception:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except Exception:
                    pass
                try:
                    proc.wait(timeout=1)
                except Exception:
                    pass

    def stop(self) -> None:
        with self._lock:
            self._stop_locked()


def clean_accept_language(value: str) -> str:
    """Убирает q-веса: navigator.languages не должен содержать «;q=0.9»."""
    langs: list[str] = []
    for part in (value or "").split(","):
        lang = part.split(";", 1)[0].strip()
        if lang and lang not in langs:
            langs.append(lang)
    return ",".join(langs) or "ru-RU,ru,en-US,en"


PREFERENCES = {
    "webrtc": {
        "ip_handling_policy": "disable_non_proxied_udp",
        "multiple_routes_enabled": False,
        "nonproxied_udp_enabled": False,
    },
    "intl": {
        "accept_languages": "ru-RU,ru,en-US,en",
        "selected_languages": "ru-RU,ru,en-US,en",
    },
    "profile": {
        "default_content_setting_values": {
            "notifications": 2,
            "geolocation": 2,
            "media_stream_mic": 2,
            "media_stream_camera": 2,
        },
        "exit_type": "Normal",
        "exited_cleanly": True,
    },
    "translate": {"enabled": False},
}


def _write_preferences(profile_dir: str, config: Config) -> None:
    default_dir = os.path.join(profile_dir, "Default")
    os.makedirs(default_dir, mode=0o700, exist_ok=True)
    path = os.path.join(default_dir, "Preferences")
    prefs: dict[str, Any] = {}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            loaded = json.load(fh)
            if isinstance(loaded, dict):
                prefs = loaded
    except Exception:
        prefs = {}
    for key, value in PREFERENCES.items():
        if isinstance(value, dict) and isinstance(prefs.get(key), dict):
            merged = dict(value)
            merged.update(prefs[key])
            # жёстко фиксируем anti-leak настройки
            if key == "webrtc":
                merged.update(value)
            if key == "intl":
                clean = clean_accept_language(config.accept_language)
                merged.update(
                    {
                        "accept_languages": clean,
                        "selected_languages": clean,
                    }
                )
            prefs[key] = merged
        else:
            prefs[key] = value
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(prefs, fh, ensure_ascii=False, separators=(",", ":"))
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def normalize_cookie(c: dict) -> dict:
    secure = bool(c.get("secure", False))
    expires = c.get("expires")
    try:
        expires_f = float(expires) if expires is not None else 0.0
    except (TypeError, ValueError):
        expires_f = 0.0
    if expires_f <= 0:
        expires_out: int | float = 0
    else:
        expires_out = int(expires_f)
    same_site = c.get("sameSite")
    if same_site not in ("None", "Lax", "Strict"):
        same_site = "None" if secure else "Lax"
    name = str(c.get("name", ""))
    value = str(c.get("value", ""))
    return {
        "name": name,
        "value": value,
        "domain": str(c.get("domain", "")),
        "path": str(c.get("path", "/") or "/"),
        "httpOnly": bool(c.get("httpOnly", False)),
        "secure": secure,
        "expires": expires_out,
        # FlareSolverrSharp (.NET) читает поле "expiry"/"size"/"session"
        "expiry": expires_out,
        "size": len(name) + len(value),
        "session": bool(expires_out == 0),
        "sameSite": same_site,
    }


def cookie_for_cdp(c: dict) -> dict | None:
    name = str(c.get("name", ""))
    value = str(c.get("value", ""))
    if not name:
        return None
    out: dict[str, Any] = {
        "name": name,
        "value": value,
        "path": str(c.get("path", "/") or "/"),
        "secure": bool(c.get("secure", False)),
        "httpOnly": bool(c.get("httpOnly", False)),
    }
    if c.get("domain"):
        out["domain"] = str(c["domain"])
    elif c.get("url"):
        out["url"] = str(c["url"])
    else:
        return None
    try:
        exp = float(c.get("expires") or 0)
        if exp > 0:
            out["expires"] = exp
    except (TypeError, ValueError):
        pass
    same_site = c.get("sameSite")
    if same_site in ("None", "Lax", "Strict"):
        if same_site == "None" and not out["secure"]:
            same_site = "Lax"
        out["sameSite"] = same_site
    return out


class ChromiumProcess:
    """Один процесс Chromium + CDP-соединение с его page target."""

    def __init__(
        self,
        config: Config,
        logger: Logger,
        metrics: Any = None,
        bridge_port: int | None = None,
    ):
        self.config = config
        self.logger = logger
        self.metrics = metrics
        self.bridge_port = bridge_port
        self.proc: subprocess.Popen | None = None
        self.conn: CDPClient | None = None
        self.tracker: TargetTracker | None = None
        self.main_frame_id: str | None = None
        self.page_target_id: str | None = None
        self.user_agent = ""
        self.main_response: dict[str, Any] | None = None
        self.loaded = False
        self.main_failed: str | None = None
        self._log_path = os.path.join(config.data_dir, "logs", "chromium.log")
        self._screen_w, self._screen_h, _ = parse_screen(config.xvfb)

    @property
    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None and self.conn is not None

    def launch(self, profile_dir: str, cookies: list[dict] | None = None) -> None:
        os.makedirs(profile_dir, mode=0o700, exist_ok=True)
        os.chmod(profile_dir, 0o700)
        _write_preferences(profile_dir, self.config)
        port_file = os.path.join(profile_dir, "DevToolsActivePort")
        try:
            if os.path.exists(port_file):
                os.unlink(port_file)
        except OSError:
            pass
        os.makedirs(os.path.dirname(self._log_path), mode=0o700, exist_ok=True)
        log_fh = open(self._log_path, "wb")
        args = [
            self.config.chrome_bin,
            f"--user-data-dir={profile_dir}",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
            "--disable-component-update",
            "--disable-sync",
            "--disable-default-apps",
            "--disable-domain-reliability",
            "--disable-breakpad",
            "--metrics-recording-only",
            "--disable-quic",
            "--no-pings",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--password-store=basic",
            "--no-sandbox",
            "--disable-dev-shm-usage",
            f"--window-size={self._screen_w},{self._screen_h}",
            "--window-position=0,0",
            f"--lang={self.config.locale}",
            f"--accept-lang={clean_accept_language(self.config.accept_language)}",
            # Chrome 156 при CDP-подключении выставляет navigator.webdriver=true;
            # этот флаг отключает AutomationControlled (не WebDriver-флаг автоматизации).
            "--disable-blink-features=AutomationControlled",
            "--ignore-gpu-blocklist",
            "--enable-webgl",
            "--use-gl=angle",
            "--use-angle=gl",
            "--remote-debugging-port=0",
            "about:blank",
        ]
        if self.bridge_port is not None:
            args.insert(1, f"--proxy-server=socks5://127.0.0.1:{self.bridge_port}")
        if self.config.chrome_extra_args:
            try:
                args.extend(shlex.split(self.config.chrome_extra_args))
            except ValueError:
                self.logger.warn("chrome_extra_args_invalid")
        env = os.environ.copy()
        env["DISPLAY"] = self.config.display
        env["TZ"] = self.config.timezone
        env["LANG"] = "ru_RU.UTF-8"
        env["LANGUAGE"] = "ru_RU"
        if self.config.software_gl:
            env["LIBGL_ALWAYS_SOFTWARE"] = "1"
            env.setdefault("GALLIUM_DRIVER", "llvmpipe")
        try:
            self.proc = subprocess.Popen(
                args,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=log_fh,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        finally:
            try:
                log_fh.close()
            except Exception:
                pass
        deadline = time.monotonic() + 20.0
        port: int | None = None
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise BrowserError(
                    f"Chromium exited during startup (rc={self.proc.returncode}); "
                    f"log: {self._log_path}"
                )
            try:
                with open(port_file, "r", encoding="utf-8") as fh:
                    lines = [ln.strip() for ln in fh.read().splitlines() if ln.strip()]
                if lines and lines[0].isdigit():
                    port = int(lines[0])
                    break
            except OSError:
                pass
            time.sleep(0.05)
        if port is None:
            self.close(kill_only=True)
            raise BrowserError("Chromium did not open CDP port in time")
        self._connect_page(port, deadline)
        self._init_page(cookies or [])
        if self.metrics:
            self.metrics.inc("browser_launches")

    def _http_json(self, port: int, path: str, timeout: float = 2.0):
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"http://127.0.0.1:{port}{path}", timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def _connect_page(self, port: int, deadline: float) -> None:
        entry = None
        while time.monotonic() < deadline:
            try:
                targets = self._http_json(port, "/json/list", timeout=1.5)
                pages = [t for t in targets if t.get("type") == "page"]
                if pages:
                    entry = pages[0]
                    break
            except Exception:
                pass
            if self.proc is not None and self.proc.poll() is not None:
                break
            time.sleep(0.1)
        if entry is None or not entry.get("webSocketDebuggerUrl"):
            self.close(kill_only=True)
            raise BrowserError("Chromium page target did not appear")
        self.page_target_id = entry.get("id")
        try:
            self.conn = CDPClient(entry["webSocketDebuggerUrl"], timeout=10)
        except Exception as exc:
            self.close(kill_only=True)
            raise BrowserError(f"CDP connect failed: {exc}") from exc
        self.tracker = TargetTracker(self.conn)

    def _init_page(self, cookies: list[dict]) -> None:
        assert self.conn is not None and self.tracker is not None
        self.conn.call("Page.enable", timeout=5)
        self.conn.call(
            "Network.enable",
            {"maxTotalBufferSize": 5000000, "maxResourceBufferSize": 1000000},
            timeout=5,
        )
        tree = self.conn.call("Page.getFrameTree", timeout=5)
        self.main_frame_id = (((tree.get("frameTree") or {}).get("frame") or {}).get("id"))
        try:
            ver = self.conn.call("Browser.getVersion", timeout=3)
            self.user_agent = str(ver.get("userAgent") or "")
        except (CDPError, CDPTimeout):
            self.user_agent = ""
        if not self.user_agent:
            try:
                res = self.conn.call(
                    "Runtime.evaluate",
                    {"expression": "navigator.userAgent", "returnByValue": True},
                    timeout=3,
                )
                self.user_agent = str((res.get("result") or {}).get("value") or "")
            except (CDPError, CDPTimeout):
                self.user_agent = ""
        if self.user_agent:
            try:
                self.conn.call(
                    "Network.setUserAgentOverride",
                    {
                        "userAgent": self.user_agent,
                        "acceptLanguage": clean_accept_language(self.config.accept_language),
                    },
                    timeout=3,
                )
            except (CDPError, CDPTimeout):
                pass
        for method, params in (
            ("Emulation.setLocaleOverride", {"locale": self.config.locale}),
            ("Emulation.setTimezoneOverride", {"timezoneId": self.config.timezone}),
        ):
            try:
                self.conn.call(method, params, timeout=3)
            except (CDPError, CDPTimeout):
                pass
        self.tracker.enable()
        if cookies:
            self.set_cookies(cookies)
        try:
            self.conn.call("Page.bringToFront", timeout=3)
        except (CDPError, CDPTimeout):
            pass

    # ------------------------------------------------------------ navigation

    def _reset_nav_state(self) -> None:
        if self.tracker:
            self.tracker.process_events()
        if self.conn:
            self.conn.clear_events()
        self.main_response = None
        self.main_failed = None
        self.loaded = False

    def _handle_event(self, ev: dict) -> None:
        method = ev.get("method")
        params = ev.get("params") or {}
        if method == "Network.responseReceived":
            if params.get("type") != "Document":
                return
            frame_id = params.get("frameId")
            if self.main_frame_id and frame_id and frame_id != self.main_frame_id:
                return
            resp = params.get("response") or {}
            self.main_response = {
                "url": resp.get("url", ""),
                "status": int(resp.get("status") or 0),
                "headers": dict(resp.get("headers") or {}),
                "mimeType": resp.get("mimeType", ""),
                "protocol": resp.get("protocol", ""),
            }
            self.loaded = False
        elif method == "Network.requestWillBeSent":
            redirect = params.get("redirectResponse")
            if (
                redirect
                and params.get("type") == "Document"
                and (not self.main_frame_id or params.get("frameId") == self.main_frame_id)
            ):
                self.main_response = {
                    "url": redirect.get("url", ""),
                    "status": int(redirect.get("status") or 0),
                    "headers": dict(redirect.get("headers") or {}),
                    "mimeType": redirect.get("mimeType", ""),
                    "protocol": redirect.get("protocol", ""),
                }
                self.loaded = False
        elif method == "Page.loadEventFired":
            self.loaded = True
        elif method == "Page.frameStoppedLoading":
            if not self.main_frame_id or params.get("frameId") == self.main_frame_id:
                self.loaded = True
        elif method == "Page.frameNavigated":
            frame = params.get("frame") or {}
            if not frame.get("parentId") and frame.get("id"):
                self.main_frame_id = frame["id"]
        elif method == "Network.loadingFailed":
            if (
                params.get("type") == "Document"
                and (not self.main_frame_id or params.get("frameId") == self.main_frame_id)
                and not params.get("canceled")
            ):
                self.main_failed = str(params.get("errorText") or "loading failed")

    def pump_events(self, timeout: float = 0.0) -> bool:
        """Читает/обрабатывает события без JS-опроса. True если что-то обработано."""
        if self.conn is None:
            return False
        end = time.monotonic() + max(0.0, timeout)
        processed = False
        if self.tracker:
            self.tracker.process_events()
        while self.conn.events and time.monotonic() < end:
            ev = self.conn.events.popleft()
            self._handle_event(ev)
            processed = True
        if processed or timeout <= 0:
            return processed
        remaining = end - time.monotonic()
        if remaining <= 0:
            return processed
        try:
            ev = self.conn.next_event(remaining)
        except (CDPTimeout, CDPError, WebSocketError, OSError):
            return processed
        if str(ev.get("method", "")).startswith("Target."):
            self.conn.events.append(ev)
            if self.tracker:
                self.tracker.process_events()
        else:
            self._handle_event(ev)
        processed = True
        # доберём уже накопившиеся события
        while self.conn.events and time.monotonic() < end:
            ev = self.conn.events.popleft()
            self._handle_event(ev)
        return processed

    def _wait_navigation(self, nav_start: float, deadline: float) -> dict[str, Any] | None:
        challenge_early = False
        while True:
            now = time.monotonic()
            if now >= deadline:
                break
            if self.main_failed:
                err = self.main_failed
                self.main_failed = None
                raise BrowserError(f"Navigation failed: {sanitize_text(err, 160)}")
            if self.main_response is not None:
                headers = {
                    str(k).lower(): str(v) for k, v in self.main_response.get("headers", {}).items()
                }
                if (
                    self.main_response.get("status") in (403, 429, 503)
                    and "challenge" in headers.get("cf-mitigated", "").lower()
                ):
                    challenge_early = True
            if self.loaded and self.main_response is not None:
                break
            if challenge_early and now - nav_start > 2.0:
                # не ждём полной загрузки challenge-страницы — начинаем решать
                break
            self.pump_events(min(0.25, max(0.0, deadline - now)))
        if self.main_response is None:
            raise BrowserError(f"Navigation timeout after {deadline - nav_start:.1f}s")
        return self.main_response

    def navigate_get(self, url: str, deadline: float) -> dict[str, Any] | None:
        assert self.conn is not None
        self._reset_nav_state()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RequestTimeout("Request timed out before navigation")
        if url == "about:blank":
            try:
                self.conn.call(
                    "Page.navigate", {"url": "about:blank"}, timeout=min(5.0, remaining)
                )
            except (CDPError, CDPTimeout):
                pass
            # у about:blank может не быть сетевого ответа/события load
            wait_until = min(deadline, time.monotonic() + 2.0)
            while time.monotonic() < wait_until and not self.loaded:
                self.pump_events(0.05)
            synthetic = {"url": "about:blank", "status": 200, "headers": {}}
            self.main_response = synthetic
            self.loaded = True
            return synthetic
        try:
            res = self.conn.call(
                "Page.navigate", {"url": url}, timeout=min(10.0, max(0.5, remaining))
            )
        except CDPTimeout as exc:
            raise RequestTimeout("Navigation command timed out") from exc
        if res.get("errorText"):
            raise BrowserError(f"Navigation failed: {sanitize_text(res['errorText'], 160)}")
        if res.get("frameId") and not self.main_frame_id:
            self.main_frame_id = res["frameId"]
        nav_start = time.monotonic()
        return self._wait_navigation(nav_start, deadline)

    def reload(self, deadline: float) -> dict[str, Any] | None:
        assert self.conn is not None
        self._reset_nav_state()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RequestTimeout("Request timed out before reload")
        try:
            self.conn.call("Page.reload", {"ignoreCache": False}, timeout=min(10.0, remaining))
        except CDPTimeout as exc:
            raise RequestTimeout("Reload timed out") from exc
        return self._wait_navigation(time.monotonic(), deadline)

    def submit_post(
        self, url: str, fields: list[tuple[str, str]], deadline: float
    ) -> dict[str, Any] | None:
        assert self.conn is not None
        blank_deadline = min(deadline, time.monotonic() + 8.0)
        if blank_deadline <= time.monotonic():
            raise RequestTimeout("Request timed out before form submission")
        self.navigate_get("about:blank", blank_deadline)
        self._reset_nav_state()
        expr = build_post_form_expression(url, fields)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RequestTimeout("Request timed out before form submission")
        try:
            res = self.conn.call(
                "Runtime.evaluate",
                {"expression": expr, "returnByValue": True},
                timeout=min(5.0, remaining),
            )
        except CDPTimeout as exc:
            raise RequestTimeout("Form submission command timed out") from exc
        if res.get("exceptionDetails"):
            desc = str((res["exceptionDetails"].get("exception") or {}).get("description") or "")
            raise BrowserError(f"Form submission failed: {sanitize_text(desc, 160)}")
        return self._wait_navigation(time.monotonic(), deadline)

    # ------------------------------------------------------------ page data

    def target_info(self) -> dict[str, Any]:
        if self.tracker:
            self.tracker.process_events()
        if self.conn is None:
            return {}
        return get_target_info(self.conn, self.page_target_id)

    def set_extra_headers(self, headers: dict[str, str]) -> None:
        if self.conn is None:
            return
        try:
            self.conn.call("Network.setExtraHTTPHeaders", {"headers": headers}, timeout=3)
        except (CDPError, CDPTimeout):
            pass

    def set_cookies(self, cookies: list[dict]) -> None:
        if self.conn is None or not cookies:
            return
        cdp_cookies = [c for c in (cookie_for_cdp(c) for c in cookies) if c]
        if not cdp_cookies:
            return
        try:
            self.conn.call("Network.setCookies", {"cookies": cdp_cookies}, timeout=5)
        except (CDPError, CDPTimeout):
            for c in cdp_cookies:
                try:
                    self.conn.call("Network.setCookies", {"cookies": [c]}, timeout=2)
                except (CDPError, CDPTimeout):
                    pass

    def get_cookies(self) -> list[dict]:
        if self.conn is None:
            return []
        try:
            res = self.conn.call("Network.getAllCookies", timeout=5)
        except (CDPError, CDPTimeout):
            return []
        return [normalize_cookie(c) for c in (res.get("cookies") or [])]

    def delete_cookies_named(self, name: str) -> None:
        if self.conn is None:
            return
        try:
            res = self.conn.call("Network.getAllCookies", timeout=5)
        except (CDPError, CDPTimeout):
            return
        for c in res.get("cookies") or []:
            if str(c.get("name", "")) == name:
                try:
                    self.conn.call(
                        "Network.deleteCookies",
                        {
                            "name": name,
                            "domain": c.get("domain", ""),
                            "path": c.get("path", "/"),
                        },
                        timeout=3,
                    )
                except (CDPError, CDPTimeout):
                    pass

    def get_url(self) -> str:
        if self.conn is not None:
            try:
                res = self.conn.call("Page.getNavigationHistory", timeout=3)
                entries = res.get("entries") or []
                idx = int(res.get("currentIndex") or 0)
                if 0 <= idx < len(entries):
                    url = entries[idx].get("url")
                    if url:
                        return str(url)
            except (CDPError, CDPTimeout):
                pass
        info = self.target_info()
        return str(info.get("url") or "")

    def get_html(self) -> str:
        if self.conn is None:
            return ""
        try:
            doc = self.conn.call("DOM.getDocument", {"depth": 0}, timeout=6)
            root = doc.get("root") or {}
            node_id = root.get("nodeId")
            if node_id:
                res = self.conn.call("DOM.getOuterHTML", {"nodeId": node_id}, timeout=10)
                html = str(res.get("outerHTML") or "")
                if html:
                    low = html.lstrip().lower()
                    if low.startswith("<html"):
                        html = "<!DOCTYPE html>\n" + html
                    return html
        except (CDPError, CDPTimeout):
            pass
        try:
            res = self.conn.call(
                "Runtime.evaluate",
                {
                    "expression": (
                        "(document.doctype ? '<!DOCTYPE ' + document.doctype.name + '>\\n' : '')"
                        " + (document.documentElement ? document.documentElement.outerHTML : '')"
                    ),
                    "returnByValue": True,
                },
                timeout=8,
            )
            return str((res.get("result") or {}).get("value") or "")
        except (CDPError, CDPTimeout):
            return ""

    def capture_screenshot(self) -> str:
        if self.conn is None:
            return ""
        try:
            res = self.conn.call(
                "Page.captureScreenshot", {"format": "png", "fromSurface": True}, timeout=8
            )
            return str(res.get("data") or "")
        except (CDPError, CDPTimeout):
            return ""

    def close(self, kill_only: bool = False) -> None:
        conn = self.conn
        self.conn = None
        if conn is not None:
            if not kill_only:
                try:
                    conn.call("Browser.close", timeout=2)
                except Exception:
                    pass
            try:
                conn.close()
            except Exception:
                pass
        proc = self.proc
        self.proc = None
        if proc is not None:
            if proc.poll() is None:
                if not kill_only:
                    try:
                        proc.wait(timeout=4)
                    except Exception:
                        pass
                if proc.poll() is None:
                    try:
                        os.killpg(proc.pid, signal.SIGTERM)
                    except Exception:
                        try:
                            proc.terminate()
                        except Exception:
                            pass
                    try:
                        proc.wait(timeout=3)
                    except Exception:
                        try:
                            os.killpg(proc.pid, signal.SIGKILL)
                        except Exception:
                            try:
                                proc.kill()
                            except Exception:
                                pass
                        try:
                            proc.wait(timeout=2)
                        except Exception:
                            pass


def _cf_ray(response: dict | None) -> str:
    if not response:
        return ""
    for k, v in (response.get("headers") or {}).items():
        if str(k).lower() == "cf-ray":
            return str(v)
    return ""


def solve_challenge(
    browser: ChromiumProcess,
    config: Config,
    deadline: float,
    logger: Logger,
    metrics: Any = None,
) -> bool:
    """Ждёт исчезновения challenge; один раз кликает Turnstile при необходимости."""
    start = time.monotonic()
    first_discovery = start + config.challenge_quiet_s
    next_discovery = first_discovery
    discoveries = 0
    max_discoveries = 10
    clicked = False
    stage = "challenge_wait"
    last_title = ""
    last_ray = ""

    while True:
        now = time.monotonic()
        remaining = deadline - now
        if remaining <= 0:
            raise ChallengeFailed(stage=stage, title=last_title, cf_ray=last_ray)
        info = browser.target_info()
        last_title = str(info.get("title") or "")
        last_ray = _cf_ray(browser.main_response) or last_ray
        attached = browser.tracker.iframe_targets() if browser.tracker else []
        challenge = is_challenge_state(browser.main_response, info, attached)
        if not challenge:
            url = str(info.get("url") or "")
            if url and url != "about:blank":
                if metrics:
                    metrics.inc("challenge_solved")
                return True
        now = time.monotonic()
        if not clicked and discoveries < max_discoveries and now >= next_discovery:
            stage = "turnstile_discovery"
            widget = find_turnstile_widget(browser.conn, browser.tracker, browser.main_frame_id)
            discoveries += 1
            next_discovery = now + config.challenge_discovery_interval_s
            if widget.success:
                stage = "turnstile_success_wait"
            elif widget.present and widget.click and not widget.verifying:
                # Turnstile сначала показывает загрузку/автопроверку: клик по
                # запасной области iframe до появления чекбокса бесполезен.
                fallback = widget.source.endswith("-region")
                if fallback and (now - start) < config.challenge_fallback_click_s:
                    stage = "turnstile_wait_ready"
                else:
                    stage = "turnstile_click"
                    assert browser.conn is not None
                    x, y = widget.click
                    human_click(
                        browser.conn,
                        x,
                        y,
                        screen_w=browser._screen_w,
                        screen_h=browser._screen_h,
                    )
                    clicked = True
                    logger.info(
                        "challenge_click",
                        x=round(x, 1),
                        y=round(y, 1),
                        source=widget.source,
                    )
                    stage = "verifying_wait"
            elif widget.present and widget.verifying:
                stage = "verifying_wait"
        browser.pump_events(min(0.4, max(0.05, deadline - time.monotonic())))


class BrowserManager:
    """Единственный активный Chromium, сессии/профили, ретраи и диагностика."""

    def __init__(self, config: Config, logger: Logger, metrics: Any = None):
        self.config = config
        self.logger = logger
        self.metrics = metrics
        os.makedirs(config.data_dir, mode=0o700, exist_ok=True)
        os.makedirs(config.profile_root, mode=0o700, exist_ok=True)
        os.makedirs(config.diagnostics_dir, mode=0o700, exist_ok=True)
        self.store = SessionStore(config, logger)
        self.xvfb = XvfbManager(config, logger)
        self.egress = EgressChecker(
            proxy_url=config.proxy_url,
            username=config.proxy_username,
            password=config.proxy_password,
            require_warp=config.require_warp,
            trace_url=config.warp_trace_url,
            expected_ip=config.warp_expected_ip,
            expected_ip_prefix=config.warp_expected_ip_prefix,
            allow_direct=config.allow_direct,
        )
        self._bridge: LocalProxyBridge | None = None
        self._browser: ChromiumProcess | None = None
        self._active_session: str | None = None
        self._lock = threading.RLock()
        self._last_nav = 0.0
        self._stop = threading.Event()
        self._janitor: threading.Thread | None = None

    # ------------------------------------------------------------ lifecycle

    def start(self) -> None:
        self._stop.clear()
        self._janitor = threading.Thread(
            target=self._janitor_loop, name="tailorr-session-janitor", daemon=True
        )
        self._janitor.start()

    def stop(self) -> None:
        self._stop.set()
        if self._janitor is not None:
            self._janitor.join(timeout=2)
            self._janitor = None
        with self._lock:
            self._close_active(wipe_profile=False)
            if self._bridge is not None:
                self._bridge.stop()
                self._bridge = None
            self.xvfb.stop()

    def _janitor_loop(self) -> None:
        while not self._stop.wait(15.0):
            try:
                expired = self.store.expired()
                if not expired:
                    continue
                with self._lock:
                    if self._active_session in expired:
                        session = None
                        try:
                            session = self.store.get(self._active_session)
                        except SessionError:
                            pass
                        self._close_active(wipe_profile=False)
                    for sid in expired:
                        self.store.destroy(sid)
                        self.logger.info("session_expired", session=sid)
            except Exception as exc:
                self.logger.warn("janitor_error", error=sanitize_text(exc, 200))

    def close_browser(self) -> None:
        """Закрыть Chromium/Xvfb после решения challenge/логина.

        Держать headful Chromium с программным GL в фоне нельзя: его GPU-процесс
        постоянно жрёт ~100% ядра. Профиль и cookies остаются в хранилище сессий,
        при следующем challenge браузер поднимется заново.
        """
        with self._lock:
            self._close_active(wipe_profile=False)
            try:
                self.xvfb.stop()
            except Exception:
                pass
            # Chromium-zygote после закрытия браузера переподчиняются PID 1
            # (нашему python) и могут остаться зомби — подбираем их.
            for _ in range(16):
                try:
                    pid, _status = os.waitpid(-1, os.WNOHANG)
                except ChildProcessError:
                    break
                except Exception:
                    break
                if pid == 0:
                    break

    def _ensure_bridge(self) -> int | None:
        if self.config.allow_direct or self.egress.proxy is None:
            return None
        if self._bridge is None:
            self._bridge = LocalProxyBridge(self.egress.proxy)
        return self._bridge.start()

    def _close_active(self, wipe_profile: bool, session: SessionState | None = None) -> None:
        browser = self._browser
        self._browser = None
        active_session_id = self._active_session
        self._active_session = None
        if browser is not None:
            try:
                browser.close()
            except Exception:
                pass
        if wipe_profile:
            if session is None and active_session_id is not None:
                try:
                    session = self.store.get(active_session_id)
                except SessionError:
                    session = None
            if session is not None:
                self.store.wipe_profile_dir(session)

    def _ensure_browser(self, session: SessionState) -> ChromiumProcess:
        with self._lock:
            if (
                self._browser is not None
                and self._browser.alive
                and self._active_session == session.session_id
            ):
                return self._browser
            if self._browser is not None:
                self._close_active(wipe_profile=False)
            self.xvfb.ensure()
            bridge_port = self._ensure_bridge()
            browser = ChromiumProcess(
                self.config, self.logger, metrics=self.metrics, bridge_port=bridge_port
            )
            try:
                browser.launch(session.profile_dir, cookies=list(session.cookies))
            except Exception:
                try:
                    browser.close(kill_only=True)
                except Exception:
                    pass
                raise
            self._browser = browser
            self._active_session = session.session_id
            self.logger.info(
                "browser_started",
                session=session.session_id,
                profile="fresh" if not session.cookies else "restored",
            )
            return browser

    # ------------------------------------------------------------ sessions API

    def create_session(self, session_id: str | None) -> tuple[str, bool]:
        with self._lock:
            state, fresh = self.store.create(session_id)
            return state.session_id, fresh

    def list_sessions(self) -> list[str]:
        return self.store.list_ids()

    def destroy_session(self, session_id: str | None) -> bool:
        with self._lock:
            if session_id:
                if self._active_session == session_id:
                    self._close_active(wipe_profile=False)
                return self.store.destroy(session_id)
            removed = self.store.destroy_all_named()
            if self._active_session in removed:
                self._close_active(wipe_profile=False)
            return bool(removed)

    # ------------------------------------------------------------ request

    def _before_navigation(self, deadline: float) -> None:
        interval = self.config.min_request_interval_s
        now = time.monotonic()
        if interval > 0 and self._last_nav > 0:
            wait = self._last_nav + interval - now
            if wait > 0:
                remaining = deadline - now
                if wait > remaining:
                    raise RequestTimeout("Timed out waiting for request interval.")
                self.logger.debug("rate_limit_wait", seconds=round(wait, 2))
                time.sleep(wait)
        if time.monotonic() >= deadline:
            raise RequestTimeout("Request timed out before navigation")
        self._last_nav = time.monotonic()

    def _save_diagnostic(
        self,
        browser: ChromiumProcess | None,
        stage: str,
        title: str,
        cf_ray: str,
        url: str = "",
    ) -> str:
        if not self.config.screenshot_on_error:
            return ""
        ts = time.strftime("%Y%m%d-%H%M%S")
        base = os.path.join(self.config.diagnostics_dir, f"challenge-{ts}-{stage}")
        meta = {
            "timestamp": ts,
            "stage": stage,
            "title": title,
            "cf_ray": cf_ray,
            "url": sanitize_url_for_log(url) if url else "",
        }
        try:
            if browser is not None and browser.alive:
                b64 = browser.capture_screenshot()
                if b64:
                    with open(base + ".png", "wb") as fh:
                        fh.write(base64.b64decode(b64))
                    os.chmod(base + ".png", 0o600)
                    meta["screenshot"] = os.path.basename(base) + ".png"
            with open(base + ".json", "w", encoding="utf-8") as fh:
                json.dump(meta, fh, ensure_ascii=False, indent=2)
            os.chmod(base + ".json", 0o600)
            self.logger.info("challenge_diagnostic_saved", file=os.path.basename(base) + ".json")
            return base
        except Exception as exc:
            self.logger.warn("diagnostic_save_failed", error=sanitize_text(exc, 160))
            return ""

    def _run_attempt(
        self,
        request: dict[str, Any],
        session: SessionState,
        browser: ChromiumProcess,
        deadline: float,
    ) -> dict[str, Any]:
        url = request["url"]
        method = request["method"]
        headers = request.get("headers") or {}
        cookies = request.get("cookies") or []
        browser.set_extra_headers(headers or {})
        if cookies:
            browser.set_cookies(cookies)
        had_clearance = any(
            str(c.get("name", "")).lower() == "cf_clearance" for c in session.cookies
        )
        self._before_navigation(deadline)

        if method == "POST":
            response = browser.submit_post(url, request["post_data"], deadline)
        else:
            response = browser.navigate_get(url, deadline)

        info = browser.target_info()
        attached = browser.tracker.iframe_targets() if browser.tracker else []
        if had_clearance and is_challenge_state(response, info, attached):
            self.logger.warn("clearance_invalidated", session=session.session_id)
            browser.delete_cookies_named("cf_clearance")
            self.store.invalidate_clearance(session)
            remaining = deadline - time.monotonic()
            if remaining <= self.config.clearance_backoff_s:
                raise RequestTimeout("Request timed out after clearance invalidation")
            time.sleep(self.config.clearance_backoff_s)
            response = browser.reload(deadline)
            info = browser.target_info()
            attached = browser.tracker.iframe_targets() if browser.tracker else []

        challenge_found = is_challenge_state(response, info, attached)
        if challenge_found:
            if self.metrics:
                self.metrics.inc("challenge_detected")
            try:
                solve_challenge(browser, self.config, deadline, self.logger, self.metrics)
            except ChallengeFailed as exc:
                exc.diagnostic = self._save_diagnostic(
                    browser, exc.stage, exc.title, exc.cf_ray, url
                )
                raise
            message = "Challenge solved!"
            # после решения ждём загрузку итоговой страницы (недолго)
            load_deadline = min(deadline, time.monotonic() + 5.0)
            while time.monotonic() < load_deadline and not browser.loaded:
                browser.pump_events(0.1)
            final_info = browser.target_info()
            final_attached = browser.tracker.iframe_targets() if browser.tracker else []
            if is_challenge_state(browser.main_response, final_info, final_attached):
                ray = _cf_ray(browser.main_response)
                title = str(final_info.get("title") or "")
                diag = self._save_diagnostic(browser, "challenge_still_present", title, ray, url)
                raise ChallengeFailed(
                    "challenge_still_present", title=title, cf_ray=ray, diagnostic=diag
                )
        else:
            message = "Challenge not detected!"

        wait_seconds = float(request.get("wait_seconds") or 0.0)
        if wait_seconds > 0:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RequestTimeout("Request timed out before waitInSeconds")
            time.sleep(min(wait_seconds, remaining))
            if time.monotonic() >= deadline and wait_seconds > remaining:
                raise RequestTimeout("Request timed out during waitInSeconds")

        browser.pump_events(0)
        final_url = browser.get_url() or url
        final_response = browser.main_response or response or {}
        status = int(final_response.get("status") or 200)
        resp_headers = {
            str(k): str(v) for k, v in (final_response.get("headers") or {}).items()
        }
        cookies_now = browser.get_cookies()
        return_only_cookies = bool(request.get("return_only_cookies"))
        solution: dict[str, Any] = {
            "url": final_url,
            "status": status,
            "headers": {} if return_only_cookies else resp_headers,
            "response": "" if return_only_cookies else browser.get_html(),
            "cookies": cookies_now,
            "userAgent": browser.user_agent,
        }
        if request.get("return_screenshot"):
            solution["screenshot"] = browser.capture_screenshot()
        return {
            "message": message,
            "solution": solution,
            "cookies_state": cookies_now,
            "user_agent": browser.user_agent,
        }

    def perform_request(self, request: dict[str, Any], deadline: float) -> dict[str, Any]:
        with self._lock:
            try:
                egress = self.egress.check()
                self.logger.debug(
                    "egress_ok", ip=egress.ip, warp=egress.warp, colo=egress.colo
                )
            except ProxyError as exc:
                if self.metrics:
                    self.metrics.inc("egress_failures")
                self.logger.error("egress_unavailable", error=sanitize_text(exc, 300))
                raise BrowserError(f"Egress unavailable: {sanitize_text(exc, 200)}") from exc
            try:
                session = self.store.get(request.get("session_id"), create_default=True)
            except SessionError as exc:
                raise BrowserError(str(exc)) from exc

            attempts = 0
            max_attempts = max(1, self.config.max_timeout_attempts)
            while True:
                attempts += 1
                browser: ChromiumProcess | None = None
                try:
                    browser = self._ensure_browser(session)
                    result = self._run_attempt(request, session, browser, deadline)
                    session.cookies = list(result.pop("cookies_state"))
                    session.user_agent = str(result.get("user_agent") or "")
                    session.last_used = time.time()
                    self.store.save(session)
                    return result
                except ChallengeFailed as exc:
                    if self.metrics:
                        self.metrics.inc("challenge_failed")
                    self.logger.warn(
                        "challenge_failed",
                        session=session.session_id,
                        attempt=attempts,
                        stage=exc.stage,
                        title=exc.title,
                        cf_ray=exc.cf_ray,
                        diagnostic=exc.diagnostic,
                    )
                    self.store.invalidate_clearance(session)
                    self._close_active(wipe_profile=True, session=session)
                    if attempts >= max_attempts:
                        raise BrowserError(str(exc)) from exc
                    remaining = deadline - time.monotonic()
                    if remaining <= self.config.challenge_retry_backoff_s:
                        raise BrowserError(str(exc)) from exc
                    time.sleep(self.config.challenge_retry_backoff_s)
                except RequestTimeout:
                    self._close_active(wipe_profile=True, session=session)
                    self.store.invalidate_clearance(session)
                    raise
                except BrowserError as exc:
                    if browser is not None and browser.alive:
                        self._save_diagnostic(
                            browser,
                            "browser_error",
                            "",
                            _cf_ray(browser.main_response),
                            request.get("url", ""),
                        )
                    self._close_active(wipe_profile=True, session=session)
                    self.store.invalidate_clearance(session)
                    raise
                except Exception as exc:
                    self.logger.warn(
                        "browser_unexpected_error", error=sanitize_text(exc, 300)
                    )
                    self._close_active(wipe_profile=True, session=session)
                    self.store.invalidate_clearance(session)
                    raise BrowserError(f"Browser error: {sanitize_text(exc, 200)}") from exc
