"""Конфигурация tailorr из переменных окружения."""

from __future__ import annotations

import os
from dataclasses import dataclass, field


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _env_int(name: str, default: int, minimum: int | None = None) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    value = int(raw)
    if minimum is not None and value < minimum:
        value = minimum
    return value


def _env_float(name: str, default: float, minimum: float | None = None) -> float:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    value = float(raw)
    if minimum is not None and value < minimum:
        value = minimum
    return value


def _env_list(name: str, default: list[str]) -> list[str]:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return list(default)
    return [item.strip().lower() for item in raw.split(",") if item.strip()]


@dataclass
class Config:
    # --- HTTP ---
    port: int = 9117
    log_level: str = "info"
    api_key: str = ""
    public_base_url: str = "http://localhost:9117"
    # --- трекеры ---
    rutracker_username: str = ""
    rutracker_password: str = ""
    rutracker_base_url: str = "https://rutracker.org"
    rutracker_fallback_url: str = "https://rutracker.net"
    rutor_base_url: str = "https://rutor.is"
    rutor_fallback_url: str = "https://rutor.info"
    rutracker_min_interval_s: float = 2.0
    rutor_min_interval_s: float = 0.4
    cache_ttl_s: int = 60
    warmup: bool = True
    # --- тайминги/очередь ---
    max_timeout_ms: int = 180000
    default_timeout_ms: int = 60000
    min_request_interval_s: float = 8.0
    session_idle_s: int = 0
    # --- браузер ---
    chrome_bin: str = "/usr/bin/chromium"
    display: str = ":99"
    xvfb: str = "1920x1080x24"
    locale: str = "ru-RU"
    accept_language: str = "ru-RU,ru,en-US,en"
    timezone: str = "Europe/Moscow"
    # --- egress ---
    # Пустой PROXY_URL — прямой egress; WARP/прокси опциональны.
    proxy_url: str = ""
    proxy_username: str = ""
    proxy_password: str = ""
    require_warp: bool = False
    warp_trace_url: str = "https://www.cloudflare.com/cdn-cgi/trace"
    warp_expected_ip: str = ""
    warp_expected_ip_prefix: str = ""
    # --- безопасность/хосты ---
    allowed_hosts: list[str] = field(
        default_factory=lambda: [
            "rutracker.org",
            "rutracker.net",
            "rutor.is",
            "rutor.info",
            "d.rutor.info",
        ]
    )
    screenshot_on_error: bool = True
    # --- файлы/сессии ---
    data_dir: str = "/var/lib/tailorr"
    # --- challenge ---
    challenge_quiet_s: float = 28.0
    challenge_discovery_interval_s: float = 3.0
    challenge_fallback_click_s: float = 15.0
    challenge_retry_backoff_s: float = 3.0
    clearance_backoff_s: float = 3.0
    navigation_timeout_s: float = 20.0
    max_timeout_attempts: int = 2
    # --- отладка ---
    chrome_extra_args: str = ""
    software_gl: bool = True

    @property
    def profile_root(self) -> str:
        return os.path.join(self.data_dir, "profiles")

    @property
    def diagnostics_dir(self) -> str:
        return os.path.join(self.data_dir, "diagnostics")

    @classmethod
    def from_env(cls) -> "Config":
        return cls(
            port=_env_int("PORT", 9117, 1),
            log_level=os.environ.get("LOG_LEVEL", "info").strip().lower() or "info",
            api_key=os.environ.get("API_KEY", "").strip(),
            public_base_url=(
                os.environ.get("PUBLIC_BASE_URL", "http://localhost:9117").strip().rstrip("/")
            ),
            rutracker_username=os.environ.get("RUTRACKER_USERNAME", ""),
            rutracker_password=os.environ.get("RUTRACKER_PASSWORD", ""),
            rutracker_base_url=(
                os.environ.get("RUTRACKER_BASE_URL", "https://rutracker.org").strip().rstrip("/")
            ),
            rutracker_fallback_url=(
                os.environ.get("RUTRACKER_FALLBACK_URL", "https://rutracker.net").strip().rstrip("/")
            ),
            rutor_base_url=(
                os.environ.get("RUTOR_BASE_URL", "https://rutor.is").strip().rstrip("/")
            ),
            rutor_fallback_url=(
                os.environ.get("RUTOR_FALLBACK_URL", "https://rutor.info").strip().rstrip("/")
            ),
            rutracker_min_interval_s=_env_float("RUTRACKER_MIN_INTERVAL_S", 2.0, 0.0),
            rutor_min_interval_s=_env_float("RUTOR_MIN_INTERVAL_S", 0.4, 0.0),
            cache_ttl_s=_env_int("CACHE_TTL_S", 60, 0),
            warmup=_env_bool("WARMUP", True),
            max_timeout_ms=_env_int("MAX_TIMEOUT_MS", 180000, 1000),
            default_timeout_ms=_env_int("DEFAULT_TIMEOUT_MS", 60000, 1000),
            min_request_interval_s=_env_float("MIN_REQUEST_INTERVAL_S", 8.0, 0.0),
            session_idle_s=_env_int("SESSION_IDLE_S", 0, 0),
            chrome_bin=os.environ.get("CHROME_BIN", "/usr/bin/chromium"),
            display=os.environ.get("DISPLAY", ":99").strip() or ":99",
            xvfb=os.environ.get("XVFB", "1920x1080x24").strip() or "1920x1080x24",
            locale=os.environ.get("LOCALE", "ru-RU").strip() or "ru-RU",
            accept_language=os.environ.get(
                "ACCEPT_LANGUAGE", "ru-RU,ru,en-US,en"
            ),
            timezone=os.environ.get("TZ", "Europe/Moscow").strip() or "Europe/Moscow",
            proxy_url=os.environ.get("PROXY_URL", "").strip(),
            proxy_username=os.environ.get("PROXY_USERNAME", ""),
            proxy_password=os.environ.get("PROXY_PASSWORD", ""),
            require_warp=_env_bool("REQUIRE_WARP", False),
            warp_trace_url=os.environ.get(
                "WARP_TRACE_URL", "https://www.cloudflare.com/cdn-cgi/trace"
            ).strip(),
            warp_expected_ip=os.environ.get("WARP_EXPECTED_IP", "").strip(),
            warp_expected_ip_prefix=os.environ.get("WARP_EXPECTED_IP_PREFIX", "").strip(),
            allowed_hosts=_env_list(
                "ALLOWED_HOSTS",
                ["rutracker.org", "rutracker.net", "rutor.is", "rutor.info", "d.rutor.info"],
            ),
            screenshot_on_error=_env_bool("SCREENSHOT_ON_ERROR", True),
            data_dir=os.environ.get("DATA_DIR", "/var/lib/tailorr").strip() or "/var/lib/tailorr",
            challenge_quiet_s=_env_float("CHALLENGE_QUIET_S", 28.0, 0.0),
            challenge_discovery_interval_s=_env_float(
                "CHALLENGE_DISCOVERY_INTERVAL_S", 3.0, 0.5
            ),
            challenge_fallback_click_s=_env_float("CHALLENGE_FALLBACK_CLICK_S", 15.0, 0.0),
            challenge_retry_backoff_s=_env_float("CHALLENGE_RETRY_BACKOFF_S", 3.0, 0.0),
            clearance_backoff_s=_env_float("CLEARANCE_BACKOFF_S", 3.0, 0.0),
            navigation_timeout_s=_env_float("NAVIGATION_TIMEOUT_S", 20.0, 1.0),
            max_timeout_attempts=_env_int("MAX_TIMEOUT_ATTEMPTS", 2, 1),
            chrome_extra_args=os.environ.get("CHROME_EXTRA_ARGS", "").strip(),
            software_gl=_env_bool("SOFTWARE_GL", True),
        )

    def validate(self) -> None:
        if not self.allowed_hosts:
            raise ValueError("ALLOWED_HOSTS пуст")
        if self.require_warp and not self.proxy_url:
            raise ValueError("REQUIRE_WARP=true, но PROXY_URL пуст — проверять WARP не через что")
        if self.default_timeout_ms > self.max_timeout_ms:
            self.default_timeout_ms = self.max_timeout_ms
        if not self.display.startswith(":") or not self.display[1:].split(".")[0].isdigit():
            raise ValueError(f"некорректный DISPLAY: {self.display!r}")
        parts = self.xvfb.lower().split("x")
        if len(parts) != 3 or not all(p.isdigit() for p in parts):
            raise ValueError(f"некорректный XVFB (ожидается WxHxD): {self.xvfb!r}")
