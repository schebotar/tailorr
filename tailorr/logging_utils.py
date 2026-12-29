"""Логирование без утечки секретов.

Формат строк: ``2026-12-26T12:00:00Z LEVEL event key=value ...``.
Уровни ERROR/FATAL/PANIC/CRIT сканирует stack-alert, поэтому ожидаемые сбои
challenge пишутся как WARN (`challenge_failed`), а не ERROR.
"""

from __future__ import annotations

import datetime as _dt
import json
import re
import sys
import threading
import time
from typing import Any

_SECRET_RE = re.compile(
    r"(?i)(login_password|password|passwd|pwd|pass|authorization|proxy-authorization|cookie)"
    r"(\s*[=:]\s*)([^&\s,;\"']+)"
)
_URL_CRED_RE = re.compile(r"(?P<scheme>[a-z][a-z0-9+.-]*://)(?P<user>[^/@\s:]+)(?::[^/@\s]*)?@")
_TOKEN_RE = re.compile(r"(?i)(bearer\s+)([A-Za-z0-9._~+/=-]+)")
_FIELD_SECRET_NAMES = {
    "password",
    "passwd",
    "pwd",
    "pass",
    "login_password",
    "postdata",
    "post_data",
    "cookies",
    "cookie",
    "html",
    "response",
    "body",
    "token",
    "api_token",
    "authorization",
}


def sanitize_text(text: Any, max_len: int = 800) -> str:
    """Убирает из строки пароли/куки/учётные данные прокси."""
    if text is None:
        return ""
    s = str(text).replace("\r", " ").replace("\n", " ")
    s = _URL_CRED_RE.sub(lambda m: f"{m.group('scheme')}***@", s)
    s = _SECRET_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}***", s)
    s = _TOKEN_RE.sub(lambda m: f"{m.group(1)}***", s)
    if len(s) > max_len:
        s = s[:max_len] + "…"
    return s


class Logger:
    def __init__(self, level: str = "info", stream=None):
        self.level = "debug" if str(level).lower() == "debug" else "info"
        self._stream = stream or sys.stdout
        self._lock = threading.Lock()

    def _emit(self, level: str, event: str, fields: dict[str, Any]) -> None:
        if level == "DEBUG" and self.level != "debug":
            return
        ts = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        parts = [ts, level, sanitize_text(event, 120)]
        for key, value in fields.items():
            if key.lower() in _FIELD_SECRET_NAMES:
                value = "***"
            if value is None:
                continue
            if isinstance(value, (int, float, bool)):
                rendered = str(value)
            else:
                rendered = json.dumps(sanitize_text(value, 300), ensure_ascii=False)
            parts.append(f"{key}={rendered}")
        line = " ".join(parts)
        with self._lock:
            try:
                self._stream.write(line + "\n")
                self._stream.flush()
            except Exception:
                pass

    def debug(self, event: str, **fields: Any) -> None:
        self._emit("DEBUG", event, fields)

    def info(self, event: str, **fields: Any) -> None:
        self._emit("INFO", event, fields)

    def warn(self, event: str, **fields: Any) -> None:
        self._emit("WARN", event, fields)

    def error(self, event: str, **fields: Any) -> None:
        self._emit("ERROR", event, fields)


class WarningThrottle:
    """Не даёт повторять одинаковые WARN чаще раза в interval секунд."""

    def __init__(self, interval_s: float = 60.0):
        self.interval_s = interval_s
        self._last: dict[str, float] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            prev = self._last.get(key)
            if prev is not None and now - prev < self.interval_s:
                return False
            self._last[key] = now
            return True
