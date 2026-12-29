"""Простые потокобезопасные счетчики для /metrics."""

from __future__ import annotations

import threading


class Metrics:
    DEFAULT_COUNTERS = (
        "searches_total",
        "searches_ok",
        "searches_error",
        "downloads_total",
        "downloads_ok",
        "downloads_error",
        "cache_hits",
        "challenge_detected",
        "challenge_solved",
        "challenge_failed",
        "browser_launches",
        "egress_failures",
    )

    def __init__(self):
        self._lock = threading.Lock()
        self._values: dict[str, float] = {name: 0.0 for name in self.DEFAULT_COUNTERS}
        self.started_at = 0.0

    def inc(self, name: str, value: float = 1.0) -> None:
        with self._lock:
            self._values[name] = self._values.get(name, 0.0) + value

    def get(self, name: str) -> float:
        with self._lock:
            return self._values.get(name, 0.0)

    def snapshot(self) -> dict[str, float]:
        with self._lock:
            return dict(self._values)

    def render_prometheus(self) -> str:
        with self._lock:
            items = sorted(self._values.items())
        lines = []
        for name, value in items:
            metric = "tailorr_" + "".join(
                ch if (ch.isalnum() or ch == "_") else "_" for ch in name
            )
            lines.append(f"# TYPE {metric} counter")
            if float(value).is_integer():
                lines.append(f"{metric} {int(value)}")
            else:
                lines.append(f"{metric} {value}")
        return "\n".join(lines) + "\n"
