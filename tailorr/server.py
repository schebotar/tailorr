"""HTTP-сервер tailorr: Jackett-совместимый JSON, Torznab XML, /health, /metrics."""

from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qsl, quote, unquote, urlsplit

from . import VERSION
from .config import Config
from .logging_utils import Logger, sanitize_text
from .service import IndexerService

RE_RESULTS = re.compile(r"^/api/v2\.0/indexers/([^/]+)/results/?$")
RE_TORZNAB = re.compile(r"^/api/v2\.0/indexers/([^/]+)/results/torznab(?:/api)?/?$")
RE_DOWNLOAD = re.compile(r"^/api/v2\.0/indexers/([^/]+)/download/?$")


def parse_params(query: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for k, v in parse_qsl(query, keep_blank_values=True):
        out.setdefault(k, []).append(v)
    return out


class TailorrHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, server_address, service: IndexerService, config: Config, logger: Logger):
        self.service = service
        self.config = config
        self.logger = logger
        super().__init__(server_address, TailorrRequestHandler)


class TailorrRequestHandler(BaseHTTPRequestHandler):
    server: TailorrHTTPServer
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: D401
        # Не пишем query (там apikey) и не логируем на уровне info.
        path_only = urlsplit(getattr(self, "path", "/")).path
        self.server.logger.debug(
            "http_access", method=getattr(self, "command", ""), path=sanitize_text(path_only, 200)
        )

    def _send_bytes(
        self,
        status: int,
        raw: bytes,
        content_type: str,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(raw)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _send_json(self, status: int, payload: Any) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(status, raw, "application/json; charset=utf-8")

    def _send_text(self, status: int, text: str, content_type: str = "text/plain; charset=utf-8") -> None:
        self._send_bytes(status, text.encode("utf-8"), content_type)

    def _torznab_auth_error(self) -> None:
        raw = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<error code="100" description="Invalid API key" />'
        ).encode("utf-8")
        self._send_bytes(401, raw, "application/xml; charset=utf-8")

    def do_GET(self) -> None:  # noqa: N802
        parts = urlsplit(self.path)
        path = unquote(parts.path)
        params = parse_params(parts.query)

        if path in ("/", "/health"):
            if path == "/":
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "msg": "tailorr is ready!",
                        "version": VERSION,
                        "health": "/health",
                    },
                )
            else:
                self._send_json(200, self.server.service.health())
            return
        if path == "/metrics":
            self._send_text(
                200,
                self.server.service.metrics.render_prometheus(),
                "text/plain; version=0.0.4; charset=utf-8",
            )
            return

        m = RE_TORZNAB.match(path)
        if m:
            indexer = m.group(1)
            if not self.server.service.authorized(params, self.headers):
                self._torznab_auth_error()
                return
            status, ctype, body = self.server.service.torznab(indexer, params)
            self._send_bytes(status, body, ctype)
            return

        m = RE_RESULTS.match(path)
        if m:
            indexer = m.group(1)
            if not self.server.service.authorized(params, self.headers):
                self._send_json(401, {"error": "Invalid API key", "Results": []})
                return
            status, payload = self.server.service.results_json(indexer, params)
            self._send_json(status, payload)
            return

        m = RE_DOWNLOAD.match(path)
        if m:
            indexer = m.group(1)
            if not self.server.service.authorized(params, self.headers):
                self._send_text(401, "Invalid API key")
                return
            status, ctype, body, filename = self.server.service.download_public(indexer, params)
            extra = {}
            if status == 200 and filename:
                safe = filename.replace('"', "").replace("\r", "").replace("\n", "")
                ascii_name = safe.encode("ascii", "ignore").decode("ascii").strip() or "torrent.torrent"
                extra["Content-Disposition"] = (
                    f'attachment; filename="{ascii_name}"; '
                    f"filename*=UTF-8''{quote(safe)}"
                )
            self._send_bytes(status, body, ctype, extra)
            return

        self._send_json(404, {"error": "Not found"})

    def do_HEAD(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        if path in ("/", "/health"):
            self._send_bytes(200, b"", "application/json; charset=utf-8")
            return
        self._send_bytes(404, b"", "application/json; charset=utf-8")

    def do_POST(self) -> None:  # noqa: N802
        self._send_json(405, {"error": "Method not allowed"})

    do_PUT = do_POST  # type: ignore[assignment]
    do_DELETE = do_POST  # type: ignore[assignment]
    do_PATCH = do_POST  # type: ignore[assignment]


class ServerThread:
    """Запуск сервера в фоне (для тестов)."""

    def __init__(self, server: TailorrHTTPServer):
        self.server = server
        self.thread = threading.Thread(target=server.serve_forever, daemon=True)

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self.server.shutdown()
        self.thread.join(timeout=5)
        self.server.server_close()
