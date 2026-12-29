"""Точка входа tailorr: python3 -m tailorr.main."""

from __future__ import annotations

import os
import signal
import sys
import threading
import time

from . import VERSION
from .browser import BrowserManager
from .config import Config
from .http_client import HTTPError, ProxyHTTPClient
from .logging_utils import Logger, sanitize_text
from .metrics import Metrics
from .proxy import ProxyError
from .server import TailorrHTTPServer
from .service import IndexerService


def main() -> int:
    config = Config.from_env()
    try:
        config.validate()
    except ValueError as exc:
        print(f"ERROR invalid_config error={sanitize_text(exc, 300)}", file=sys.stderr)
        return 2
    logger = Logger(config.log_level)
    metrics = Metrics()
    try:
        manager = BrowserManager(config, logger, metrics=metrics)
    except ProxyError as exc:
        logger.error("invalid_egress_config", error=sanitize_text(exc, 300))
        return 2
    try:
        http = ProxyHTTPClient(
            proxy_url=config.proxy_url,
            username=config.proxy_username,
            password=config.proxy_password,
            allow_direct=config.allow_direct,
        )
    except (HTTPError, ProxyError) as exc:
        logger.error("invalid_http_proxy_config", error=sanitize_text(exc, 300))
        return 2
    service = IndexerService(config, logger, manager, http, metrics=metrics)
    try:
        server = TailorrHTTPServer(("0.0.0.0", config.port), service, config, logger)
    except OSError as exc:
        logger.error("bind_failed", port=config.port, error=sanitize_text(exc, 200))
        return 2
    server.timeout = 0.5
    manager.start()
    logger.info(
        "service_start",
        version=VERSION,
        port=config.port,
        proxy=config.proxy_url or "direct",
        chrome=config.chrome_bin,
        data_dir=config.data_dir,
        indexers="rutracker,rutor",
    )
    if not os.path.exists(config.chrome_bin):
        logger.warn("chrome_binary_missing", path=config.chrome_bin)
    if getattr(config, "warmup", False):
        def _warmup() -> None:
            time.sleep(5.0)
            service.warmup()

        threading.Thread(target=_warmup, name="tailorr-warmup", daemon=True).start()

    stop_event = threading.Event()

    def _on_signal(signum, _frame):
        logger.info("signal_received", signal=signum)
        stop_event.set()

    try:
        signal.signal(signal.SIGTERM, _on_signal)
        signal.signal(signal.SIGINT, _on_signal)
    except ValueError:
        pass
    try:
        while not stop_event.is_set():
            server.handle_request()
    finally:
        try:
            server.server_close()
        except Exception:
            pass
        manager.stop()
        logger.info("service_stop")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
