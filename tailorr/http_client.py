"""HTTP-клиент через WARP/прокси на стандартной библиотеке.

Использует тот же proxy.open_via_proxy, что и браузер, поэтому поиск и
скачивание на RuTracker/RuTor идут с того же egress IP, что и получение
cf_clearance в Chromium. Прямой egress запрещён, если allow_direct=False.
"""

from __future__ import annotations

import http.client
import socket
import ssl
import time
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

from .proxy import ProxyConfig, open_via_proxy

MAX_RESPONSE_BYTES = 16 * 1024 * 1024


class HTTPError(Exception):
    pass


@dataclass
class HTTPResponse:
    url: str
    status: int
    headers: dict[str, str]
    body: bytes

    def text(self, encoding: str = "utf-8") -> str:
        return self.body.decode(encoding, "replace")

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)


class ProxyHTTPClient:
    def __init__(
        self,
        proxy_url: str = "socks5://warp:9091",
        username: str = "",
        password: str = "",
        allow_direct: bool = False,
        timeout: float = 25.0,
        max_redirects: int = 3,
    ):
        from .proxy import parse_proxy_config

        self.allow_direct = allow_direct
        self.proxy: ProxyConfig | None = parse_proxy_config(proxy_url, username, password)
        if not allow_direct and self.proxy is None:
            raise HTTPError("PROXY_URL пуст, а прямой egress запрещён")
        self.timeout = timeout
        self.max_redirects = max_redirects

    def _request_once(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
        timeout: float,
    ) -> HTTPResponse:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise HTTPError(f"unsupported URL: {url}")
        host = parts.hostname
        port = parts.port or (443 if parts.scheme == "https" else 80)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        deadline = time.monotonic() + timeout
        sock: socket.socket | None = None
        resp: http.client.HTTPResponse | None = None
        try:
            if self.proxy is not None and not self.allow_direct:
                sock = open_via_proxy(self.proxy, host, port, timeout=min(timeout, 15.0))
            else:
                sock = socket.create_connection((host, port), timeout=min(timeout, 15.0))
            sock.settimeout(max(1.0, deadline - time.monotonic()))
            if parts.scheme == "https":
                ctx = ssl.create_default_context()
                sock = ctx.wrap_socket(sock, server_hostname=host)
                sock.settimeout(max(1.0, deadline - time.monotonic()))
            hdrs = {k.lower(): v for k, v in headers.items()}
            hdrs.setdefault("host", parts.netloc)
            hdrs.setdefault("connection", "close")
            hdrs.setdefault("accept-encoding", "identity")
            if body is not None:
                hdrs.setdefault("content-length", str(len(body)))
            raw = f"{method.upper()} {path} HTTP/1.1\r\n".encode("ascii")
            for k, v in hdrs.items():
                raw += f"{k}: {v}\r\n".encode("utf-8")
            raw += b"\r\n"
            sock.sendall(raw)
            if body:
                sock.sendall(body)
            resp = http.client.HTTPResponse(sock)
            resp.begin()
            data = resp.read(MAX_RESPONSE_BYTES + 1)
            if len(data) > MAX_RESPONSE_BYTES:
                raise HTTPError("response too large")
            headers_out = {k.lower(): v for k, v in resp.getheaders()}
            return HTTPResponse(url=url, status=int(resp.status), headers=headers_out, body=data)
        except (OSError, socket.timeout, ssl.SSLError, http.client.HTTPException) as exc:
            raise HTTPError(f"{type(exc).__name__}: {exc}") from exc
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
            if resp is not None:
                try:
                    resp.close()
                except Exception:
                    pass

    def request(
        self,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        body: bytes | str | None = None,
        timeout: float | None = None,
        follow_redirects: bool = True,
        allowed_hosts: list[str] | None = None,
    ) -> HTTPResponse:
        hdrs = dict(headers or {})
        data = body.encode("utf-8") if isinstance(body, str) else body
        current = url
        hops = 0
        while True:
            if allowed_hosts is not None:
                host = (urlsplit(current).hostname or "").lower()
                if not any(host == h or host.endswith("." + h) for h in allowed_hosts):
                    raise HTTPError(f"host is not allowed: {host}")
            resp = self._request_once(
                method, current, hdrs, data, timeout or self.timeout
            )
            if follow_redirects and resp.status in (301, 302, 303, 307, 308):
                location = resp.header("location")
                if location:
                    hops += 1
                    if hops > self.max_redirects:
                        raise HTTPError("too many redirects")
                    current = urljoin(current, location)
                    if resp.status == 303:
                        method = "GET"
                        data = None
                        hdrs.pop("content-length", None)
                        hdrs.pop("Content-Length", None)
                    continue
            return resp
