"""Egress через WARP/внешний прокси: проверка trace и локальный мост для Chromium.

Chromium не умеет SOCKS5/HTTP proxy с логином/паролем из командной строки, поэтому
браузер всегда ходит через локальный SOCKS5-мост 127.0.0.1:<port>, а мост
подключается к upstream-прокси (socks5/http) уже с авторизацией.
"""

from __future__ import annotations

import base64
import ipaddress
import select
import socket
import ssl
import struct
import threading
import time
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit


class ProxyError(Exception):
    pass


class EgressUnavailable(ProxyError):
    pass


@dataclass(frozen=True)
class ProxyConfig:
    scheme: str
    host: str
    port: int
    username: str | None = None
    password: str | None = None

    @property
    def display(self) -> str:
        return f"{self.scheme}://{self.host}:{self.port}"

    def as_dict(self) -> dict:
        return {
            "scheme": self.scheme,
            "host": self.host,
            "port": self.port,
            "auth": bool(self.username),
        }


def parse_proxy_config(
    proxy_url: str,
    username_override: str = "",
    password_override: str = "",
) -> ProxyConfig | None:
    raw = (proxy_url or "").strip()
    if not raw:
        return None
    try:
        parts = urlsplit(raw)
    except Exception as exc:
        raise ProxyError(f"invalid PROXY_URL: {exc}") from exc
    scheme = parts.scheme.lower()
    if scheme in ("socks", "socks5", "socks5h"):
        scheme = "socks5"
    elif scheme in ("http", "https"):
        pass
    else:
        raise ProxyError(f"unsupported proxy scheme: {parts.scheme!r}")
    if not parts.hostname:
        raise ProxyError("PROXY_URL has no host")
    try:
        port = parts.port or (1080 if scheme == "socks5" else 8080)
    except ValueError as exc:
        raise ProxyError(f"invalid PROXY_URL port: {exc}") from exc
    username = unquote(parts.username) if parts.username is not None else None
    password = unquote(parts.password) if parts.password is not None else None
    if username_override:
        username = username_override
    if password_override:
        password = password_override
    if username is not None and password is None:
        password = ""
    if password is not None and username is None:
        username = ""
    return ProxyConfig(
        scheme=scheme,
        host=parts.hostname,
        port=port,
        username=username or None,
        password=password if username else None,
    )


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks: list[bytes] = []
    while n > 0:
        chunk = sock.recv(n)
        if not chunk:
            raise ProxyError("proxy closed connection unexpectedly")
        chunks.append(chunk)
        n -= len(chunk)
    return b"".join(chunks)


def _encode_socks_addr(host: str, port: int) -> bytes:
    host = host.strip("[]")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raw = host.encode("idna")
        if len(raw) > 255:
            raise ProxyError("target hostname too long")
        return b"\x03" + bytes([len(raw)]) + raw + struct.pack("!H", port)
    if ip.version == 4:
        return b"\x01" + ip.packed + struct.pack("!H", port)
    return b"\x04" + ip.packed + struct.pack("!H", port)


def open_via_proxy(
    proxy: ProxyConfig,
    target_host: str,
    target_port: int,
    timeout: float = 10.0,
) -> socket.socket:
    """Открывает TCP-туннель до target_host:target_port через upstream-прокси."""
    try:
        sock = socket.create_connection((proxy.host, proxy.port), timeout=timeout)
    except OSError as exc:
        raise ProxyError(
            f"cannot connect to proxy {proxy.host}:{proxy.port}: {exc}"
        ) from exc
    sock.settimeout(timeout)
    try:
        if proxy.scheme == "socks5":
            _socks5_connect(sock, proxy, target_host, target_port)
            return sock
        if proxy.scheme == "https":
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(sock, server_hostname=proxy.host)
            sock.settimeout(timeout)
        _http_connect(sock, proxy, target_host, target_port)
        return sock
    except Exception:
        try:
            sock.close()
        except Exception:
            pass
        raise


def _socks5_connect(
    sock: socket.socket, proxy: ProxyConfig, target_host: str, target_port: int
) -> None:
    methods = [0x00]
    if proxy.username is not None:
        methods.append(0x02)
    sock.sendall(bytes([0x05, len(methods), *methods]))
    resp = _recv_exact(sock, 2)
    if resp[0] != 0x05:
        raise ProxyError("upstream is not SOCKS5")
    method = resp[1]
    if method == 0x02:
        if proxy.username is None:
            raise ProxyError("SOCKS5 proxy requires authentication")
        user = proxy.username.encode("utf-8")
        pwd = (proxy.password or "").encode("utf-8")
        if len(user) > 255 or len(pwd) > 255:
            raise ProxyError("SOCKS5 credentials too long")
        sock.sendall(bytes([0x01, len(user)]) + user + bytes([len(pwd)]) + pwd)
        auth = _recv_exact(sock, 2)
        if auth[1] != 0x00:
            raise ProxyError("SOCKS5 authentication failed")
    elif method != 0x00:
        raise ProxyError(f"SOCKS5: no acceptable auth method (got {method})")
    req = b"\x05\x01\x00" + _encode_socks_addr(target_host, target_port)
    sock.sendall(req)
    head = _recv_exact(sock, 4)
    if head[0] != 0x05:
        raise ProxyError("SOCKS5: invalid reply version")
    if head[1] != 0x00:
        raise ProxyError(f"SOCKS5 CONNECT failed with code {head[1]}")
    atyp = head[3]
    if atyp == 0x01:
        _recv_exact(sock, 4 + 2)
    elif atyp == 0x04:
        _recv_exact(sock, 16 + 2)
    elif atyp == 0x03:
        ln = _recv_exact(sock, 1)[0]
        _recv_exact(sock, ln + 2)
    else:
        raise ProxyError("SOCKS5: invalid address type in reply")


def _http_connect(
    sock: socket.socket, proxy: ProxyConfig, target_host: str, target_port: int
) -> None:
    authority = f"{target_host}:{target_port}"
    lines = [
        f"CONNECT {authority} HTTP/1.1",
        f"Host: {authority}",
        "Proxy-Connection: Keep-Alive",
    ]
    if proxy.username is not None:
        token = base64.b64encode(
            f"{proxy.username}:{proxy.password or ''}".encode("utf-8")
        ).decode("ascii")
        lines.append(f"Proxy-Authorization: Basic {token}")
    sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise ProxyError("HTTP proxy closed connection during CONNECT")
        buf += chunk
        if len(buf) > 65536:
            raise ProxyError("HTTP proxy response too large")
    head, _, _rest = buf.partition(b"\r\n\r\n")
    status_line = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    parts = status_line.split()
    if len(parts) < 2 or parts[1] != "200":
        raise ProxyError(f"HTTP proxy CONNECT failed: {status_line}")
    # _rest может содержать начало данных от сервера (редко для CONNECT, но TLS-сервер
    # ничего не шлёт до ClientHello). Возвращаем сокет; если что-то осталось — в
    # синхронном сценарии это неожиданно, но терять нельзя. Обычно _rest пуст.
    if _rest:
        raise ProxyError("HTTP proxy sent unexpected data after CONNECT response")


def _recv_http_response(sock: socket.socket, deadline: float) -> tuple[int, bytes]:
    sock.settimeout(max(0.1, deadline - time.monotonic()))
    buf = b""
    while b"\r\n\r\n" not in buf:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ProxyError("HTTP response header timeout")
        sock.settimeout(remaining)
        try:
            chunk = sock.recv(65536)
        except socket.timeout as exc:
            raise ProxyError("HTTP response header timeout") from exc
        if not chunk:
            raise ProxyError("connection closed before HTTP headers")
        buf += chunk
        if len(buf) > 1024 * 1024:
            raise ProxyError("HTTP headers too large")
    head, _, rest = buf.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    status_parts = lines[0].decode("latin-1", "replace").split()
    if len(status_parts) < 2 or not status_parts[1].isdigit():
        raise ProxyError("invalid HTTP status line")
    status = int(status_parts[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if b":" in line:
            k, v = line.split(b":", 1)
            headers[k.decode("latin-1").strip().lower()] = v.decode("latin-1").strip()
    body = bytearray(rest)
    if "chunked" in headers.get("transfer-encoding", "").lower():
        raw = bytes(body)
        body = bytearray()
        while True:
            while b"\r\n" not in raw:
                raw += _sock_recv_deadline(sock, deadline, 65536)
            line, _, raw = raw.partition(b"\r\n")
            size_str = line.split(b";", 1)[0].strip()
            try:
                size = int(size_str, 16)
            except ValueError as exc:
                raise ProxyError("invalid chunk size") from exc
            if size == 0:
                break
            while len(raw) < size + 2:
                raw += _sock_recv_deadline(sock, deadline, 65536)
            body += raw[:size]
            raw = raw[size + 2 :]
    elif "content-length" in headers:
        need = int(headers["content-length"])
        while len(body) < need:
            body += _sock_recv_deadline(sock, deadline, 65536)
        body = body[:need]
    else:
        while True:
            try:
                body += _sock_recv_deadline(sock, deadline, 65536)
            except ProxyError:
                break
    return status, bytes(body)


def _sock_recv_deadline(sock: socket.socket, deadline: float, max_bytes: int) -> bytes:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ProxyError("HTTP body timeout")
    sock.settimeout(remaining)
    try:
        chunk = sock.recv(max_bytes)
    except socket.timeout as exc:
        raise ProxyError("HTTP body timeout") from exc
    if not chunk:
        raise ProxyError("connection closed while reading HTTP body")
    return chunk


@dataclass
class EgressInfo:
    ip: str
    warp: str
    colo: str = ""
    loc: str = ""
    proxy: str = ""

    def as_dict(self) -> dict:
        return {"ip": self.ip, "warp": self.warp, "colo": self.colo, "loc": self.loc,
                "proxy": self.proxy}


def fetch_trace(
    proxy: ProxyConfig | None,
    trace_url: str,
    timeout: float = 8.0,
    allow_direct: bool = False,
) -> dict[str, str]:
    """GET trace_url (через прокси, если он задан) и разбирает key=value."""
    parts = urlsplit(trace_url)
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise EgressUnavailable(f"invalid WARP_TRACE_URL: {trace_url!r}")
    host = parts.hostname
    port = parts.port or (443 if parts.scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    deadline = time.monotonic() + timeout
    sock: socket.socket | None = None
    try:
        if proxy is not None:
            sock = open_via_proxy(proxy, host, port, timeout=timeout)
        elif allow_direct:
            sock = socket.create_connection((host, port), timeout=timeout)
        else:
            raise EgressUnavailable("egress proxy is not configured (direct egress is forbidden)")
        sock.settimeout(max(0.1, deadline - time.monotonic()))
        if parts.scheme == "https":
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(sock, server_hostname=host)
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "User-Agent: tailorr/0.1\r\n"
            "Accept: text/plain, */*\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode("ascii")
        sock.sendall(request)
        status, body = _recv_http_response(sock, deadline)
        if status != 200:
            raise EgressUnavailable(f"egress trace returned HTTP {status}")
        text = body.decode("utf-8", "replace")
        result: dict[str, str] = {}
        for line in text.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                result[k.strip()] = v.strip()
        return result
    except EgressUnavailable:
        raise
    except (ProxyError, ssl.SSLError, OSError, socket.timeout) as exc:
        raise EgressUnavailable(f"egress check failed: {exc}") from exc
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


class EgressChecker:
    """Проверяет, что egress идёт через WARP и IP/префикс соответствуют ожиданию."""

    def __init__(
        self,
        proxy_url: str = "socks5://warp:9091",
        username: str = "",
        password: str = "",
        require_warp: bool = True,
        trace_url: str = "https://www.cloudflare.com/cdn-cgi/trace",
        expected_ip: str = "",
        expected_ip_prefix: str = "",
        allow_direct: bool = False,
        timeout: float = 8.0,
    ):
        self.allow_direct = allow_direct
        self.proxy = parse_proxy_config(proxy_url, username, password)
        if not allow_direct and self.proxy is None:
            raise ProxyError("PROXY_URL пуст, а прямой egress запрещён")
        self.require_warp = require_warp
        self.trace_url = trace_url
        self.expected_ip = expected_ip
        self.expected_ip_prefix = expected_ip_prefix
        self.timeout = timeout
        self.last_info: EgressInfo | None = None
        self.last_error: str | None = None
        self._lock = threading.Lock()

    def check(self) -> EgressInfo:
        try:
            trace = fetch_trace(
                None if self.allow_direct else self.proxy,
                self.trace_url,
                timeout=self.timeout,
                allow_direct=self.allow_direct,
            )
            ip = trace.get("ip", "")
            warp = trace.get("warp", "")
            if not ip:
                raise EgressUnavailable("egress trace has no ip field")
            if self.require_warp and warp != "on":
                raise EgressUnavailable(
                    f"egress is not WARP (warp={warp or 'unknown'}, ip={ip})"
                )
            if self.expected_ip and ip != self.expected_ip:
                raise EgressUnavailable(
                    f"egress IP changed: got {ip}, expected {self.expected_ip}"
                )
            if self.expected_ip_prefix and not ip.startswith(self.expected_ip_prefix):
                raise EgressUnavailable(
                    f"egress IP {ip} does not match expected prefix {self.expected_ip_prefix}"
                )
            info = EgressInfo(
                ip=ip,
                warp=warp,
                colo=trace.get("colo", ""),
                loc=trace.get("loc", ""),
                proxy=self.proxy.display if self.proxy else "direct",
            )
            with self._lock:
                self.last_info = info
                self.last_error = None
            return info
        except EgressUnavailable as exc:
            with self._lock:
                self.last_error = str(exc)
            raise

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "ok": self.last_error is None and self.last_info is not None,
                "info": self.last_info.as_dict() if self.last_info else None,
                "error": self.last_error,
            }


class LocalProxyBridge:
    """Локальный SOCKS5-сервер без авторизации -> upstream-прокси с авторизацией."""

    def __init__(self, upstream: ProxyConfig):
        self.upstream = upstream
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.port: int | None = None
        self._clients: set[socket.socket] = set()
        self._clients_lock = threading.Lock()

    def start(self, host: str = "127.0.0.1") -> int:
        if self._sock is not None:
            return self.port  # type: ignore[return-value]
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, 0))
        srv.listen(128)
        srv.settimeout(0.5)
        self._sock = srv
        self.port = srv.getsockname()[1]
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._accept_loop, name=" tailorr-proxy-bridge", daemon=True
        )
        self._thread.start()
        return self.port

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except Exception:
                pass
        if self._thread is not None:
            self._thread.join(timeout=2)
        with self._clients_lock:
            clients = list(self._clients)
            self._clients.clear()
        for c in clients:
            try:
                c.close()
            except Exception:
                pass
        self._sock = None
        self._thread = None
        self.port = None

    def _accept_loop(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                client, _addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self._clients_lock:
                self._clients.add(client)
            threading.Thread(
                target=self._handle_client,
                args=(client,),
                name=" tailorr-proxy-client",
                daemon=True,
            ).start()

    def _handle_client(self, client: socket.socket) -> None:
        upstream_sock: socket.socket | None = None
        try:
            client.settimeout(15)
            head = _recv_exact(client, 2)
            if head[0] != 0x05:
                return
            n_methods = head[1]
            methods = _recv_exact(client, n_methods) if n_methods else b""
            if 0x00 not in methods:
                client.sendall(b"\x05\xff")
                return
            client.sendall(b"\x05\x00")
            req = _recv_exact(client, 4)
            if req[0] != 0x05 or req[1] != 0x01:
                client.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            atyp = req[3]
            if atyp == 0x01:
                host = socket.inet_ntoa(_recv_exact(client, 4))
            elif atyp == 0x04:
                host = socket.inet_ntop(socket.AF_INET6, _recv_exact(client, 16))
            elif atyp == 0x03:
                ln = _recv_exact(client, 1)[0]
                # SOCKS5 ATYP=DOMAIN: имя в ASCII/punycode; idna-decoder не
                # поддерживает errors='replace' и ронял соединение с Reset.
                host = _recv_exact(client, ln).decode("ascii", "replace")
            else:
                client.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            port = struct.unpack("!H", _recv_exact(client, 2))[0]
            try:
                upstream_sock = open_via_proxy(self.upstream, host, port, timeout=15)
            except Exception:
                client.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            # Успешный ответ SOCKS5: BND.ADDR = 0.0.0.0, BND.PORT = 0
            client.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            client.settimeout(None)
            upstream_sock.settimeout(None)
            self._relay(client, upstream_sock)
        except Exception:
            pass
        finally:
            for s in (client, upstream_sock):
                if s is not None:
                    try:
                        s.close()
                    except Exception:
                        pass
            with self._clients_lock:
                self._clients.discard(client)

    @staticmethod
    def _relay(a: socket.socket, b: socket.socket) -> None:
        sockets = [a, b]
        while True:
            try:
                readable, _, exceptional = select.select(sockets, [], sockets, 30.0)
            except (OSError, ValueError):
                return
            if exceptional:
                return
            if not readable:
                continue
            for s in readable:
                other = b if s is a else a
                try:
                    data = s.recv(65536)
                except OSError:
                    return
                if not data:
                    return
                try:
                    other.sendall(data)
                except OSError:
                    return
