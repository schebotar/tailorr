import base64
import select
import socket
import struct
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from tailorr.proxy import (
    EgressChecker,
    EgressUnavailable,
    LocalProxyBridge,
    ProxyConfig,
    ProxyError,
    _socks5_connect,
    fetch_trace,
    open_via_proxy,
    parse_proxy_config,
)


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError
        buf += chunk
    return buf


def relay(a, b):
    try:
        while True:
            r, _, _ = select.select([a, b], [], [], 5)
            if not r:
                break
            for s in r:
                other = b if s is a else a
                data = s.recv(65536)
                if not data:
                    return
                other.sendall(data)
    except Exception:
        pass
    finally:
        for s in (a, b):
            try:
                s.close()
            except Exception:
                pass


class FakeSocks5Server:
    def __init__(self, username=None, password=None):
        self.username = username
        self.password = password
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.connections = 0
        self.auth_seen = []
        self._stop = threading.Event()
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self):
        self.sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                c, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self.connections += 1
            threading.Thread(target=self._handle, args=(c,), daemon=True).start()

    def _handle(self, c):
        try:
            greeting = recv_exact(c, 2)
            methods = recv_exact(c, greeting[1])
            if self.username is not None:
                if 0x02 not in methods:
                    c.sendall(b"\x05\xff")
                    return
                c.sendall(b"\x05\x02")
                ver_ulen = recv_exact(c, 2)
                user = recv_exact(c, ver_ulen[1]).decode()
                plen = recv_exact(c, 1)[0]
                pwd = recv_exact(c, plen).decode()
                self.auth_seen.append((user, pwd))
                if user != self.username or pwd != self.password:
                    c.sendall(b"\x01\x01")
                    return
                c.sendall(b"\x01\x00")
            else:
                c.sendall(b"\x05\x00")
            req = recv_exact(c, 4)
            atyp = req[3]
            if atyp == 1:
                host = socket.inet_ntoa(recv_exact(c, 4))
            elif atyp == 3:
                ln = recv_exact(c, 1)[0]
                host = recv_exact(c, ln).decode()
            elif atyp == 4:
                host = socket.inet_ntop(socket.AF_INET6, recv_exact(c, 16))
            else:
                c.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            port = struct.unpack("!H", recv_exact(c, 2))[0]
            try:
                upstream = socket.create_connection((host, port), timeout=3)
            except OSError:
                c.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            c.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            relay(c, upstream)
        except Exception:
            try:
                c.close()
            except Exception:
                pass

    def stop(self):
        self._stop.set()
        try:
            self.sock.close()
        except Exception:
            pass
        self.thread.join(timeout=2)


class FakeHttpProxy:
    def __init__(self, username=None, password=None):
        self.username = username
        self.password = password
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.auth_seen = []
        self._stop = threading.Event()
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self):
        self.sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                c, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(c,), daemon=True).start()

    def _handle(self, c):
        try:
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = c.recv(4096)
                if not chunk:
                    return
                data += chunk
            head = data.split(b"\r\n\r\n", 1)[0].decode("latin-1")
            lines = head.split("\r\n")
            target = lines[0].split()[1]
            host, port = target.rsplit(":", 1)
            auth = None
            for line in lines[1:]:
                if line.lower().startswith("proxy-authorization:"):
                    auth = line.split(":", 1)[1].strip()
            if self.username is not None:
                expected = "Basic " + base64.b64encode(
                    f"{self.username}:{self.password}".encode()
                ).decode()
                self.auth_seen.append(auth)
                if auth != expected:
                    c.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                    return
            upstream = socket.create_connection((host, int(port)), timeout=3)
            c.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            relay(c, upstream)
        except Exception:
            try:
                c.close()
            except Exception:
                pass

    def stop(self):
        self._stop.set()
        try:
            self.sock.close()
        except Exception:
            pass
        self.thread.join(timeout=2)


class TraceHandler(BaseHTTPRequestHandler):
    payload = b"warp=on\nip=104.28.1.2\ncolo=AMS\nloc=NL\n"

    def do_GET(self):  # noqa: N802
        body = self.payload
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class ProxyTests(unittest.TestCase):
    def test_parse_proxy(self):
        p = parse_proxy_config("socks5://u:p@host:1080")
        self.assertEqual((p.scheme, p.host, p.port, p.username, p.password),
                         ("socks5", "host", 1080, "u", "p"))
        p2 = parse_proxy_config("http://host", "user", "pass")
        self.assertEqual(p2.scheme, "http")
        self.assertEqual(p2.username, "user")
        self.assertIsNone(parse_proxy_config(""))
        with self.assertRaises(ProxyError):
            parse_proxy_config("ftp://host:21")

    def test_egress_with_socks5_auth_and_trace(self):
        trace = ThreadingHTTPServer(("127.0.0.1", 0), TraceHandler)
        t = threading.Thread(target=trace.serve_forever, daemon=True)
        t.start()
        self.addCleanup(trace.shutdown)
        upstream = FakeSocks5Server("alice", "s3cret")
        self.addCleanup(upstream.stop)
        url = f"http://127.0.0.1:{trace.server_address[1]}/cdn-cgi/trace"
        checker = EgressChecker(
            proxy_url=f"socks5://alice:s3cret@127.0.0.1:{upstream.port}",
            require_warp=True,
            trace_url=url,
        )
        info = checker.check()
        self.assertEqual(info.ip, "104.28.1.2")
        self.assertEqual(info.warp, "on")
        self.assertEqual(upstream.auth_seen[0], ("alice", "s3cret"))
        self.assertTrue(checker.snapshot()["ok"])

    def test_egress_warp_off_and_ip_mismatch(self):
        trace = ThreadingHTTPServer(("127.0.0.1", 0), TraceHandler)
        TraceHandler.payload = b"warp=off\nip=46.149.72.110\n"
        threading.Thread(target=trace.serve_forever, daemon=True).start()
        self.addCleanup(trace.shutdown)
        upstream = FakeSocks5Server()
        self.addCleanup(upstream.stop)
        url = f"http://127.0.0.1:{trace.server_address[1]}/trace"
        checker = EgressChecker(
            proxy_url=f"socks5://127.0.0.1:{upstream.port}",
            require_warp=True,
            trace_url=url,
        )
        with self.assertRaises(EgressUnavailable) as ctx:
            checker.check()
        self.assertIn("not WARP", str(ctx.exception))
        checker2 = EgressChecker(
            proxy_url=f"socks5://127.0.0.1:{upstream.port}",
            require_warp=False,
            trace_url=url,
            expected_ip_prefix="104.28.",
        )
        with self.assertRaises(EgressUnavailable):
            checker2.check()
        self.assertFalse(checker2.snapshot()["ok"])
        TraceHandler.payload = b"warp=on\nip=104.28.1.2\ncolo=AMS\nloc=NL\n"

    def test_unavailable_proxy_no_direct_fallback(self):
        # порт закрыт -> ошибка, прямого запроса к trace нет
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        checker = EgressChecker(
            proxy_url=f"socks5://127.0.0.1:{port}",
            require_warp=True,
            trace_url="http://127.0.0.1:1/trace",
            timeout=1.0,
        )
        with self.assertRaises(EgressUnavailable):
            checker.check()
        self.assertIn("cannot connect", checker.snapshot()["error"])

    def test_http_proxy_auth(self):
        trace = ThreadingHTTPServer(("127.0.0.1", 0), TraceHandler)
        threading.Thread(target=trace.serve_forever, daemon=True).start()
        self.addCleanup(trace.shutdown)
        proxy = FakeHttpProxy("u", "p")
        self.addCleanup(proxy.stop)
        url = f"http://127.0.0.1:{trace.server_address[1]}/trace"
        data = fetch_trace(
            ProxyConfig("http", "127.0.0.1", proxy.port, "u", "p"), url, timeout=3
        )
        self.assertEqual(data["warp"], "on")
        self.assertTrue(proxy.auth_seen and proxy.auth_seen[0].startswith("Basic "))

    def test_local_bridge_domain_name_connect(self):
        # Регрессия: ATYP=DOMAIN (hostname) не должен падать на decode("idna").
        trace = ThreadingHTTPServer(("127.0.0.1", 0), TraceHandler)
        threading.Thread(target=trace.serve_forever, daemon=True).start()
        self.addCleanup(trace.shutdown)
        upstream = FakeSocks5Server()
        self.addCleanup(upstream.stop)
        upstream_cfg = ProxyConfig("socks5", "127.0.0.1", upstream.port)
        bridge = LocalProxyBridge(upstream_cfg)
        port = bridge.start()
        self.addCleanup(bridge.stop)
        s = socket.create_connection(("127.0.0.1", port), timeout=3)
        s.sendall(b"\x05\x01\x00")
        self.assertEqual(s.recv(2), b"\x05\x00")
        host = b"localhost"
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host +
                  struct.pack("!H", trace.server_address[1]))
        rep = s.recv(10)
        self.assertEqual(rep[:2], b"\x05\x00")
        s.sendall(b"GET /cdn-cgi/trace HTTP/1.0\r\nHost: localhost\r\n\r\n")
        data = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
        s.close()
        self.assertIn(b"warp=on", data)

    def test_local_bridge_passes_through_to_upstream(self):
        trace = ThreadingHTTPServer(("127.0.0.1", 0), TraceHandler)
        threading.Thread(target=trace.serve_forever, daemon=True).start()
        self.addCleanup(trace.shutdown)
        upstream = FakeSocks5Server("u", "p")
        self.addCleanup(upstream.stop)
        upstream_cfg = ProxyConfig("socks5", "127.0.0.1", upstream.port, "u", "p")
        bridge = LocalProxyBridge(upstream_cfg)
        port = bridge.start()
        self.addCleanup(bridge.stop)
        sock = socket.create_connection(("127.0.0.1", port), timeout=3)
        _socks5_connect(
            sock,
            ProxyConfig("socks5", "127.0.0.1", port),
            "127.0.0.1",
            trace.server_address[1],
        )
        sock.sendall(b"GET /trace HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        data = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
        sock.close()
        self.assertIn(b"warp=on", data)
        self.assertEqual(upstream.auth_seen[0], ("u", "p"))


if __name__ == "__main__":
    unittest.main()
