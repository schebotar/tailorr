import base64
import hashlib
import json
import socket
import struct
import threading
import time
import unittest

from tailorr.cdp import CDPClient, CDPError, CDPTimeout, WebSocketConnection, WebSocketError


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError
        buf += chunk
    return buf


def read_frame(sock):
    b1, b2 = recv_exact(sock, 2)
    opcode = b1 & 0x0F
    masked = bool(b2 & 0x80)
    ln = b2 & 0x7F
    if ln == 126:
        ln = struct.unpack("!H", recv_exact(sock, 2))[0]
    elif ln == 127:
        ln = struct.unpack("!Q", recv_exact(sock, 8))[0]
    mask = recv_exact(sock, 4) if masked else b""
    payload = recv_exact(sock, ln) if ln else b""
    if masked:
        payload = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
    return opcode, masked, payload


def send_frame(sock, opcode, payload=b"", fin=True):
    first = (0x80 if fin else 0) | opcode
    header = bytes([first, len(payload)])
    sock.sendall(header + payload)


class FakeWSServer:
    """Одно соединение, рукопожатие и программируемые ответы."""

    def __init__(self, handler, handshake_tail=b""):
        self.handler = handler
        self.handshake_tail = handshake_tail
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()
        self.client_frames = []

    def _run(self):
        try:
            c, _ = self.sock.accept()
        except OSError:
            return
        data = b""
        while b"\r\n\r\n" not in data:
            data += c.recv(4096)
        headers = {}
        for line in data.split(b"\r\n\r\n")[0].split(b"\r\n")[1:]:
            k, v = line.split(b":", 1)
            headers[k.decode().lower()] = v.decode().strip()
        accept = base64.b64encode(
            hashlib.sha1(
                (headers["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()
            ).digest()
        ).decode()
        c.sendall(
            (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
            ).encode()
            + self.handshake_tail
        )
        try:
            self.handler(c, self)
        except Exception:
            pass
        finally:
            try:
                c.close()
            except Exception:
                pass

    def stop(self):
        try:
            self.sock.close()
        except Exception:
            pass


class CDPTests(unittest.TestCase):
    def test_call_events_and_error(self):
        def handler(c, srv):
            for _ in range(2):
                op, masked, payload = read_frame(c)
                self.assertTrue(masked)
                req = json.loads(payload)
                # событие до ответа
                send_frame(c, 0x1, json.dumps({"method": "Page.loadEventFired", "params": {}}).encode())
                if req["method"] == "Browser.getVersion":
                    resp = {"id": req["id"], "result": {"product": "Chrome/156", "userAgent": "UA"}}
                else:
                    resp = {"id": req["id"], "error": {"code": -32601, "message": "No method"}}
                send_frame(c, 0x1, json.dumps(resp).encode())
            time.sleep(0.2)

        srv = FakeWSServer(handler)
        self.addCleanup(srv.stop)
        client = CDPClient(f"ws://127.0.0.1:{srv.port}/devtools/page/1")
        res = client.call("Browser.getVersion", timeout=3)
        self.assertEqual(res["product"], "Chrome/156")
        ev = client.pop_event(lambda e: e.get("method") == "Page.loadEventFired")
        self.assertIsNotNone(ev)
        with self.assertRaises(CDPError):
            client.call("Bogus.method", timeout=3)
        client.close()

    def test_fragmented_ping_and_close(self):
        def handler(c, srv):
            # сначала запрос, затем ping (ожидаем pong) и фрагментированный ответ
            op, masked, payload = read_frame(c)
            self.assertEqual(op, 0x1)
            req = json.loads(payload)
            send_frame(c, 0x9, b"hi")
            op, masked, payload = read_frame(c)
            self.assertEqual(op, 0xA)
            self.assertEqual(payload, b"hi")
            resp = json.dumps({"id": req["id"], "result": {"ok": True}}).encode()
            mid = len(resp) // 2
            send_frame(c, 0x1, resp[:mid], fin=False)
            send_frame(c, 0x0, resp[mid:], fin=True)
            time.sleep(0.2)

        srv = FakeWSServer(handler)
        self.addCleanup(srv.stop)
        client = CDPClient(f"ws://127.0.0.1:{srv.port}/x")
        res = client.call("Test.method", timeout=3)
        self.assertEqual(res, {"ok": True})
        client.close()

    def test_handshake_and_partial_first_frame_in_one_packet(self):
        # Chrome может прислать 101 и начало первого CDP-кадра одним TCP-пакетом;
        # хвост заголовка нельзя терять, иначе разбор кадров сдвигается.
        event = json.dumps({"method": "Runtime.executionContextCreated", "params": {}}).encode()
        frame = bytes([0x81, len(event)]) + event
        split = len(frame) // 2

        def handler(c, srv):
            c.sendall(frame[split:])
            op, masked, payload = read_frame(c)
            req = json.loads(payload)
            send_frame(c, 0x1, json.dumps({"id": req["id"], "result": {"ok": True}}).encode())
            time.sleep(0.1)

        srv = FakeWSServer(handler, handshake_tail=frame[:split])
        self.addCleanup(srv.stop)
        client = CDPClient(f"ws://127.0.0.1:{srv.port}/x")
        res = client.call("Test.method", timeout=3)
        self.assertEqual(res, {"ok": True})
        ev = client.pop_event(lambda e: e.get("method") == "Runtime.executionContextCreated")
        self.assertIsNotNone(ev)
        client.close()

    def test_timeout_in_middle_of_frame_does_not_desync(self):
        # Таймаут CDP-вызова посреди кадра не должен терять прочитанные байты:
        # следующий вызов обязан корректно разобрать остаток кадра.
        def handler(c, srv):
            op, masked, payload = read_frame(c)
            req1 = json.loads(payload)
            resp1 = json.dumps({"id": req1["id"], "result": {"ok": 1}}).encode()
            frame1 = bytes([0x81, len(resp1)]) + resp1
            c.sendall(frame1[:5])
            time.sleep(0.35)
            op, masked, payload = read_frame(c)
            req2 = json.loads(payload)
            c.sendall(frame1[5:])
            resp2 = json.dumps({"id": req2["id"], "result": {"ok": 2}}).encode()
            send_frame(c, 0x1, resp2)
            time.sleep(0.1)

        srv = FakeWSServer(handler)
        self.addCleanup(srv.stop)
        client = CDPClient(f"ws://127.0.0.1:{srv.port}/x")
        with self.assertRaises(CDPTimeout):
            client.call("Slow.method", timeout=0.1)
        res = client.call("Next.method", timeout=3)
        self.assertEqual(res, {"ok": 2})
        client.close()

    def test_timeout(self):
        def handler(c, srv):
            time.sleep(0.5)

        srv = FakeWSServer(handler)
        self.addCleanup(srv.stop)
        client = CDPClient(f"ws://127.0.0.1:{srv.port}/x")
        t0 = time.monotonic()
        with self.assertRaises(CDPTimeout):
            client.call("Slow.method", timeout=0.1)
        self.assertLess(time.monotonic() - t0, 0.45)
        client.close()


if __name__ == "__main__":
    unittest.main()
