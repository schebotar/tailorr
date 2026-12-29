"""Минимальный синхронный WebSocket и CDP-клиент на стандартной библиотеке.

Без selenium/playwright/websockets: контейнеру нужен только Python 3 и Chromium.
"""

from __future__ import annotations

import base64
import collections
import hashlib
import json
import os
import socket
import struct
import time
from typing import Any, Callable
from urllib.parse import urlsplit


class WebSocketError(Exception):
    pass


class WebSocketClosed(WebSocketError):
    pass


class CDPError(Exception):
    def __init__(self, message: str, code: int | None = None):
        super().__init__(message)
        self.code = code


class CDPTimeout(TimeoutError):
    pass


def _mask_bytes(data: bytes, mask: bytes) -> bytes:
    if not data:
        return b""
    # XOR с повторяющейся 4-байтовой маской
    return bytes(b ^ mask[i & 3] for i, b in enumerate(data))


class WebSocketConnection:
    """RFC6455-клиент: текстовые кадры, ping/pong, close, фрагментация."""

    def __init__(self, url: str, timeout: float = 10.0):
        parsed = urlsplit(url)
        if parsed.scheme != "ws":
            raise WebSocketError(f"only ws:// supported, got {parsed.scheme!r}")
        if not parsed.hostname:
            raise WebSocketError("websocket host is missing")
        port = parsed.port or 80
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        self._sock = socket.create_connection((parsed.hostname, port), timeout=timeout)
        self._sock.settimeout(timeout)
        self._buf = bytearray()
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        host_header = parsed.hostname if parsed.port is None else f"{parsed.hostname}:{port}"
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "\r\n"
        )
        self._sock.sendall(request.encode("ascii"))
        header = self._read_until(b"\r\n\r\n", time.monotonic() + timeout)
        head, _, _rest = header.partition(b"\r\n\r\n")
        # _read_until уже забрал заголовок из self._buf; всё, что пришло после
        # \r\n\r\n в том же пакете (первый кадр CDP), осталось в self._buf.
        # Раньше здесь было self._buf = rest, что теряло первый кадр и ломало
        # разбор следующих (unsupported websocket opcode).
        first_line = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
        if " 101 " not in first_line:
            self.close()
            raise WebSocketError(f"websocket upgrade failed: {first_line}")
        headers: dict[str, str] = {}
        for line in head.split(b"\r\n")[1:]:
            if b":" in line:
                k, v = line.split(b":", 1)
                headers[k.decode("latin-1").strip().lower()] = v.decode("latin-1").strip()
        expected = base64.b64encode(
            hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
        ).decode("ascii")
        if headers.get("sec-websocket-accept") != expected:
            self.close()
            raise WebSocketError("websocket accept header mismatch")
        self._closed = False

    def _recv_more(self, deadline: float) -> None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise CDPTimeout("websocket read timeout")
        self._sock.settimeout(remaining)
        try:
            chunk = self._sock.recv(65536)
        except socket.timeout as exc:
            raise CDPTimeout("websocket read timeout") from exc
        if not chunk:
            self._closed = True
            raise WebSocketClosed("websocket connection closed")
        self._buf.extend(chunk)

    def _ensure(self, n: int, deadline: float) -> None:
        """Дожидается n байт в буфере, НЕ расходуя их при таймауте.

        Важно: CDP-вызовы имеют короткие таймауты, и таймаут посреди кадра не
        должен терять уже прочитанные байты — иначе следующий recv() начнёт
        разбор с середины кадра (unsupported websocket opcode).
        """
        while len(self._buf) < n:
            self._recv_more(deadline)

    def _read_until(self, needle: bytes, deadline: float) -> bytes:
        while True:
            idx = self._buf.find(needle)
            if idx >= 0:
                end = idx + len(needle)
                data = bytes(self._buf[:end])
                del self._buf[:end]
                return data
            self._recv_more(deadline)

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        if self._closed:
            raise WebSocketClosed("websocket is closed")
        first = 0x80 | (opcode & 0x0F)
        length = len(payload)
        mask = os.urandom(4)
        if length < 126:
            header = bytes([first, 0x80 | length])
        elif length < 65536:
            header = bytes([first, 0x80 | 126]) + struct.pack("!H", length)
        else:
            header = bytes([first, 0x80 | 127]) + struct.pack("!Q", length)
        frame = header + mask + _mask_bytes(payload, mask)
        try:
            self._sock.sendall(frame)
        except OSError as exc:
            self._closed = True
            raise WebSocketClosed(f"websocket send failed: {exc}") from exc

    def send_text(self, text: str) -> None:
        self._send_frame(0x1, text.encode("utf-8"))

    def send_pong(self, payload: bytes = b"") -> None:
        self._send_frame(0xA, payload)

    def recv(self, timeout: float = 10.0) -> str:
        """Возвращает следующее текстовое сообщение (binary декодируется как utf-8).

        Кадр забирается из self._buf только целиком: при таймауте буфер не
        меняется, поэтому поток WebSocket остаётся синхронизированным.
        """
        if timeout is None:
            timeout = 10.0
        deadline = time.monotonic() + max(0.0, timeout)
        fragments: list[bytes] = []
        current_opcode: int | None = None
        while True:
            self._ensure(2, deadline)
            b1 = self._buf[0]
            b2 = self._buf[1]
            fin = bool(b1 & 0x80)
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            length = b2 & 0x7F
            offset = 2
            if length == 126:
                self._ensure(4, deadline)
                length = struct.unpack("!H", bytes(self._buf[2:4]))[0]
                offset = 4
            elif length == 127:
                self._ensure(10, deadline)
                length = struct.unpack("!Q", bytes(self._buf[2:10]))[0]
                offset = 10
            if length > 64 * 1024 * 1024:
                raise WebSocketError("websocket frame too large")
            total = offset + (4 if masked else 0) + length
            self._ensure(total, deadline)
            frame = bytes(self._buf[:total])
            del self._buf[:total]
            mask = frame[offset : offset + 4] if masked else b""
            payload = frame[offset + (4 if masked else 0) :]
            if masked:
                payload = _mask_bytes(payload, mask)
            if opcode == 0x8:  # close
                self._closed = True
                try:
                    self._send_frame(0x8, payload[:2])
                except Exception:
                    pass
                raise WebSocketClosed("websocket closed by peer")
            if opcode == 0x9:  # ping
                try:
                    self.send_pong(payload)
                except Exception:
                    pass
                continue
            if opcode == 0xA:  # pong
                continue
            if opcode in (0x1, 0x2):
                if current_opcode is not None:
                    raise WebSocketError("nested fragmented message")
                fragments = [payload]
                current_opcode = opcode
                if fin:
                    return self._decode_message(current_opcode, fragments)
                continue
            if opcode == 0x0:
                if current_opcode is None:
                    raise WebSocketError("unexpected continuation frame")
                fragments.append(payload)
                if fin:
                    return self._decode_message(current_opcode, fragments)
                continue
            raise WebSocketError(f"unsupported websocket opcode {opcode}")

    @staticmethod
    def _decode_message(opcode: int, fragments: list[bytes]) -> str:
        data = b"".join(fragments)
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise WebSocketError(f"invalid utf-8 in websocket message: {exc}") from exc

    def close(self) -> None:
        if getattr(self, "_closed", False):
            try:
                self._sock.close()
            except Exception:
                pass
            return
        try:
            self._send_frame(0x8, b"")
        except Exception:
            pass
        self._closed = True
        try:
            self._sock.shutdown(socket.SHUT_RDWR)
        except Exception:
            pass
        try:
            self._sock.close()
        except Exception:
            pass


class CDPClient:
    """Клиент Chrome DevTools Protocol поверх одного WebSocket-соединения."""

    def __init__(self, ws_url: str, timeout: float = 10.0):
        self.ws = WebSocketConnection(ws_url, timeout=timeout)
        self._next_id = 1
        self.events: collections.deque[dict] = collections.deque(maxlen=6000)
        self._unexpected_responses: dict[int, dict] = {}

    @property
    def closed(self) -> bool:
        return getattr(self.ws, "_closed", True)

    def _send(self, method: str, params: dict | None, session_id: str | None = None) -> int:
        msg_id = self._next_id
        self._next_id += 1
        payload: dict[str, Any] = {"id": msg_id, "method": method}
        if params:
            payload["params"] = params
        if session_id:
            payload["sessionId"] = session_id
        self.ws.send_text(json.dumps(payload, separators=(",", ":")))
        return msg_id

    def call(
        self,
        method: str,
        params: dict | None = None,
        timeout: float = 10.0,
        session_id: str | None = None,
    ) -> dict:
        deadline = time.monotonic() + max(0.01, timeout)
        msg_id = self._send(method, params, session_id)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise CDPTimeout(f"CDP {method} timed out")
            try:
                raw = self.ws.recv(remaining)
            except CDPTimeout as exc:
                raise CDPTimeout(f"CDP {method} timed out") from exc
            try:
                data = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise WebSocketError(f"invalid CDP JSON: {exc}") from exc
            if "id" in data:
                if data.get("id") == msg_id:
                    if "error" in data:
                        err = data["error"]
                        raise CDPError(
                            f"{method}: {err.get('message', err)}",
                            err.get("code") if isinstance(err, dict) else None,
                        )
                    return data.get("result") or {}
                if isinstance(data.get("id"), int):
                    self._unexpected_responses[data["id"]] = data
                continue
            self.events.append(data)

    def next_event(self, timeout: float) -> dict:
        """Читает одно событие CDP (ответы на чужие id пропускает)."""
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise CDPTimeout("no event before timeout")
            raw = self.ws.recv(remaining)
            try:
                data = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise WebSocketError(f"invalid CDP JSON: {exc}") from exc
            if "id" in data:
                if isinstance(data.get("id"), int):
                    self._unexpected_responses[data["id"]] = data
                continue
            return data

    def pop_event(self, predicate: Callable[[dict], bool]) -> dict | None:
        for i, ev in enumerate(self.events):
            try:
                if predicate(ev):
                    del self.events[i]
                    return ev
            except Exception:
                continue
        return None

    def clear_events(self) -> None:
        self.events.clear()

    def close(self) -> None:
        try:
            self.ws.close()
        except Exception:
            pass
