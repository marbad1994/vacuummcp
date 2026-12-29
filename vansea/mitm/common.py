"""Shared socket/HTTP helpers for the intercepting proxies."""

from __future__ import annotations

import socket
import ssl

from .. import capture as cap
from .. import protocol as proto


class LineReader:
    """Buffered reader that keeps whatever it pre-read, for socket takeover."""

    def __init__(self, sock, initial: bytes = b""):
        self.sock = sock
        self.buf = bytearray(initial)

    def _fill(self) -> bool:
        chunk = self.sock.recv(65536)
        if not chunk:
            return False
        self.buf += chunk
        return True

    def read_until(self, marker: bytes, max_bytes: int = 1 << 20) -> bytes:
        while True:
            idx = self.buf.find(marker)
            if idx >= 0:
                end = idx + len(marker)
                out = bytes(self.buf[:end])
                del self.buf[:end]
                return out
            if len(self.buf) > max_bytes:
                raise ValueError("header too large")
            if not self._fill():
                out = bytes(self.buf)
                self.buf.clear()
                return out

    def read_exact(self, n: int) -> bytes:
        while len(self.buf) < n:
            if not self._fill():
                break
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def read_chunked(self) -> bytes:
        body = bytearray()
        while True:
            line = self.read_until(b"\r\n")
            if not line:
                return bytes(body)
            token = line.strip().split(b";")[0]
            try:
                size = int(token, 16)
            except ValueError:
                return bytes(body)
            if size == 0:
                while True:
                    trailer = self.read_until(b"\r\n")
                    if trailer in (b"\r\n", b""):
                        break
                return bytes(body)
            body += self.read_exact(size)
            self.read_exact(2)

    def read_body(self, headers: dict) -> bytes:
        te = (headers.get("transfer-encoding") or "").lower()
        if "chunked" in te:
            return self.read_chunked()
        cl = headers.get("content-length")
        if cl:
            try:
                n = int(cl)
            except ValueError:
                return b""
            return self.read_exact(n)
        return b""

    def take_rest(self) -> bytes:
        out = bytes(self.buf)
        self.buf.clear()
        return out

    def fill(self, timeout: float = 0.2) -> bool:
        """Wait briefly for more data; used to sniff a protocol."""
        old = self.sock.gettimeout()
        try:
            self.sock.settimeout(timeout)
            return self._fill()
        except (socket.timeout, TimeoutError, ssl.SSLError):
            return False
        finally:
            try:
                self.sock.settimeout(old)
            except OSError:
                pass


def peek(sock, n: int = 8192) -> bytes:
    """Non-destructive peek at what the peer sent.

    The proxies must sniff the protocol (TLS ClientHello vs. plain HTTP)
    before handing the socket to ``ssl.wrap_socket``; consuming bytes here
    would swallow the ClientHello and stall the handshake.
    """
    try:
        return sock.recv(n, socket.MSG_PEEK)
    except (OSError, ssl.SSLError):
        return b""


def consume(sock, n: int) -> bytes:
    """Read exactly *n* bytes (used to eat a header that was peeked first)."""
    out = bytearray()
    while len(out) < n:
        try:
            chunk = sock.recv(n - len(out))
        except (OSError, ssl.SSLError):
            break
        if not chunk:
            break
        out += chunk
    return bytes(out)


def parse_http_head(head: bytes):
    """Parse a request/response head into ``(first_line, {lower: value})``."""
    text = head.decode("iso-8859-1")
    lines = text.split("\r\n")
    first = lines[0] if lines else ""
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if not line or ":" not in line:
            continue
        k, _, v = line.partition(":")
        headers[k.strip().lower()] = v.strip()
    return first, headers


def parse_request_line(first: str):
    parts = first.split(" ")
    if len(parts) < 3:
        return None, None, None
    return parts[0].upper(), parts[1], parts[2]


def addr_str(addr) -> str:
    host, _, port = str(addr).rpartition(":")
    return f"{host.strip('[]')}:{port}"


def split_hostport(target: str, default_port: int = 443):
    if target.startswith("["):
        host, _, rest = target[1:].partition("]")
        port = rest.lstrip(":")
        return host, int(port) if port else default_port
    if target.count(":") == 1:
        host, _, port = target.rpartition(":")
        try:
            return host, int(port)
        except ValueError:
            return target, default_port
    return target, default_port


def emit(writer: cap.CaptureWriter | None, record: dict) -> dict:
    if writer is not None:
        writer.add(record)
    return record


def log_mqtt_packet(writer, direction, src, dst, host, port, pkt: dict) -> None:
    name = pkt.get("name")
    if name == "PUBLISH":
        payload = pkt.get("payload") or b""
        rec = cap.make_record(
            "mqtt", direction, src, dst, payload,
            host=host, port=port, proto="mqtt", topic=pkt.get("topic"), qos=pkt.get("qos"),
        )
        emit(writer, rec)
    elif name in ("CONNECT", "SUBSCRIBE", "UNSUBSCRIBE"):
        body = dict(pkt)
        body.pop("payload", None)
        if "password" in body:
            body["password_len"] = len(body.pop("password"))
        emit(
            writer,
            cap.make_record(
                "mqtt", direction, src, dst, b"", host=host, port=port, proto="mqtt",
                mqtt_type=name, detail=body,
            ),
        )


def is_http(bytes_: bytes) -> bool:
    return proto.looks_like_http(bytes_)


def is_tls(bytes_: bytes) -> bool:
    return proto.looks_like_tls(bytes_)
