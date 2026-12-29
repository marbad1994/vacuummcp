"""Transports: publish commands over MQTT, HTTP or raw TCP, and replay captures."""

from __future__ import annotations

import http.client
import socket
import ssl
import time
import urllib.parse

from . import capture as cap
from . import protocol as proto


def make_ssl_context(
    insecure: bool = False,
    ca: str | None = None,
    alpn: list[str] | None = None,
    cert: str | None = None,
    key: str | None = None,
) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if ca:
        ctx.load_verify_locations(cafile=ca)
    if cert:
        ctx.load_cert_chain(certfile=cert, keyfile=key)
    if alpn:
        ctx.set_alpn_protocols(alpn)
    return ctx


class MQTTError(RuntimeError):
    pass


class MQTTClient:
    """Minimal MQTT 3.1.1 client (CONNECT/PUBLISH/SUBSCRIBE + read loop)."""

    def __init__(
        self,
        host: str,
        port: int = 1883,
        tls: bool = False,
        insecure: bool = False,
        client_id: str = "vansea-cli",
        username: str | None = None,
        password: str | None = None,
        timeout: float = 5.0,
        ca: str | None = None,
        cert: str | None = None,
        key: str | None = None,
    ):
        self.host = host
        self.port = int(port)
        self.tls = tls
        self.insecure = insecure
        self.client_id = client_id or f"vansea-{int(time.time()) % 100000}"
        self.username = username
        self.password = password
        self.timeout = timeout
        self.ca = ca
        self.cert = cert
        self.key = key
        self.sock: socket.socket | None = None
        self._buf = b""
        self._pid = 0

    # -- lifecycle --------------------------------------------------------
    def connect(self) -> "MQTTClient":
        raw = socket.create_connection((self.host, self.port), timeout=self.timeout)
        raw.settimeout(self.timeout)
        if self.tls:
            ctx = make_ssl_context(self.insecure, self.ca, ["mqtt"], self.cert, self.key)
            self.sock = ctx.wrap_socket(raw, server_hostname=self.host)
        else:
            self.sock = raw
        pkt = proto.build_mqtt_connect(
            client_id=self.client_id,
            username=self.username,
            password=self.password,
            keepalive=60,
        )
        self.sock.sendall(pkt)
        connack = self._read_one(want="CONNACK")
        if connack and connack.get("return_code") not in (0, None):
            raise MQTTError(f"broker refused connection (return_code={connack['return_code']})")
        return self

    def close(self) -> None:
        if self.sock is not None:
            try:
                self.sock.sendall(proto.build_mqtt_disconnect())
            except OSError:
                pass
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None

    def __enter__(self):
        return self.connect()

    def __exit__(self, *exc):
        self.close()

    # -- io ---------------------------------------------------------------
    def _next_pid(self) -> int:
        self._pid = (self._pid % 65535) + 1
        return self._pid

    def _read_one(self, want: str | None = None, timeout: float | None = None):
        """Read packets until one named *want* arrives or the socket is idle."""
        deadline = time.time() + (timeout if timeout is not None else self.timeout)
        while time.time() < deadline:
            packets, self._buf = proto.parse_mqtt_stream(self._buf)
            for pkt in packets:
                if want is None or pkt.get("name") == want:
                    return pkt
            remaining = max(0.05, deadline - time.time())
            self.sock.settimeout(min(remaining, 0.5))
            try:
                chunk = self.sock.recv(4096)
            except (socket.timeout, TimeoutError):
                continue
            except OSError as exc:
                raise MQTTError(f"read failed: {exc}") from exc
            if not chunk:
                break
            self._buf += chunk
        return None

    def publish(self, topic: str, payload: bytes | str, qos: int = 0) -> None:
        if self.sock is None:
            self.connect()
        self.sock.sendall(
            proto.build_mqtt_publish(topic, payload, qos=qos, packet_id=self._next_pid())
        )

    def subscribe(self, topics) -> None:
        if self.sock is None:
            self.connect()
        self.sock.sendall(proto.build_mqtt_subscribe(topics, packet_id=self._next_pid()))

    def collect(self, seconds: float = 2.0) -> list[dict]:
        """Read every packet that arrives in the next *seconds*."""
        out: list[dict] = []
        deadline = time.time() + seconds
        while time.time() < deadline:
            pkt = self._read_one(want=None, timeout=max(0.05, deadline - time.time()))
            if pkt is None:
                break
            out.append(pkt)
        return out

    def request(self, topic: str, payload: bytes | str, seconds: float = 2.0) -> list[dict]:
        self.publish(topic, payload)
        return self.collect(seconds)


def http_send(
    method: str,
    url: str,
    body: bytes | None = None,
    headers: dict | None = None,
    insecure: bool = False,
    timeout: float = 8.0,
):
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"unsupported url: {url!r}")
    conn_cls = (
        http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    )
    kwargs = {}
    if parsed.scheme == "https":
        kwargs["context"] = make_ssl_context(insecure)
    conn = conn_cls(
        parsed.hostname,
        parsed.port or (443 if parsed.scheme == "https" else 80),
        timeout=timeout,
        **kwargs,
    )
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    hdrs = dict(headers or {})
    try:
        conn.request(method.upper(), path, body=body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, dict(resp.getheaders()), data
    finally:
        conn.close()


def tcp_send(host: str, port: int, payload: bytes, tls: bool = False, insecure: bool = False,
             timeout: float = 5.0) -> bytes:
    raw = socket.create_connection((host, port), timeout=timeout)
    sock = raw
    if tls:
        sock = make_ssl_context(insecure).wrap_socket(raw, server_hostname=host)
    try:
        sock.sendall(payload)
        sock.settimeout(timeout)
        try:
            return sock.recv(65535)
        except (socket.timeout, TimeoutError):
            return b""
    finally:
        try:
            sock.close()
        except OSError:
            pass


def replay(rec: dict, cfg: dict, host: str | None = None, port: int | None = None) -> dict:
    """Re-send a captured message verbatim.

    This is the fallback that always works, including for encrypted payloads,
    because the exact bytes the app sent are replayed unchanged.
    """
    dev = cfg.get("device", {})
    stream = rec.get("stream") or rec.get("transport") or "http"
    payload = cap.payload_bytes(rec)
    target_host = host or rec.get("host") or dev.get("host")
    target_port = port or rec.get("port") or dev.get("port")
    insecure = bool(dev.get("insecure", False))

    if stream == "mqtt":
        topic = rec.get("topic") or dev.get("topic")
        if not topic:
            raise ValueError("capture record has no MQTT topic and no default topic configured")
        with MQTTClient(
            target_host,
            int(target_port or 8883),
            tls=bool(dev.get("tls", True)),
            insecure=insecure,
            client_id=dev.get("client_id") or "vansea-replay",
            username=(dev.get("username") or rec.get("username") or None),
            password=(dev.get("password") or rec.get("password") or None),
            ca=dev.get("tls_ca"),
        ) as c:
            c.publish(topic, payload)
            replies = c.collect(1.5)
        return {"ok": True, "transport": "mqtt", "topic": topic, "host": target_host,
                "port": int(target_port or 8883), "bytes": len(payload), "replies": replies}

    if stream == "http":
        base = dev.get("http_base") if rec.get("path") and dev.get("http_base") else None
        if base:
            url = base.rstrip("/") + "/" + (rec.get("path") or "").lstrip("/")
        else:
            scheme = "https" if int(target_port or 0) in (443, 8443) or dev.get("tls", True) else "http"
            scheme = rec.get("scheme") or scheme
            url = f"{scheme}://{target_host}:{target_port}{rec.get('path') or '/'}"
        headers = dict(rec.get("headers") or {})
        headers.update(dev.get("headers") or {})
        for h in ("host", "content-length", "connection"):
            headers.pop(h, None)
        status, rhdrs, body = http_send(rec.get("method") or "POST", url, payload, headers, insecure)
        return {"ok": 200 <= status < 400, "transport": "http", "status": status,
                "url": url, "bytes": len(payload), "response": body[:4000].decode("utf-8", "replace")}

    # raw tcp / tuya style
    reply = tcp_send(target_host, int(target_port or 6668), payload,
                     tls=bool(rec.get("tls")), insecure=insecure)
    return {"ok": True, "transport": "tcp", "host": target_host, "port": int(target_port or 6668),
            "bytes": len(payload), "reply_hex": reply.hex()}


def send_entry(entry: dict, cfg: dict, host: str | None = None, port: int | None = None) -> dict:
    """Send a catalog entry (already prepared with any argument substitutions)."""
    rec = {
        "stream": entry.get("stream") or entry.get("transport"),
        "host": host or entry.get("host"),
        "port": port or entry.get("port"),
        "topic": entry.get("topic"),
        "method": entry.get("method"),
        "path": entry.get("path"),
        "headers": entry.get("headers") or {},
        "payload_hex": entry.get("payload_hex") or "",
        "scheme": entry.get("scheme"),
        "tls": entry.get("tls"),
    }
    return replay(rec, cfg, host=host, port=port)
