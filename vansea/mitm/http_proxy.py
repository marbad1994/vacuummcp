"""Intercepting HTTP/HTTPS proxy.

Point the phone's Wi-Fi proxy at this machine (``<pc-ip>:8080``) and install
``~/.vansea/certs/ca.pem`` as a trusted CA on the phone. Every request and
response is appended to the capture file.

Also usable in transparent mode (``--transparent 443``) for devices that cannot
be told to use a proxy but whose traffic can be redirected here.
"""

from __future__ import annotations

import http.client
import socket
import ssl
import threading
import urllib.parse

from .. import capture as cap
from . import ca
from .common import (LineReader, addr_str, consume, parse_http_head, parse_request_line,
                     peek, split_hostport)

HOP_BY_HOP = {
    "connection", "proxy-connection", "keep-alive", "transfer-encoding",
    "te", "trailer", "upgrade", "proxy-authenticate", "proxy-authorization",
}


def _tls_server_context(host: str | None):
    """Server context that mints a leaf cert per SNI name on demand."""
    seen: dict[int, str] = {}
    default_host = host or "localhost"
    default_crt, default_key = ca.gen_leaf(default_host)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(default_crt), str(default_key))

    def sni_callback(sslobj, server_name, _initial_ctx):
        if not server_name:
            return
        seen[id(sslobj)] = server_name
        try:
            crt, key = ca.gen_leaf(server_name)
            new_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            new_ctx.load_cert_chain(str(crt), str(key))
            sslobj.context = new_ctx
        except Exception:  # fall back to the default cert
            pass

    ctx.sni_callback = sni_callback
    return ctx, seen


def wrap_server_tls(raw: socket.socket, host: str | None, timeout: float = 10.0):
    """Terminate TLS from the client. Returns ``(ssock, sni_host)``."""
    ctx, seen = _tls_server_context(host)
    ssock = ctx.wrap_socket(raw, server_side=True)
    ssock.settimeout(timeout)
    sni = seen.get(id(ssock))
    return ssock, sni


def _rewrite_response(status: int, reason: str, headers: list[tuple[str, str]], body: bytes) -> bytes:
    keep = []
    for k, v in headers:
        lk = k.lower()
        if lk in HOP_BY_HOP or lk == "content-length":
            continue
        keep.append((k, v))
    keep.append(("Content-Length", str(len(body))))
    keep.append(("Connection", "close"))
    out = [f"HTTP/1.1 {status} {reason or ''}".rstrip()]
    out += [f"{k}: {v}" for k, v in keep]
    head = ("\r\n".join(out) + "\r\n\r\n").encode("iso-8859-1", "replace")
    return head + body


def _error_response(status: int, text: str) -> bytes:
    body = text.encode()
    return (
        f"HTTP/1.1 {status} {text}\r\nContent-Type: text/plain\r\n"
        f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body
    )


def http_session(
    client: socket.socket,
    client_addr: str,
    host: str,
    writer: cap.CaptureWriter | None,
    initial: bytes = b"",
    upstream_host: str | None = None,
    upstream_port: int | None = None,
    upstream_tls: bool = True,
    client_tls: bool = False,
    verbose: bool = True,
    timeout: float = 10.0,
):
    """Proxy HTTP requests arriving on *client* until it closes."""
    reader = LineReader(client, initial)
    while True:
        try:
            head = reader.read_until(b"\r\n\r\n")
        except (OSError, ValueError, ssl.SSLError):
            break
        if not head or b"\r\n\r\n" not in head:
            break
        first, headers = parse_http_head(head)
        method, target, version = parse_request_line(first)
        if not method:
            break
        if headers.get("expect", "").lower() == "100-continue":
            try:
                client.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
            except OSError:
                break

        # absolute-URI requests (plain HTTP proxying)
        req_host, req_port, req_path, scheme = host, upstream_port, target, None
        if target.startswith(("http://", "https://")):
            u = urllib.parse.urlsplit(target)
            scheme = u.scheme
            req_host = u.hostname or host
            req_port = u.port or (443 if u.scheme == "https" else 80)
            req_path = (u.path or "/") + (("?" + u.query) if u.query else "")
        if req_port is None:
            req_port = 443 if upstream_tls else 80
        req_path = req_path or "/"
        if not req_path.startswith("/") and method != "CONNECT":
            req_path = "/" + req_path

        try:
            body = reader.read_body(headers)
        except (OSError, ValueError, ssl.SSLError):
            break

        rec_c2s = cap.make_record(
            "http", "c2s", client_addr, f"{req_host}:{req_port}", body,
            host=req_host, port=req_port, proto="https" if upstream_tls else "http",
            method=method, path=req_path, headers=headers,
        )
        if writer is not None:
            writer.add(rec_c2s)
        if verbose:
            print(f"[http] -> {method} {req_host}:{req_port}{req_path} "
                  f"({len(body)}B)", flush=True)

        # forward upstream
        use_tls = upstream_tls if scheme is None else (scheme == "https")
        fwd_headers = {k: v for k, v in headers.items() if k not in HOP_BY_HOP and k != "host"}
        fwd_headers["host"] = req_host if req_port in (80, 443) else f"{req_host}:{req_port}"
        conn_cls = http.client.HTTPSConnection if use_tls else http.client.HTTPConnection
        kwargs = {"timeout": timeout}
        if use_tls:
            kwargs["context"] = ssl.create_default_context()
        conn = conn_cls(req_host, req_port, **kwargs)
        try:
            conn.request(method, req_path, body=body if body else None, headers=fwd_headers)
            resp = conn.getresponse()
            resp_body = resp.read()
            resp_headers = list(resp.getheaders())
            status, reason = resp.status, resp.reason
        except Exception as exc:  # network errors must not kill the proxy
            if verbose:
                print(f"[http] !! {method} {req_host}{req_path}: {exc}", flush=True)
            try:
                client.sendall(_error_response(502, f"vansea proxy upstream error: {exc}"))
            except OSError:
                pass
            break
        finally:
            conn.close()

        rec_s2c = cap.make_record(
            "http", "s2c", f"{req_host}:{req_port}", client_addr, resp_body,
            host=req_host, port=req_port, proto="https" if upstream_tls else "http",
            method=method, path=req_path, status=status,
            headers={k.lower(): v for k, v in resp_headers},
        )
        if writer is not None:
            writer.add(rec_s2c)
        if verbose:
            print(f"[http] <- {status} {req_host}{req_path} ({len(resp_body)}B)", flush=True)

        try:
            client.sendall(_rewrite_response(status, reason, resp_headers, resp_body))
        except OSError:
            break
        break  # Connection: close


def _handle_proxy_client(raw: socket.socket, addr, writer, verbose: bool):
    client_addr = addr_str(f"{addr[0]}:{addr[1]}")
    raw.settimeout(30)
    first = peek(raw)
    if not first:
        raw.close()
        return

    if first[:7].upper() == b"CONNECT":
        # eat only the CONNECT head so the TLS ClientHello stays in the socket
        end = first.find(b"\r\n\r\n")
        if end < 0:
            raw.close()
            return
        head = consume(raw, end + 4).decode("iso-8859-1", "replace")
        first_line, _headers = parse_http_head(head)
        _, target, _ = parse_request_line(first_line)
        host, port = split_hostport(target or "", 443)
        try:
            raw.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        except OSError:
            raw.close()
            return
        try:
            ssock, sni = wrap_server_tls(raw, host)
        except (ssl.SSLError, OSError) as exc:
            if verbose:
                print(f"[http] TLS handshake failed for {host}: {exc}", flush=True)
            try:
                raw.close()
            except OSError:
                pass
            return
        try:
            http_session(
                ssock, client_addr, sni or host, writer,
                upstream_host=host, upstream_port=port, upstream_tls=True,
                client_tls=True, verbose=verbose,
            )
        finally:
            _safe_close(ssock)
        return

    # plain HTTP through the proxy (absolute URI) or transparent HTTP
    if first.split(b" ", 1)[0].isalpha():  # e.g. b"GET" / b"POST"
        try:
            http_session(raw, client_addr, "localhost", writer,
                         upstream_tls=False, verbose=verbose)
        finally:
            _safe_close(raw)
        return
    _safe_close(raw)


def _safe_close(sock) -> None:
    try:
        sock.close()
    except OSError:
        pass


def _handle_transparent(raw: socket.socket, addr, writer, verbose: bool, default_port: int = 443):
    """Transparent listener: TLS-terminate whatever arrives and proxy it."""
    client_addr = addr_str(f"{addr[0]}:{addr[1]}")
    raw.settimeout(30)
    first = peek(raw)
    if not first:
        raw.close()
        return
    if first[0] == 0x16:  # TLS client hello -> SNI picks the host
        try:
            ssock, sni = wrap_server_tls(raw, None)
        except (ssl.SSLError, OSError) as exc:
            if verbose:
                print(f"[http] transparent TLS handshake failed: {exc}", flush=True)
            _safe_close(raw)
            return
        host = sni or "unknown"
        try:
            http_session(
                ssock, client_addr, host, writer, upstream_host=host,
                upstream_port=default_port, upstream_tls=True, client_tls=True,
                verbose=verbose,
            )
        finally:
            _safe_close(ssock)
        return
    try:
        http_session(raw, client_addr, "localhost", writer,
                     upstream_port=default_port, upstream_tls=False, verbose=verbose)
    finally:
        _safe_close(raw)


def serve(port: int = 8080, capture_path=None, bind: str = "0.0.0.0",
          verbose: bool = True, ready_cb=None) -> None:
    """Run the HTTP(S) intercepting proxy until interrupted."""
    ca.ensure_ca()
    writer = cap.CaptureWriter(capture_path)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((bind, port))
    srv.listen(128)
    if verbose:
        print(f"[http] proxy listening on {bind}:{port} -> {writer.path}", flush=True)
        print(f"[http] install the CA on the phone: {ca.ca_paths()[0]}", flush=True)
    if ready_cb:
        ready_cb()
    try:
        while True:
            conn, addr = srv.accept()
            threading.Thread(
                target=_handle_proxy_client, args=(conn, addr, writer, verbose),
                daemon=True,
            ).start()
    except KeyboardInterrupt:
        pass
    finally:
        srv.close()
        writer.close()


def serve_transparent(port: int = 443, capture_path=None, bind: str = "0.0.0.0",
                      verbose: bool = True, upstream_port: int | None = None) -> None:
    """Transparent HTTP/HTTPS listener (uses SNI to find the real host)."""
    ca.ensure_ca()
    writer = cap.CaptureWriter(capture_path)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((bind, port))
    srv.listen(128)
    if verbose:
        print(f"[http] transparent listener on {bind}:{port} -> {writer.path}", flush=True)
    up_port = upstream_port or 443
    try:
        while True:
            conn, addr = srv.accept()
            threading.Thread(
                target=_handle_transparent, args=(conn, addr, writer, verbose, up_port),
                daemon=True,
            ).start()
    except KeyboardInterrupt:
        pass
    finally:
        srv.close()
        writer.close()
