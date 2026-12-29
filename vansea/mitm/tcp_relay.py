"""TLS-terminating TCP relay for non-HTTP protocols (typically MQTT on 8883).

    vansea relay --listen 8883                 # upstream host taken from SNI
    vansea relay --listen 8883 --upstream api.vendor.com:8883

Redirect the phone's traffic for that port here (proxy apps / iptables / ARP
redirection), install the CA on the phone, and every MQTT PUBLISH is decoded and
written to the capture file with its topic.
"""

from __future__ import annotations

import socket
import ssl
import threading
import time

from .. import capture as cap
from .. import protocol as proto
from . import ca
from .common import (LineReader, addr_str, log_mqtt_packet, parse_http_head, parse_request_line,
                     peek, split_hostport)
from .http_proxy import http_session, wrap_server_tls

MAX_SNIFF = 1 << 20


def _emit_raw(writer, direction, src, dst, host, port, data: bytes, note="raw"):
    if not data:
        return
    rec = cap.make_record(
        "tcp", direction, src, dst, data, host=host, port=port, proto="tcp", note=note,
    )
    if writer is not None:
        writer.add(rec)


def _pump(src, dst, direction, writer, host, port, src_name, dst_name, initial=b"", verbose=False):
    """Copy src->dst, parsing MQTT packets as they go; fall back to raw chunks."""
    buf = b""
    pending = b""
    mqtt_ok = True
    raw_noted = False
    chunk = initial
    while True:
        if chunk:
            data = chunk
            chunk = b""
        else:
            try:
                data = src.recv(65536)
            except (OSError, ssl.SSLError):
                break
        if not data:
            break
        try:
            dst.sendall(data)
        except OSError:
            break
        if not mqtt_ok:
            _emit_raw(writer, direction, src_name, dst_name, host, port, data)
            continue
        buf += data
        try:
            packets, pending = proto.parse_mqtt_stream(buf)
        except ValueError:
            packets, pending = [], b""
            mqtt_ok = False
        buf = b""
        for pkt in packets:
            log_mqtt_packet(writer, direction, src_name, dst_name, host, port, pkt)
            if verbose and pkt.get("name") == "PUBLISH":
                print(f"[relay] {direction} topic={pkt.get('topic')} "
                      f"({len(pkt.get('payload') or b'')}B)", flush=True)
        if pending:
            buf = pending
            if len(buf) > MAX_SNIFF:
                # not MQTT after all - dump what we have as raw and stop parsing
                _emit_raw(writer, direction, src_name, dst_name, host, port, buf, note="unparsed")
                mqtt_ok = False
                raw_noted = True
                buf = b""
        if not packets and not pending and not raw_noted and len(data) > 0 and not buf:
            mqtt_ok = False
            _emit_raw(writer, direction, src_name, dst_name, host, port, data, note="unparsed")
            raw_noted = True


def run_session(ssock: socket.socket, client_addr: str, host: str, writer,
                upstream_host: str, upstream_port: int, upstream_tls: bool = True,
                verbose: bool = True, initial: bytes = b"", insecure_upstream: bool = False):
    """Relay one already-TLS-terminated client connection."""
    src_name = client_addr
    dst_name = f"{upstream_host}:{upstream_port}"

    # what protocol is this?
    reader = LineReader(ssock, initial)
    if not reader.buf:
        reader.fill(0.3)
    head = reader.take_rest()

    if proto.looks_like_http(head):
        return http_session(
            ssock, client_addr, host, writer, initial=head,
            upstream_host=upstream_host, upstream_port=upstream_port,
            upstream_tls=upstream_tls, verbose=verbose,
        )

    try:
        up = socket.create_connection((upstream_host, upstream_port), timeout=10)
    except OSError as exc:
        if verbose:
            print(f"[relay] upstream {dst_name} unreachable: {exc}", flush=True)
        try:
            ssock.close()
        except OSError:
            pass
        return
    if upstream_tls:
        ctx = ssl.create_default_context()
        if insecure_upstream:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        try:
            up = ctx.wrap_socket(up, server_hostname=upstream_host)
        except (ssl.SSLError, OSError) as exc:
            if verbose:
                print(f"[relay] upstream TLS failed for {dst_name}: {exc}", flush=True)
            try:
                up.close()
            except OSError:
                pass
            return

    threads = [
        threading.Thread(target=_pump, args=(ssock, up, "c2s", writer, upstream_host,
                                             upstream_port, src_name, dst_name, head, verbose),
                         daemon=True),
        threading.Thread(target=_pump, args=(up, ssock, "s2c", writer, upstream_host,
                                             upstream_port, dst_name, src_name, b"", verbose),
                         daemon=True),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=1800)
    for s in (ssock, up):
        try:
            s.close()
        except OSError:
            pass


def _handle(raw: socket.socket, addr, writer, listen_port, upstream, upstream_tls, verbose,
            insecure_upstream=False):
    client_addr = addr_str(f"{addr[0]}:{addr[1]}")
    raw.settimeout(30)
    first = peek(raw)  # sniff only: never consume the ClientHello
    if not first:
        raw.close()
        return

    sni = None
    if first[0] == 0x16:  # TLS
        try:
            ssock, sni = wrap_server_tls(raw, upstream[0] if upstream else None)
        except (ssl.SSLError, OSError) as exc:
            if verbose:
                print(f"[relay] TLS handshake failed: {exc}", flush=True)
            try:
                raw.close()
            except OSError:
                pass
            return
        sock = ssock
    else:
        sock = raw

    if upstream and upstream_port_ok(upstream):
        up_host, up_port = upstream
    elif sni:
        up_host, up_port = sni, listen_port
    else:
        if verbose:
            print("[relay] cannot determine upstream host (no SNI); pass --upstream", flush=True)
        try:
            sock.close()
        except OSError:
            pass
        return

    try:
        run_session(sock, client_addr, sni or up_host, writer, up_host, up_port,
                    upstream_tls=upstream_tls, verbose=verbose,
                    initial=b"",
                    insecure_upstream=insecure_upstream)
    finally:
        try:
            sock.close()
        except OSError:
            pass


def upstream_port_ok(upstream) -> bool:
    return bool(upstream and upstream[0] and upstream[1])


def serve(listen: int = 8883, upstream: str | None = None, capture_path=None,
          bind: str = "0.0.0.0", tls: bool = True, verbose: bool = True,
          insecure_upstream: bool = False) -> None:
    """Listen on *listen* and relay/decrypt to the real server."""
    ca.ensure_ca()
    writer = cap.CaptureWriter(capture_path)
    up = None
    if upstream:
        host, port = split_hostport(upstream, listen)
        up = (host, port)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((bind, listen))
    srv.listen(128)
    if verbose:
        print(f"[relay] listening on {bind}:{listen} -> {writer.path}", flush=True)
        if up:
            print(f"[relay] upstream {up[0]}:{up[1]} tls={tls}", flush=True)
        else:
            print("[relay] upstream host will be taken from TLS SNI", flush=True)
    try:
        while True:
            conn, addr = srv.accept()
            threading.Thread(
                target=_handle,
                args=(conn, addr, writer, listen, up, tls, verbose, insecure_upstream),
                daemon=True,
            ).start()
    except KeyboardInterrupt:
        pass
    finally:
        srv.close()
        writer.close()


def serve_forever_in_thread(*args, **kwargs):
    t = threading.Thread(target=serve, args=args, kwargs=kwargs, daemon=True)
    t.start()
    time.sleep(0.2)
    return t
