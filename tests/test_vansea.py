"""End-to-end tests for vansea.  Run with ``python3 -m unittest discover -s tests``."""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from vansea import capture as cap  # noqa: E402
from vansea import catalog as catalog_mod  # noqa: E402
from vansea import protocol as proto  # noqa: E402
from vansea import transport  # noqa: E402
from vansea.mitm import ca as mitm_ca  # noqa: E402
from vansea.mitm import http_proxy, tcp_relay  # noqa: E402

SAMPLE = ROOT / "samples" / "sample_capture.jsonl"


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def wait_for(predicate, timeout=5.0, interval=0.05):
    end = time.time() + timeout
    while time.time() < end:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    return predicate()


def read_jsonl(path):
    p = pathlib.Path(path)
    if not p.exists():
        return []
    return [json.loads(line) for line in p.read_text().splitlines() if line.strip()]


class HomeMixin:
    """Isolated VANSEA_HOME per test."""

    def setUp(self):
        self.home = pathlib.Path(tempfile.mkdtemp(prefix="vansea-test-"))
        self._old_home = os.environ.get("VANSEA_HOME")
        os.environ["VANSEA_HOME"] = str(self.home)

    def tearDown(self):
        if self._old_home is None:
            os.environ.pop("VANSEA_HOME", None)
        else:
            os.environ["VANSEA_HOME"] = self._old_home
        shutil.rmtree(self.home, ignore_errors=True)

    def cli(self, *args, check=True):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "bin" / "vansea"), *args],
            capture_output=True, text=True, env=dict(os.environ), timeout=60,
        )
        if check and proc.returncode != 0:
            self.fail(f"vansea {' '.join(args)} failed ({proc.returncode}):\n{proc.stdout}\n{proc.stderr}")
        return proc


class ProtocolTests(unittest.TestCase):
    def test_varint_roundtrip(self):
        for n in (0, 1, 127, 128, 16383, 16384, 2097151, 268435455):
            buf = proto.encode_varint(n)
            value, used = proto.decode_varint(buf)
            self.assertEqual(value, n)
            self.assertEqual(used, len(buf))

    def test_mqtt_publish_roundtrip(self):
        pkt = proto.build_mqtt_publish("vansea/8f3a/up", b'{"dps":{"1":true}}', qos=0)
        packets, rest = proto.parse_mqtt_stream(pkt)
        self.assertEqual(rest, b"")
        self.assertEqual(len(packets), 1)
        p = packets[0]
        self.assertEqual(p["name"], "PUBLISH")
        self.assertEqual(p["topic"], "vansea/8f3a/up")
        self.assertEqual(p["payload"], b'{"dps":{"1":true}}')

    def test_mqtt_connect_fields(self):
        pkt = proto.build_mqtt_connect(client_id="cid", username="u", password="p", keepalive=60)
        packets, _ = proto.parse_mqtt_stream(pkt)
        self.assertEqual(packets[0]["name"], "CONNECT")
        self.assertEqual(packets[0]["client_id"], "cid")
        self.assertEqual(packets[0]["username"], "u")
        self.assertEqual(packets[0]["password_len"], 1)

    def test_tuya_dps_roundtrip(self):
        dps = {1: True, 3: "strong", 4: 87, 5: "charging", 15: False}
        payload = proto.build_tuya_dps(dps)
        self.assertEqual(proto.parse_tuya_dps(payload), dps)

    def test_tuya_frame_roundtrip(self):
        frame = proto.build_tuya_frame(0x09, proto.build_tuya_dps({4: 55}))
        parsed, consumed = proto.parse_tuya_frame(frame)
        self.assertEqual(consumed, len(frame))
        self.assertTrue(parsed["crc_ok"])
        self.assertEqual(parsed["cmd_name"], "CONTROL")
        self.assertEqual(proto.decode_maybe_tuya_payload(parsed["payload"]), {4: 55})

    def test_partial_stream_is_buffered(self):
        pkt = proto.build_mqtt_publish("t/1", b"hello")
        packets, rest = proto.parse_mqtt_stream(pkt[:3])
        self.assertEqual(packets, [])
        self.assertEqual(rest, pkt[:3])
        packets, rest = proto.parse_mqtt_stream(pkt[:3] + pkt[3:])
        self.assertEqual(len(packets), 1)
        self.assertEqual(rest, b"")


class CatalogTests(unittest.TestCase):
    def setUp(self):
        self.records = list(cap.iter_records(SAMPLE))
        self.catalog = catalog_mod.build_catalog(self.records, source=str(SAMPLE))
        self.entries = self.catalog["entries"]

    def test_expected_actions(self):
        for name in ("start_clean", "pause", "go_dock", "set_fan_speed", "find_robot", "get_status"):
            self.assertIn(name, self.entries)

    def test_server_replies_are_not_commands(self):
        for entry in self.entries.values():
            self.assertNotEqual(entry.get("dir"), "s2c")
        self.assertNotIn("unknown:a167d35c", self.entries)

    def test_pause_is_not_confused_with_mode(self):
        self.assertEqual(self.entries["pause"]["dps"], {"2": "pause"})
        self.assertNotIn("set_mode", self.entries)

    def test_opaque_payload_kept_as_unknown(self):
        unknown = [k for k in self.entries if k.startswith("unknown:")]
        self.assertEqual(len(unknown), 1)
        self.assertIsNone(self.entries[unknown[0]]["payload_text"])

    def test_same_action_on_two_channels_becomes_variant(self):
        self.assertEqual(self.entries["start_clean"]["stream"], "http")
        self.assertIn("start_clean@mqtt", self.entries)
        self.assertEqual(self.entries["start_clean@mqtt"]["stream"], "mqtt")
        self.assertIn("get_status@mqtt", self.entries)

    def test_label_override_wins(self):
        records = self.records
        idx = next(i for i, r in enumerate(records) if r["dir"] == "c2s"
                   and (r.get("payload_text") or "").startswith("9f8a") is False
                   and r.get("size", 0) > 16 and r.get("payload_text") is None)
        cat = catalog_mod.build_catalog(records, overrides={str(idx): "my_custom"})
        self.assertIn("my_custom", cat["entries"])
        self.assertTrue(cat["entries"]["my_custom"]["labeled"])

    def test_apply_args_rewrites_payload(self):
        entry = dict(self.entries["set_fan_speed"])
        out = catalog_mod.apply_args(entry, {"3": "quiet"})
        self.assertEqual(out["dps"], {"3": "quiet"})
        self.assertEqual(json.loads(bytes.fromhex(out["payload_hex"]))["dps"], {"3": "quiet"})

    def test_table_renders(self):
        text = catalog_mod.render_table(self.catalog)
        self.assertIn("pause", text)
        self.assertIn("ACTION", text)


class CliTests(HomeMixin, unittest.TestCase):
    def test_init_analyze_commands_spec(self):
        self.cli("init")
        self.assertTrue((self.home / "config.json").exists())
        analyze = self.cli("analyze", str(SAMPLE))
        self.assertIn("actions", analyze.stdout)
        listing = self.cli("commands")
        self.assertIn("start_clean", listing.stdout)
        spec = self.cli("spec", "go_dock")
        entry = json.loads(spec.stdout)
        self.assertEqual(entry["dps"], {"15": True})

    def test_analyze_json_catalog(self):
        self.cli("init")
        proc = self.cli("analyze", str(SAMPLE), "--json")
        catalog = json.loads(proc.stdout)
        self.assertEqual(catalog["source"], str(SAMPLE))
        self.assertGreater(catalog["entry_count"], 5)

    def test_label_then_reanalyze(self):
        self.cli("init")
        self.cli("analyze", str(SAMPLE))
        unknown_idx = None
        for i, rec in enumerate(read_jsonl(SAMPLE)):
            if rec["dir"] == "c2s" and rec.get("payload_text") is None and rec.get("size"):
                unknown_idx = i
        self.assertIsNotNone(unknown_idx)
        self.cli("label", "encrypted_cmd", "--index", str(unknown_idx), "--capture", str(SAMPLE))
        self.cli("analyze", str(SAMPLE))
        self.assertIn("encrypted_cmd", self.cli("commands").stdout)

    def test_decode_and_summary(self):
        self.cli("init")
        frame = proto.build_tuya_frame(0x09, proto.build_tuya_dps({4: 61, 5: "idle"}))
        out = json.loads(self.cli("decode", frame.hex()).stdout)
        self.assertEqual(out["kind"], "tuya_dps")
        self.assertEqual(out["dps"]["4"], 61)
        summary = json.loads(self.cli("summary", str(SAMPLE)).stdout)
        self.assertEqual(summary["records"], 11)

    def test_send_against_local_http(self):
        import http.server

        hits = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get("content-length") or 0)
                hits.append((self.path, self.rfile.read(n)))
                body = b'{"code":0}'
                self.send_response(200)
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            self.cli("init")
            self.cli("config", "--set", "device.tls=false")
            self.cli("analyze", str(SAMPLE))
            port = srv.server_address[1]
            proc = self.cli("send", "start_clean", "--host", "127.0.0.1", "--port", str(port))
            result = json.loads(proc.stdout)
            self.assertTrue(result["ok"])
            self.assertEqual(result["status"], 200)
            self.assertEqual(hits[-1][0], "/api/v1/devices/8f3a/control")
            self.assertEqual(json.loads(hits[-1][1])["commands"][0]["code"], "switch_go")
        finally:
            srv.shutdown()


class McpTests(HomeMixin, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.cli("init")
        self.cli("analyze", str(SAMPLE))
        self.proc = subprocess.Popen(
            [sys.executable, str(ROOT / "bin" / "vansea"), "mcp"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, env=dict(os.environ),
        )

    def tearDown(self):
        try:
            self.proc.stdin.close()
        except Exception:
            pass
        self.proc.wait(timeout=10)
        try:
            self.proc.stdout.close()
        except Exception:
            pass
        super().tearDown()

    def rpc(self, msg):
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        self.assertTrue(line, "MCP server closed stdout")
        return json.loads(line)

    def test_full_session(self):
        init = self.rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                         "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                                    "clientInfo": {"name": "test", "version": "1"}}})
        self.assertEqual(init["result"]["serverInfo"]["name"], "vansea")
        self.assertIn("tools", init["result"]["capabilities"])

        # notification must not produce a response
        self.proc.stdin.write(json.dumps({"jsonrpc": "2.0",
                                          "method": "notifications/initialized"}) + "\n")
        self.proc.stdin.flush()

        listed = self.rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = {t["name"] for t in listed["result"]["tools"]}
        self.assertIn("vacuum_list_commands", names)
        self.assertIn("vacuum_send", names)
        self.assertIn("vacuum_replay", names)

        call = self.rpc({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                         "params": {"name": "vacuum_list_commands", "arguments": {}}})
        payload = json.loads(call["result"]["content"][0]["text"])
        self.assertFalse(call["result"]["isError"])
        self.assertGreaterEqual(payload["count"], 6)
        self.assertIn("pause", {a["action"] for a in payload["actions"]})

        desc = self.rpc({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                         "params": {"name": "vacuum_describe", "arguments": {"action": "go_dock"}}})
        described = json.loads(desc["result"]["content"][0]["text"])
        self.assertEqual(described["action"], "go_dock")
        self.assertEqual(described["dps"], {"15": True})

        res = self.rpc({"jsonrpc": "2.0", "id": 5, "method": "resources/read",
                        "params": {"uri": "vansea://catalog"}})
        self.assertIn("go_dock", res["result"]["contents"][0]["text"])

        bad = self.rpc({"jsonrpc": "2.0", "id": 6, "method": "tools/call",
                        "params": {"name": "nope", "arguments": {}}})
        self.assertTrue(bad["result"]["isError"])

        unknown_method = self.rpc({"jsonrpc": "2.0", "id": 7, "method": "does/not/exist"})
        self.assertEqual(unknown_method["error"]["code"], -32601)

    def test_fan_speed_tool_rejects_bad_level(self):
        call = self.rpc({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                         "params": {"name": "vacuum_set_fan_speed",
                                    "arguments": {"level": "turbo"}}})
        self.assertTrue(call["result"]["isError"])


class StubBroker(threading.Thread):
    """Tiny MQTT broker that ACKs CONNECT and echoes PUBLISH back."""

    def __init__(self, certfile=None, keyfile=None):
        super().__init__(daemon=True)
        self.port = free_port()
        self.received = []
        self.ctx = None
        if certfile:
            self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.ctx.load_cert_chain(str(certfile), str(keyfile))
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", self.port))
        self.sock.listen(5)

    def run(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        try:
            if self.ctx is not None:
                conn = self.ctx.wrap_socket(conn, server_side=True)
            conn.settimeout(5)
            buf = b""
            while True:
                chunk = conn.recv(65536)
                if not chunk:
                    return
                buf += chunk
                packets, buf = proto.parse_mqtt_stream(buf)
                for pkt in packets:
                    if pkt["name"] == "CONNECT":
                        conn.sendall(b"\x20\x02\x00\x00")
                    elif pkt["name"] == "PUBLISH":
                        self.received.append((pkt["topic"], pkt["payload"]))
                        conn.sendall(proto.build_mqtt_publish(pkt["topic"], pkt["payload"]))
                    elif pkt["name"] == "SUBSCRIBE":
                        pid = pkt.get("packet_id") or 1
                        conn.sendall(bytes([0x90, 3]) + pid.to_bytes(2, "big") + b"\x00")
        except (OSError, ssl.SSLError):
            return
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def stop(self):
        try:
            self.sock.close()
        except OSError:
            pass


class TransportTests(HomeMixin, unittest.TestCase):
    def test_mqtt_client_publish_and_collect(self):
        broker = StubBroker()
        broker.start()
        try:
            with transport.MQTTClient("127.0.0.1", broker.port, tls=False, timeout=5) as client:
                client.publish("vansea/8f3a/up", b'{"dps":{"15":true}}')
                replies = client.collect(1.0)
            self.assertEqual(broker.received[0][0], "vansea/8f3a/up")
            self.assertEqual(broker.received[0][1], b'{"dps":{"15":true}}')
            self.assertTrue(any(r.get("name") == "PUBLISH" for r in replies), replies)
        finally:
            broker.stop()


class MitmTests(HomeMixin, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.cli("init")
        self.capture = self.home / "captures" / "mitm.jsonl"
        self.ca_pem, _key = mitm_ca.ensure_ca()

    def test_ca_files_exist(self):
        cert, key = mitm_ca.ensure_ca()
        self.assertTrue(pathlib.Path(cert).exists())
        self.assertTrue(pathlib.Path(key).exists())
        leaf_cert, leaf_key = mitm_ca.gen_leaf("localhost")
        self.assertTrue(pathlib.Path(leaf_cert).exists())
        self.assertTrue(pathlib.Path(leaf_key).exists())

    def test_http_proxy_captures_plain_request(self):
        import http.server

        class Origin(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = b'{"dps":{"4":77}}'
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        origin = http.server.HTTPServer(("127.0.0.1", 0), Origin)
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        proxy_port = free_port()
        threading.Thread(
            target=http_proxy.serve,
            args=(proxy_port,), kwargs={"capture_path": str(self.capture),
                                        "bind": "127.0.0.1", "verbose": False},
            daemon=True,
        ).start()
        try:
            self.assertTrue(wait_for(lambda: self._port_open(proxy_port)))
            conn = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
            url = f"http://127.0.0.1:{origin.server_address[1]}/api/v1/status"
            conn.sendall(f"GET {url} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode())
            data = b""
            while b"\r\n\r\n" not in data or b'"4":77' not in data:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                data += chunk
            conn.close()
            self.assertIn(b"200", data.split(b"\r\n")[0])
            records = wait_for(lambda: read_jsonl(self.capture))
            self.assertEqual(len(records), 2, records)
            c2s = next(r for r in records if r["dir"] == "c2s")
            self.assertEqual(c2s["method"], "GET")
            self.assertEqual(c2s["path"], "/api/v1/status")
            s2c = next(r for r in records if r["dir"] == "s2c")
            self.assertEqual(s2c["status"], 200)
            self.assertIn("77", s2c["payload_text"])
        finally:
            origin.shutdown()

    def test_transparent_tls_proxy_decrypts_and_captures(self):
        import http.server

        leaf_cert, leaf_key = mitm_ca.gen_leaf("localhost")

        class Origin(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get("content-length") or 0)
                body = json.dumps({"got": self.rfile.read(n).decode()}).encode()
                self.send_response(200)
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        origin = http.server.HTTPServer(("127.0.0.1", 0), Origin)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(leaf_cert), str(leaf_key))
        origin.socket = ctx.wrap_socket(origin.socket, server_side=True)
        threading.Thread(target=origin.serve_forever, daemon=True).start()

        old_cafile = os.environ.get("SSL_CERT_FILE")
        os.environ["SSL_CERT_FILE"] = str(self.ca_pem)  # let the proxy verify our test origin
        listen_port = free_port()
        threading.Thread(
            target=http_proxy.serve_transparent,
            args=(listen_port,),
            kwargs={"capture_path": str(self.capture), "bind": "127.0.0.1",
                    "verbose": False, "upstream_port": origin.server_address[1]},
            daemon=True,
        ).start()
        try:
            self.assertTrue(wait_for(lambda: self._port_open(listen_port)))
            client_ctx = ssl.create_default_context(cafile=str(self.ca_pem))
            raw = socket.create_connection(("127.0.0.1", listen_port), timeout=5)
            sock = client_ctx.wrap_socket(raw, server_hostname="localhost")
            body = b'{"dps":{"1":true}}'
            sock.sendall(b"POST /api/v1/devices/8f3a/control HTTP/1.1\r\n"
                         b"Host: localhost\r\nContent-Length: "
                         + str(len(body)).encode() + b"\r\n\r\n" + body)
            data = b""
            while b'"got"' not in data:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                data += chunk
            sock.close()
            self.assertIn(b"got", data)
            records = wait_for(lambda: read_jsonl(self.capture))
            self.assertEqual(len(records), 2, records)
            c2s = next(r for r in records if r["dir"] == "c2s")
            self.assertEqual(c2s["path"], "/api/v1/devices/8f3a/control")
            self.assertEqual(c2s["payload_text"], body.decode())
        finally:
            if old_cafile is None:
                os.environ.pop("SSL_CERT_FILE", None)
            else:
                os.environ["SSL_CERT_FILE"] = old_cafile
            origin.shutdown()

    def test_relay_captures_mqtt_publish(self):
        leaf_cert, leaf_key = mitm_ca.gen_leaf("localhost")
        broker = StubBroker(leaf_cert, leaf_key)
        broker.start()
        listen_port = free_port()
        threading.Thread(
            target=tcp_relay.serve,
            args=(listen_port,),
            kwargs={"upstream": f"localhost:{broker.port}", "capture_path": str(self.capture),
                    "bind": "127.0.0.1", "tls": True, "verbose": False,
                    "insecure_upstream": True},
            daemon=True,
        ).start()
        try:
            self.assertTrue(wait_for(lambda: self._port_open(listen_port)))
            with transport.MQTTClient("localhost", listen_port, tls=True, insecure=True,
                                      timeout=5) as client:
                client.publish("vansea/8f3a/up", b'{"dps":{"15":true}}')
                client.collect(1.0)
            records = wait_for(lambda: read_jsonl(self.capture))
            self.assertTrue(records, "relay captured nothing")
            c2s = [r for r in records if r["dir"] == "c2s" and r.get("topic")]
            self.assertTrue(c2s, records)
            self.assertEqual(c2s[0]["topic"], "vansea/8f3a/up")
            self.assertEqual(c2s[0]["payload_text"], '{"dps":{"15":true}}')
            self.assertEqual(broker.received[0][0], "vansea/8f3a/up")
        finally:
            broker.stop()

    @staticmethod
    def _port_open(port: int) -> bool:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            return False


if __name__ == "__main__":
    unittest.main(verbosity=2)
