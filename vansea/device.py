"""High-level device API shared by the CLI and the MCP server."""

from __future__ import annotations

import time

from . import capture as cap
from . import catalog as catalog_mod
from . import config as config_mod
from . import protocol as proto
from . import transport as transport_mod

# Friendly aliases -> canonical catalog action names.
ALIASES = {
    "start": "start_clean",
    "clean": "start_clean",
    "auto": "start_clean",
    "dock": "go_dock",
    "charge": "go_dock",
    "home": "go_dock",
    "stop": "pause",
    "halt": "pause",
    "fan": "set_fan_speed",
    "suction": "set_fan_speed",
    "find": "find_robot",
    "locate": "find_robot",
    "volume": "set_volume",
    "state": "get_status",
    "status": "get_status",
    "water": "set_water_level",
    "mode": "set_mode",
    "dnd": "do_not_disturb",
}

FAN_LEVELS = {0: "quiet", 1: "normal", 2: "strong", 3: "max", "quiet": 0, "normal": 1, "strong": 2, "max": 3}


class DeviceError(RuntimeError):
    pass


def resolve_action(catalog: dict, action: str) -> str:
    """Resolve an alias to a catalog key (exact match wins)."""
    entries = catalog.get("entries", {})
    if action in entries:
        return action
    alias = ALIASES.get(action.lower())
    if alias and alias in entries:
        return alias
    # case-insensitive / prefix match
    low = action.lower()
    for name in entries:
        if name.lower() == low:
            return name
    for name in entries:
        if name.lower().startswith(low):
            return name
    raise DeviceError(
        f"no catalog entry for {action!r}. Run `vansea commands` to list captured actions, "
        "or `vansea analyze` after recording traffic."
    )


def decode_state(payload: bytes, entry: dict | None = None) -> dict:
    """Turn a status payload into ``{field: value}`` using DP names where possible."""
    view = catalog_mod.extract_view({"payload_hex": payload.hex()})
    out: dict[str, object] = {}
    if entry:
        view = catalog_mod.extract_view(entry)
    if view.get("dps"):
        for k, v in view["dps"].items():
            try:
                name = catalog_mod.DP_NAMES.get(int(k), f"dp{k}")
            except ValueError:
                name = f"dp{k}"
            out[name] = v
    if view.get("json") is not None and not out:
        out["json"] = view["json"]
    if not out:
        out["raw_hex"] = payload.hex()
        if view.get("payload_text"):
            out["text"] = view["payload_text"]
    return out


class Device:
    def __init__(self, cfg: dict | None = None, catalog: dict | None = None):
        self.cfg = cfg or config_mod.load()
        self.catalog_path = self.cfg["device"].get("catalog") or str(config_mod.default_catalog())
        self.catalog = catalog if catalog is not None else catalog_mod.load_catalog(self.catalog_path)

    # -- introspection ----------------------------------------------------
    def entries(self) -> dict:
        return self.catalog.get("entries", {})

    def describe(self, action: str) -> dict:
        key = resolve_action(self.catalog, action)
        e = self.catalog["entries"][key]
        return {
            "action": key,
            "kind": e.get("kind"),
            "confidence": e.get("confidence"),
            "labeled": e.get("labeled", False),
            "stream": e.get("stream"),
            "topic": e.get("topic"),
            "method": e.get("method"),
            "path": e.get("path"),
            "host": e.get("host"),
            "port": e.get("port"),
            "dps": e.get("dps"),
            "payload_json": e.get("payload_json"),
            "payload_hex": e.get("payload_hex"),
            "samples": e.get("samples"),
        }

    # -- control ----------------------------------------------------------
    def send(self, action: str, args: dict | None = None, host: str | None = None,
             port: int | None = None) -> dict:
        key = resolve_action(self.catalog, action)
        entry = catalog_mod.apply_args(self.catalog["entries"][key], args)
        result = transport_mod.send_entry(entry, self.cfg, host=host, port=port)
        result["action"] = key
        result["payload_hex"] = entry.get("payload_hex")
        result.setdefault("replies", result.pop("replies", None))
        return result

    def raw(self, payload: bytes, topic: str | None = None, host: str | None = None,
            port: int | None = None, method: str = "POST", path: str | None = None,
            url: str | None = None, transport: str | None = None) -> dict:
        dev = self.cfg["device"]
        kind = transport or dev.get("transport") or "mqtt"
        if kind == "mqtt":
            topic = topic or dev.get("topic")
            if not topic:
                raise DeviceError("no MQTT topic: pass --topic or set `vansea config --set device.topic=...`")
            host = host or dev.get("host")
            if not host:
                raise DeviceError("no device host configured")
            with transport_mod.MQTTClient(
                host,
                int(port or dev.get("port") or 8883),
                tls=bool(dev.get("tls", True)),
                insecure=bool(dev.get("insecure", False)),
                client_id=dev.get("client_id") or "vansea-cli",
                username=dev.get("username") or None,
                password=dev.get("password") or None,
                ca=dev.get("tls_ca"),
            ) as c:
                replies = c.request(topic, payload, seconds=2.0)
            return {"ok": True, "transport": "mqtt", "topic": topic, "bytes": len(payload),
                    "replies": replies}
        if kind == "http":
            base = url or dev.get("http_base")
            if not base and host:
                scheme = "https" if dev.get("tls", True) else "http"
                base = f"{scheme}://{host}:{port or dev.get('port') or 443}{path or '/'}"
            if not base:
                raise DeviceError("no HTTP url: pass --url or set device.http_base")
            headers = dict(dev.get("headers") or {})
            status, _hdrs, body = transport_mod.http_send(
                method, base, payload, headers, bool(dev.get("insecure", False))
            )
            return {"ok": 200 <= status < 400, "transport": "http", "status": status,
                    "url": base, "bytes": len(payload),
                    "response": body[:4000].decode("utf-8", "replace")}
        # raw tcp
        host = host or dev.get("host")
        if not host:
            raise DeviceError("no device host configured")
        reply = transport_mod.tcp_send(host, int(port or dev.get("port") or 6668), payload,
                                       tls=bool(dev.get("tls", False)),
                                       insecure=bool(dev.get("insecure", False)))
        return {"ok": True, "transport": "tcp", "host": host, "bytes": len(payload),
                "reply_hex": reply.hex()}

    def status(self, timeout: float = 2.5) -> dict:
        """Ask the vacuum for its state and decode the reply."""
        entries = self.entries()
        key = None
        for name in entries:
            if name == "get_status":
                key = name
                break
        if key is None:
            try:
                key = resolve_action(self.catalog, "status")
            except DeviceError:
                key = None
        if key is None:
            raise DeviceError(
                "no status/query command in the catalog yet. Open the app, let it refresh once "
                "while capturing, then re-run `vansea analyze`."
            )
        entry = entries[key]
        result = transport_mod.send_entry(entry, self.cfg)
        state: dict = {}
        replies = result.get("replies") or []
        if replies:
            latest = None
            for pkt in replies:
                if pkt.get("name") == "PUBLISH" and pkt.get("payload"):
                    latest = pkt
            if latest:
                state = decode_state(latest["payload"])
                state.setdefault("topic", latest.get("topic"))
        result["state"] = state
        result["action"] = key
        return result

    def replay_index(self, index: int, capture_path=None, host=None, port=None) -> dict:
        path = cap.latest_capture(capture_path)
        records = list(cap.iter_records(path))
        if index < 0 or index >= len(records):
            raise DeviceError(f"record index {index} out of range (0..{max(0, len(records)-1)})")
        result = transport_mod.replay(records[index], self.cfg, host=host, port=port)
        result["record_index"] = index
        result["capture"] = str(path)
        return result

    def capture_summary(self, capture_path=None) -> dict:
        path = cap.latest_capture(capture_path)
        records = list(cap.iter_records(path))
        summary = cap.summarize(records)
        summary["capture"] = str(path)
        summary["catalog_entries"] = len(self.entries())
        return summary
