"""Model Context Protocol server (stdio, newline-delimited JSON-RPC 2.0).

Run it directly (``vansea mcp``) or point an MCP client at it, e.g. Claude Desktop::

    {"mcpServers": {"vansea": {
        "command": "python3",
        "args": ["/path/to/bin/vansea", "mcp"]
    }}}

Every tool logs to stderr; stdout carries protocol messages only.
"""

from __future__ import annotations

import json
import sys

from . import __version__
from . import capture as cap
from . import catalog as catalog_mod
from . import config as config_mod
from . import protocol as proto
from .device import Device, DeviceError, FAN_LEVELS, resolve_action

PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "vansea"

TOOLS = [
    {
        "name": "vacuum_list_commands",
        "description": "List every command that was captured from the VANSEA app "
                       "(the catalog) with confidence and transport details.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "vacuum_describe",
        "description": "Show the wire details of one catalog action (topic/path, payload, DPs).",
        "inputSchema": {
            "type": "object",
            "properties": {"action": {"type": "string"}},
            "required": ["action"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vacuum_status",
        "description": "Send the captured status/query command and return the decoded state.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "vacuum_start",
        "description": "Start (or resume) a cleaning cycle.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "vacuum_pause",
        "description": "Pause / stop cleaning.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "vacuum_dock",
        "description": "Send the vacuum back to its charging dock.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "vacuum_find",
        "description": "Make the vacuum announce itself (locate / seek).",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "vacuum_set_fan_speed",
        "description": "Set suction level: quiet, normal, strong, max (or 0-3).",
        "inputSchema": {
            "type": "object",
            "properties": {"level": {"type": ["string", "integer"]}},
            "required": ["level"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vacuum_send",
        "description": "Send any catalog action, optionally substituting payload values.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string"},
                "args": {
                    "type": "object",
                    "description": "Dotted payload overrides, e.g. {\"dps.15\": true}",
                    "additionalProperties": True,
                },
                "host": {"type": "string"},
                "port": {"type": "integer"},
            },
            "required": ["action"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vacuum_raw",
        "description": "Send a hand-built payload (Tuya DPs, JSON, or hex).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "dps": {"type": "object", "description": "{dp_id: value}"},
                "json": {"description": "JSON payload (object or string)"},
                "payload_hex": {"type": "string"},
                "topic": {"type": "string"},
                "transport": {"type": "string", "enum": ["mqtt", "http", "tcp"]},
                "host": {"type": "string"},
                "port": {"type": "integer"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "vacuum_replay",
        "description": "Replay a captured message by record index or action name "
                       "(works even for encrypted payloads).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": ["string", "integer"]},
                "capture": {"type": "string"},
                "host": {"type": "string"},
                "port": {"type": "integer"},
            },
            "required": ["target"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vacuum_capture_summary",
        "description": "Summarize a capture file: record counts, hosts, topics.",
        "inputSchema": {
            "type": "object",
            "properties": {"capture": {"type": "string"}},
            "additionalProperties": False,
        },
    },
]


def _ok(payload) -> dict:
    text = payload if isinstance(payload, str) else json.dumps(payload, indent=2, sort_keys=True, default=str)
    return {"content": [{"type": "text", "text": text}], "isError": False}


def _fail(message: str) -> dict:
    return {"content": [{"type": "text", "text": message}], "isError": True}


class Server:
    def __init__(self, capture: str | None = None):
        self.capture = capture

    # -- tools -------------------------------------------------------------
    def _device(self) -> Device:
        return Device()

    def _send(self, action: str, args: dict | None = None, host=None, port=None) -> dict:
        device = self._device()
        return device.send(action, args, host=host, port=port)

    def tool_vacuum_list_commands(self, args) -> dict:
        device = self._device()
        actions = []
        for name, e in sorted(device.entries().items()):
            actions.append({
                "action": name,
                "confidence": e.get("confidence"),
                "labeled": e.get("labeled", False),
                "kind": e.get("kind"),
                "stream": e.get("stream"),
                "topic": e.get("topic"),
                "method": e.get("method"),
                "path": e.get("path"),
                "samples": e.get("samples", 1),
            })
        return _ok({
            "catalog": device.catalog_path,
            "device": device.cfg["device"].get("name"),
            "count": len(actions),
            "actions": actions,
        })

    def tool_vacuum_describe(self, args) -> dict:
        return _ok(self._device().describe(str(args["action"])))

    def tool_vacuum_status(self, args) -> dict:
        return _ok(self._device().status())

    def tool_vacuum_start(self, args) -> dict:
        return _ok(self._send("start_clean"))

    def tool_vacuum_pause(self, args) -> dict:
        return _ok(self._send("pause"))

    def tool_vacuum_dock(self, args) -> dict:
        return _ok(self._send("go_dock"))

    def tool_vacuum_find(self, args) -> dict:
        return _ok(self._send("find_robot"))

    def tool_vacuum_set_fan_speed(self, args) -> dict:
        level = args.get("level")
        if isinstance(level, str):
            key = level.lower()
            if key not in FAN_LEVELS:
                return _fail(f"unknown level {level!r}; use quiet, normal, strong, max or 0-3")
            value = FAN_LEVELS[key]
        elif isinstance(level, int) and 0 <= level <= 3:
            value = level
        else:
            return _fail(f"invalid level {level!r}")
        device = self._device()
        try:
            key = resolve_action(device.catalog, "set_fan_speed")
        except DeviceError as exc:
            return _fail(str(exc))
        entry = device.entries()[key]
        override = self._fan_arg(entry, value)
        return _ok(device.send(key, override))

    @staticmethod
    def _fan_arg(entry: dict, value: int) -> dict:
        """Build the payload override for a fan-speed value on any payload shape."""
        js = entry.get("payload_json")
        if isinstance(js, dict):
            if isinstance(js.get("dps"), dict):
                key = next((k for k in js["dps"] if str(k) in ("3", "fan_speed", "suction")), "3")
                return {f"dps.{key}": value}
            cmds = js.get("commands")
            if isinstance(cmds, list):
                for i, c in enumerate(cmds):
                    if isinstance(c, dict) and str(c.get("code", "")).lower() in (
                        "fan_speed", "fanspeed", "suction", "power_level"
                    ):
                        return {f"commands.{i}.value": value}
                if cmds:
                    return {"commands.0.value": value}
        if entry.get("dps"):
            keys = list(entry["dps"])
            key = next((k for k in keys if str(k) == "3"), keys[0])
            return {str(key): value}
        raise DeviceError("cannot determine how to set fan speed on this payload shape")

    def tool_vacuum_send(self, args) -> dict:
        return _ok(self._send(
            str(args["action"]), args.get("args") or {},
            host=args.get("host"), port=args.get("port"),
        ))

    def tool_vacuum_raw(self, args) -> dict:
        device = self._device()
        if args.get("payload_hex"):
            payload = bytes.fromhex(args["payload_hex"].replace(" ", ""))
        elif args.get("dps"):
            payload = proto.build_tuya_dps({int(k): v for k, v in args["dps"].items()})
        elif args.get("json") is not None:
            js = args["json"]
            payload = (js if isinstance(js, str) else json.dumps(js)).encode()
        else:
            return _fail("provide one of: dps, json, payload_hex")
        result = device.raw(payload, topic=args.get("topic"), host=args.get("host"),
                            port=args.get("port"), transport=args.get("transport"))
        result["payload_hex"] = payload.hex()
        return _ok(result)

    def tool_vacuum_replay(self, args) -> dict:
        device = self._device()
        target = args.get("target")
        if isinstance(target, int) or (isinstance(target, str) and target.isdigit()):
            return _ok(device.replay_index(int(target), capture_path=args.get("capture"),
                                           host=args.get("host"), port=args.get("port")))
        key = resolve_action(device.catalog, str(target))
        return _ok(device.send(key, host=args.get("host"), port=args.get("port")))

    def tool_vacuum_capture_summary(self, args) -> dict:
        return _ok(self._device().capture_summary(args.get("capture") or self.capture))

    # -- dispatch ----------------------------------------------------------
    def call_tool(self, name: str, arguments: dict) -> dict:
        handler = getattr(self, f"tool_{name}", None)
        if handler is None:
            return _fail(f"unknown tool: {name}")
        try:
            return handler(arguments or {})
        except (DeviceError, ValueError, FileNotFoundError, KeyError) as exc:
            return _fail(f"{type(exc).__name__}: {exc}")
        except Exception as exc:  # noqa: BLE001 - never crash the server loop
            return _fail(f"{type(exc).__name__}: {exc}")

    def handle(self, msg: dict) -> dict | None:
        method = msg.get("method")
        msg_id = msg.get("id")
        if method is None:
            return None  # a response to something we never sent
        if isinstance(method, str) and method.startswith("notifications/"):
            return None
        if msg_id is None:
            return None  # notification we can ignore

        def ok(result):
            return {"jsonrpc": "2.0", "id": msg_id, "result": result}

        def err(code, message):
            return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}

        if method == "initialize":
            client_version = (msg.get("params") or {}).get("protocolVersion")
            return ok({
                "protocolVersion": client_version or PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {"listChanged": False},
                    "resources": {"subscribe": False, "listChanged": False},
                },
                "serverInfo": {"name": SERVER_NAME, "version": __version__},
            })
        if method == "ping":
            return ok({})
        if method in ("logging/setLevel", "notifications/initialized"):
            return ok({})
        if method == "tools/list":
            return ok({"tools": TOOLS})
        if method == "tools/call":
            params = msg.get("params") or {}
            name = params.get("name")
            if not name:
                return err(-32602, "tools/call requires params.name")
            return ok(self.call_tool(name, params.get("arguments") or {}))
        if method == "resources/list":
            return ok({"resources": [
                {
                    "uri": "vansea://catalog",
                    "name": "Captured command catalog",
                    "description": "Every action observed from the VANSEA app, as JSON.",
                    "mimeType": "application/json",
                },
                {
                    "uri": "vansea://config",
                    "name": "vansea configuration",
                    "description": "Transport/host settings (secrets masked).",
                    "mimeType": "application/json",
                },
            ]})
        if method == "resources/templates/list":
            return ok({"resourceTemplates": []})
        if method == "prompts/list":
            return ok({"prompts": []})
        if method == "resources/read":
            uri = (msg.get("params") or {}).get("uri")
            return ok({"contents": [self.read_resource(uri)]})
        return err(-32601, f"method not found: {method}")

    def read_resource(self, uri: str) -> dict:
        if uri == "vansea://catalog":
            device = self._device()
            body = json.dumps(device.catalog, indent=2, sort_keys=True)
            return {"uri": uri, "mimeType": "application/json", "text": body}
        if uri == "vansea://config":
            cfg = config_mod.load()
            safe = json.loads(json.dumps(cfg))
            for key in ("password",):
                if safe.get("device", {}).get(key):
                    safe["device"][key] = "***"
            return {"uri": uri, "mimeType": "application/json",
                    "text": json.dumps(safe, indent=2, sort_keys=True)}
        return {"uri": uri, "mimeType": "text/plain", "text": f"unknown resource: {uri}"}

    # -- loop --------------------------------------------------------------
    def run(self, stdin=None, stdout=None) -> int:
        stdin = stdin or sys.stdin
        stdout = stdout or sys.stdout
        for line in stdin:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                print(f"[vansea-mcp] ignoring non-JSON input: {line[:120]}", file=sys.stderr)
                continue
            if isinstance(msg, list):
                responses = [r for r in (self.handle(m) for m in msg if isinstance(m, dict)) if r]
                if responses:
                    stdout.write(json.dumps(responses) + "\n")
                    stdout.flush()
                continue
            resp = self.handle(msg)
            if resp is not None:
                stdout.write(json.dumps(resp) + "\n")
                stdout.flush()
        return 0


def main(capture: str | None = None) -> int:
    print(f"[vansea-mcp] {SERVER_NAME} {__version__} on stdio", file=sys.stderr)
    return Server(capture).run()


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
