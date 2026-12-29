"""Command line interface (``vansea``)."""

from __future__ import annotations

import argparse
import json
import pathlib
import sys

from . import capture as cap
from . import catalog as catalog_mod
from . import config as config_mod
from . import protocol as proto
from .device import Device, DeviceError, decode_state, resolve_action
from .mitm import ca as ca_mod


def _out(obj) -> None:
    if isinstance(obj, str):
        print(obj)
    else:
        print(json.dumps(obj, indent=2, sort_keys=True, default=str))


def _err(msg: str) -> int:
    print(f"error: {msg}", file=sys.stderr)
    return 1


# --------------------------------------------------------------------------


def cmd_init(args) -> int:
    path = config_mod.init(force=args.force)
    ca_mod.ensure_ca()
    print(f"config: {path}")
    print(f"ca:     {ca_mod.ca_paths()[0]}")
    print(f"home:   {config_mod.home()}")
    return 0


def cmd_ca(args) -> int:
    cert, key = ca_mod.ensure_ca()
    info = ca_mod.info()
    info["ca_cert"] = str(cert)
    info["ca_key"] = str(key)
    if args.path_only:
        print(cert)
        return 0
    _out(info)
    print(
        "\nInstall ca.pem as a trusted CA on the phone (Settings > Security > "
        "Install certificate > CA certificate), then point the Wi-Fi proxy at this "
        "machine. Android emulators: `adb push ca.pem /sdcard/` and install from "
        "Settings. iOS: AirDrop the pem, install profile, then enable full trust in "
        "Settings > General > About > Certificate Trust Settings.",
        file=sys.stderr,
    )
    return 0


def cmd_proxy(args) -> int:
    from .mitm import http_proxy

    path = args.capture or str(config_mod.default_capture("http.jsonl"))
    if args.transparent:
        http_proxy.serve_transparent(port=args.transparent, capture_path=path,
                                     verbose=not args.quiet)
    else:
        http_proxy.serve(port=args.port, capture_path=path, verbose=not args.quiet)
    return 0


def cmd_relay(args) -> int:
    from .mitm import tcp_relay

    path = args.capture or str(config_mod.default_capture("mqtt.jsonl"))
    tcp_relay.serve(
        listen=args.listen, upstream=args.upstream, capture_path=path,
        tls=not args.no_tls, verbose=not args.quiet,
    )
    return 0


def cmd_analyze(args) -> int:
    cfg = config_mod.load()
    path = cap.latest_capture(args.capture)
    records = list(cap.iter_records(path))
    ov_path = args.overrides or str(config_mod.captures_dir() / "overrides.json")
    all_ov = catalog_mod.load_overrides(ov_path)
    overrides = all_ov.get(str(path), {})
    catalog = catalog_mod.build_catalog(records, source=str(path), overrides=overrides)
    out_path = args.out or cfg["device"].get("catalog") or str(config_mod.default_catalog())
    catalog_mod.save_catalog(catalog, out_path)
    if args.json:
        _out(catalog)
        return 0
    summary = cap.summarize(records)
    print(f"capture : {path}")
    print(f"records : {summary['records']} ({summary['bytes']} bytes)")
    print(f"streams : {summary['streams']}")
    print(f"hosts   : {summary['hosts']}")
    if summary["topics"]:
        print(f"topics  : {summary['topics']}")
    print(f"catalog : {out_path} ({catalog['entry_count']} actions)")
    print()
    print(catalog_mod.render_table(catalog))
    unknown = [k for k in catalog["entries"] if k.startswith("unknown:")]
    if unknown:
        print(f"\n{len(unknown)} unclassified message(s) kept as unknown:* - label them with:")
        print(f"  vansea label <action> --index <record_index>")
    opaq = [
        k for k, e in catalog["entries"].items()
        if e.get("payload_text") is None and e.get("payload_json") is None and not e.get("dps")
    ]
    if opaq:
        print(f"\n{len(opaq)} action(s) have opaque (likely encrypted) payloads: "
              f"{', '.join(opaq[:8])}")
        print("  use `vansea replay <action>` - it resends the exact captured bytes.")
    return 0


def cmd_label(args) -> int:
    path = cap.latest_capture(args.capture)
    records = list(cap.iter_records(path))
    if not records:
        return _err(f"{path} has no records")
    if args.index is None:
        # default: last outbound message that has a payload
        candidates = [i for i, r in enumerate(records)
                      if r.get("dir") == "c2s" and (r.get("size") or 0) > 0]
        if not candidates:
            candidates = list(range(len(records)))
        index = candidates[-1]
    else:
        index = args.index
    if index < 0 or index >= len(records):
        return _err(f"index {index} out of range (0..{len(records)-1})")
    ov_path = args.overrides or str(config_mod.captures_dir() / "overrides.json")
    all_ov = catalog_mod.load_overrides(ov_path)
    per_capture = all_ov.setdefault(str(path), {})
    per_capture[str(index)] = args.action
    catalog_mod.save_overrides(all_ov, ov_path)
    rec = records[index]
    print(f"labeled record {index} ({rec.get('stream')} {rec.get('dir')} "
          f"{rec.get('topic') or rec.get('path') or ''}) as {args.action}")
    print(f"overrides: {ov_path}")
    print("now run `vansea analyze` to rebuild the catalog")
    return 0


def cmd_commands(args) -> int:
    device = Device()
    if args.json:
        _out(device.catalog)
        return 0
    print(catalog_mod.render_table(device.catalog))
    print(f"\ncatalog: {device.catalog_path}")
    return 0


def cmd_spec(args) -> int:
    device = Device()
    _out(device.describe(args.action))
    return 0


def cmd_send(args) -> int:
    device = Device()
    set_args = {}
    for item in args.set or []:
        if "=" not in item:
            return _err(f"--set expects key=value, got {item!r}")
        k, _, v = item.partition("=")
        set_args[k] = v
    try:
        result = device.send(args.action, set_args, host=args.host, port=args.port)
    except (DeviceError, ValueError) as exc:
        return _err(str(exc))
    _out(result)
    return 0 if result.get("ok", True) else 1


def _payload_from_args(args) -> bytes:
    if args.hex:
        raw = args.hex[1:] if args.hex.startswith("@") else args.hex
        if args.hex.startswith("@"):
            raw = pathlib.Path(args.hex[1:]).read_bytes().hex()
        return bytes.fromhex(raw.replace(" ", "").replace("\n", ""))
    if args.dp:
        dps = {}
        for item in args.dp:
            if "=" not in item:
                raise SystemExit(f"--dp expects id=value, got {item!r}")
            k, _, v = item.partition("=")
            try:
                dps[int(k)] = catalog_mod.coerce(v)
            except ValueError:
                raise SystemExit(f"--dp id must be an integer, got {k!r}")
        return proto.build_tuya_dps(dps)
    if args.json:
        return args.json.encode()
    raise SystemExit("provide --dp id=value, --json '{...}' or --hex HEX")


def cmd_raw(args) -> int:
    try:
        payload = _payload_from_args(args)
    except SystemExit as exc:
        return _err(str(exc))
    device = Device()
    try:
        result = device.raw(
            payload, topic=args.topic, host=args.host, port=args.port,
            method=args.method, path=args.path, url=args.url, transport=args.transport,
        )
    except (DeviceError, ValueError) as exc:
        return _err(str(exc))
    result["payload_hex"] = payload.hex()
    _out(result)
    return 0 if result.get("ok", True) else 1


def cmd_replay(args) -> int:
    device = Device()
    target = args.target
    try:
        if target.isdigit() and not target.startswith("unknown"):
            result = device.replay_index(int(target), capture_path=args.capture,
                                         host=args.host, port=args.port)
        else:
            entries = device.entries()
            key = resolve_action(device.catalog, target)
            result = device.send(key, host=args.host, port=args.port)
    except (DeviceError, ValueError, FileNotFoundError) as exc:
        return _err(str(exc))
    _out(result)
    return 0 if result.get("ok", True) else 1


def cmd_status(args) -> int:
    device = Device()
    try:
        result = device.status()
    except (DeviceError, ValueError) as exc:
        return _err(str(exc))
    if args.json:
        _out(result)
    else:
        print(f"action : {result.get('action')}")
        print(f"state  : {json.dumps(result.get('state', {}), sort_keys=True)}")
        if not result.get("state"):
            print(" (no reply captured - the device may answer on a different topic)")
    return 0


def cmd_summary(args) -> int:
    device = Device()
    try:
        _out(device.capture_summary(args.capture))
    except FileNotFoundError as exc:
        return _err(str(exc))
    return 0


def cmd_config(args) -> int:
    if args.set:
        cfg = config_mod.set_values(args.set)
        print(f"updated {config_mod.config_path()}")
    else:
        cfg = config_mod.load()
    if not args.quiet:
        _out(cfg)
    return 0


def cmd_mcp(args) -> int:
    from . import mcp_server

    return mcp_server.main(args.capture)


def cmd_decode(args) -> int:
    """Decode a raw hex/base64 payload for quick inspection."""
    raw = args.payload
    if pathlib.Path(raw).exists():
        raw = pathlib.Path(raw).read_text().strip()
    data = bytes.fromhex(raw.replace(" ", "").replace("\n", ""))
    view = catalog_mod.extract_view({"payload_hex": data.hex()})
    out = {
        "size": len(data),
        "hex": data.hex(),
        "text": view.get("payload_text"),
        "json": view.get("json"),
        "dps": view.get("dps"),
        "codes": view.get("codes"),
        "kind": view.get("kind"),
        "action": None,
        "state": decode_state(data) if (view.get("dps") or view.get("json")) else None,
    }
    action, conf, reasons = catalog_mod.infer_action({}, view)
    out["action"] = action
    out["confidence"] = conf
    out["reasons"] = reasons
    _out(out)
    return 0


# --------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="vansea",
        description="MITM capture, analysis and control for a VANSEA Home C2 robot vacuum.",
    )
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("init", help="create config + CA")
    s.add_argument("--force", action="store_true", help="overwrite existing config")
    s.set_defaults(func=cmd_init)

    s = sub.add_parser("ca", help="show/create the MITM CA certificate")
    s.add_argument("--path-only", action="store_true")
    s.set_defaults(func=cmd_ca)

    s = sub.add_parser("proxy", help="HTTPS intercepting proxy for the phone")
    s.add_argument("--port", type=int, default=8080)
    s.add_argument("--transparent", type=int, metavar="PORT",
                   help="run a transparent TLS listener on PORT instead of a proxy")
    s.add_argument("--capture", help="capture file (default ~/.vansea/captures/http.jsonl)")
    s.add_argument("-q", "--quiet", action="store_true")
    s.set_defaults(func=cmd_proxy)

    s = sub.add_parser("relay", help="TLS-terminating TCP relay (MQTT)")
    s.add_argument("--listen", type=int, default=8883)
    s.add_argument("--upstream", help="real server host:port (default: from TLS SNI)")
    s.add_argument("--no-tls", action="store_true", help="do not use TLS upstream")
    s.add_argument("--capture", help="capture file (default ~/.vansea/captures/mqtt.jsonl)")
    s.add_argument("-q", "--quiet", action="store_true")
    s.set_defaults(func=cmd_relay)

    s = sub.add_parser("analyze", help="turn a capture into a named command catalog")
    s.add_argument("capture", nargs="?", help="capture file (default: newest)")
    s.add_argument("--out", help="catalog output path")
    s.add_argument("--overrides", help="overrides json path")
    s.add_argument("--json", action="store_true", help="print the catalog instead of a table")
    s.set_defaults(func=cmd_analyze)

    s = sub.add_parser("label", help="name a captured message by record index")
    s.add_argument("action", help="action name, e.g. go_dock")
    s.add_argument("--index", type=int, help="record index (default: last outbound message)")
    s.add_argument("--capture", help="capture file (default: newest)")
    s.add_argument("--overrides", help="overrides json path")
    s.set_defaults(func=cmd_label)

    s = sub.add_parser("commands", help="list the catalog")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_commands)

    s = sub.add_parser("spec", help="show one catalog entry")
    s.add_argument("action")
    s.set_defaults(func=cmd_spec)

    s = sub.add_parser("send", help="send a catalog action")
    s.add_argument("action")
    s.add_argument("--set", action="append", metavar="KEY=VALUE",
                   help="substitute a payload value, e.g. --set dps.15=true")
    s.add_argument("--host")
    s.add_argument("--port", type=int)
    s.set_defaults(func=cmd_send)

    s = sub.add_parser("raw", help="send a hand-built payload")
    s.add_argument("--dp", action="append", metavar="ID=VALUE", help="Tuya data point, repeatable")
    s.add_argument("--json", help="JSON payload")
    s.add_argument("--hex", help="hex payload or @file")
    s.add_argument("--topic")
    s.add_argument("--transport", choices=["mqtt", "http", "tcp"])
    s.add_argument("--method", default="POST")
    s.add_argument("--path")
    s.add_argument("--url")
    s.add_argument("--host")
    s.add_argument("--port", type=int)
    s.set_defaults(func=cmd_raw)

    s = sub.add_parser("replay", help="replay a captured message (index) or action")
    s.add_argument("target", help="record index or action name")
    s.add_argument("--capture")
    s.add_argument("--host")
    s.add_argument("--port", type=int)
    s.set_defaults(func=cmd_replay)

    s = sub.add_parser("status", help="query the vacuum state")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_status)

    s = sub.add_parser("summary", help="summarize a capture")
    s.add_argument("capture", nargs="?")
    s.set_defaults(func=cmd_summary)

    s = sub.add_parser("decode", help="decode a hex payload")
    s.add_argument("payload")
    s.set_defaults(func=cmd_decode)

    s = sub.add_parser("config", help="show or set configuration")
    s.add_argument("--set", action="append", metavar="KEY=VALUE")
    s.add_argument("-q", "--quiet", action="store_true")
    s.set_defaults(func=cmd_config)

    s = sub.add_parser("mcp", help="run the MCP server on stdio")
    s.add_argument("--capture")
    s.set_defaults(func=cmd_mcp)

    return p


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        return 130
    except FileNotFoundError as exc:
        return _err(str(exc))


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
