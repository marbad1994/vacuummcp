"""Turn raw captures into a named command catalog.

The catalog is the bridge between "bytes I sniffed" and "actions I can call".
Every capture record is normalised (MQTT topic, HTTP path, JSON body, Tuya DP
list) and then scored against a small rule table. Anything that cannot be
classified is still kept under ``unknown:<n>`` so nothing is lost, and the
catalog can be corrected by hand or with ``vansea label``.
"""

from __future__ import annotations

import copy
import hashlib
import json
import time

from . import capture as cap
from . import protocol as proto

# Widely documented Tuya robot-vacuum data points. Treat these as hints only:
# confirm against your own captures.
DP_NAMES = {
    1: "power_start",
    2: "mode",
    3: "fan_speed",
    4: "battery",
    5: "state",
    6: "clean_time",
    7: "clean_area",
    8: "fault",
    9: "clean_record",
    11: "fault_code",
    15: "go_charge",
    16: "direction",
    17: "find_robot",
    18: "residual_water",
    20: "map_upload",
    22: "voice_volume",
    23: "water_level",
    24: "do_not_disturb",
    25: "seek_robot",
    26: "carpet_boost",
    27: "factory_reset",
}

# rule: action name + signals.
#   ``keywords``  match topic / path / body text (weight 1.0)
#   ``dp_ids``    match data-point ids (weight 0.7 - a DP id alone is weak)
#   ``dp_values`` match a data-point *value* (weight 1.5 - very explicit)
#   ``codes``     match a Tuya ``commands[].code`` (weight 1.2)
RULES = [
    {"action": "go_dock", "keywords": ["go_charge", "gocharge", "charge", "dock", "recharge", "homing", "return"],
     "dp_ids": [15]},
    {"action": "start_clean", "keywords": ["switch_go", "start_clean", "startclean", "start", "clean", "auto_clean"],
     "dp_ids": [1]},
    {"action": "pause", "keywords": ["pause", "stop", "standby", "hold"],
     "dp_ids": [], "dp_values": {2: ["pause", "stop", "standby", "paused"]}},
    {"action": "set_fan_speed", "keywords": ["fan_speed", "fanspeed", "suction", "wind", "power_level", "fan"],
     "dp_ids": [3],
     "dp_values": {3: ["quiet", "normal", "strong", "max", "gentle", "medium", "powerful", 0, 1, 2, 3]}},
    {"action": "set_mode", "keywords": ["work_mode", "mode", "scene"],
     "dp_ids": [2],
     "dp_values": {2: ["auto", "smart", "edge", "zone", "spot", "room", "wall_follow", "mop", "order"]}},
    {"action": "set_water_level", "keywords": ["water_level", "waterlevel", "mop", "water"], "dp_ids": [23]},
    {"action": "direction", "keywords": ["direction", "forward", "backward", "turn_left", "turn_right"], "dp_ids": [16]},
    {"action": "find_robot", "keywords": ["find", "locate", "seek", "i_am_here"],
     "dp_ids": [17, 25], "dp_values": {17: ["locate", "find"], 25: ["locate", "find"]}},
    {"action": "set_volume", "keywords": ["volume", "voice", "sound", "speaker"], "dp_ids": [22]},
    {"action": "do_not_disturb", "keywords": ["do_not_disturb", "dnd", "quiet"], "dp_ids": [24]},
    {"action": "carpet_boost", "keywords": ["carpet"], "dp_ids": [26]},
    {"action": "reset", "keywords": ["factory_reset", "reset"], "dp_ids": [27]},
    {"action": "get_status", "keywords": ["dp_query", "query", "status", "state", "heartbeat", "heart_beat", "report"],
     "dp_ids": [4, 5]},
]

KEYWORD_WEIGHT = 1.0
DP_ID_WEIGHT = 0.7
DP_VALUE_WEIGHT = 1.5
CODE_WEIGHT = 1.2


def _norm_text(*parts) -> str:
    out = []
    for p in parts:
        if p is None:
            continue
        if isinstance(p, (dict, list)):
            try:
                out.append(json.dumps(p, sort_keys=True))
            except (TypeError, ValueError):
                continue
        else:
            out.append(str(p))
    return " ".join(out).lower()


def extract_view(rec: dict) -> dict:
    """Normalise a capture record into a flat, interchangeable view."""
    payload = cap.payload_bytes(rec)
    view = {
        "kind": "raw",
        "json": None,
        "dps": None,
        "codes": None,
        "tuya_frame": None,
        "topic": rec.get("topic"),
        "method": rec.get("method"),
        "path": rec.get("path"),
        "payload_text": rec.get("payload_text"),
    }

    # Tuya binary frame (e.g. while sniffing the device/UDP link)
    if proto.TUYA_PREFIX in payload:
        frame, _ = proto.parse_tuya_frame(payload)
        if frame:
            view["tuya_frame"] = {
                "cmd": frame["cmd"],
                "cmd_name": frame["cmd_name"],
                "crc_ok": frame["crc_ok"],
            }
            dps = proto.decode_maybe_tuya_payload(frame["payload"])
            if dps:
                view["dps"] = dps
                view["kind"] = "tuya_dps"

    # JSON body
    js = proto.try_json(payload)
    if js is not None:
        view["json"] = js
        view["kind"] = "json"
        if isinstance(js, dict):
            if isinstance(js.get("dps"), dict):
                view["dps"] = {str(k): v for k, v in js["dps"].items()}
                view["kind"] = "json_dps"
            cmds = js.get("commands")
            if isinstance(cmds, list):
                codes = {}
                for c in cmds:
                    if isinstance(c, dict) and "code" in c:
                        codes[c["code"]] = c.get("value")
                if codes:
                    view["codes"] = codes
                    view["kind"] = "json_commands"
        return view

    # bare DP payload inside an MQTT/HTTP body
    if view["dps"] is None and payload:
        dps = proto.decode_maybe_tuya_payload(payload)
        if dps:
            view["dps"] = {str(k): v for k, v in dps.items()}
            view["kind"] = "tuya_dps"
    return view


def infer_action(rec: dict, view: dict | None = None):
    """Return ``(action, confidence, reasons)``; action is None when unsure."""
    view = view or extract_view(rec)
    text = _norm_text(
        rec.get("topic"),
        rec.get("path"),
        rec.get("method"),
        view.get("json"),
        view.get("dps"),
        view.get("codes"),
        rec.get("payload_text") if view.get("kind") in ("raw", None) else None,
    )
    dp_ids = set()
    dps = {}
    if view.get("dps"):
        for k, v in view["dps"].items():
            try:
                dp_ids.add(int(k))
            except (TypeError, ValueError):
                continue
            dps[int(k)] = v
    codes = view.get("codes") or {}

    best = (None, 0.0, [])
    for rule in RULES:
        reasons = []
        score = 0.0
        for kw in rule["keywords"]:
            if kw in text:
                score += KEYWORD_WEIGHT
                reasons.append(f"keyword:{kw}")
        for did in rule.get("dp_ids", []):
            if did in dp_ids:
                score += DP_ID_WEIGHT
                reasons.append(f"dp:{did}")
        for did, allowed in (rule.get("dp_values") or {}).items():
            if did not in dps:
                continue
            value = dps[did]
            probe = value.lower() if isinstance(value, str) else value
            if any(probe == (a.lower() if isinstance(a, str) else a) for a in allowed):
                score += DP_VALUE_WEIGHT
                reasons.append(f"dp_value:{did}={value}")
        for code in codes:
            if code.lower() in [k.lower() for k in rule["keywords"]]:
                score += CODE_WEIGHT
                reasons.append(f"code:{code}")
        if score <= 0:
            continue
        # normalise: more signals = more confidence, capped at 0.95
        conf = min(0.95, 0.35 + 0.15 * score)
        if conf > best[1]:
            best = (rule["action"], conf, reasons)
    action, conf, reasons = best
    if conf < 0.4:
        return None, round(conf, 2), reasons
    return action, round(conf, 2), reasons


def _entry_key(action: str | None, rec: dict, view: dict) -> str:
    if action:
        return action
    seed = f"{rec.get('topic')}|{rec.get('method')}|{rec.get('path')}|{rec.get('payload_hex')}"
    return "unknown:" + hashlib.sha1(seed.encode()).hexdigest()[:8]


def build_entry(rec: dict, index: int, source: str, view: dict | None = None) -> dict:
    view = view or extract_view(rec)
    action, conf, reasons = infer_action(rec, view)
    entry = {
        "action": action,
        "confidence": conf,
        "reasons": reasons,
        "kind": view["kind"],
        "stream": rec.get("stream"),
        "transport": rec.get("stream") or "http",
        "dir": rec.get("dir"),
        "name": action or _entry_key(action, rec, view),
        "host": rec.get("host"),
        "port": rec.get("port"),
        "topic": rec.get("topic"),
        "method": rec.get("method"),
        "path": rec.get("path"),
        "headers": rec.get("headers") or {},
        "payload_hex": rec.get("payload_hex") or "",
        "payload_text": rec.get("payload_text"),
        "payload_json": view.get("json"),
        "dps": view.get("dps"),
        "codes": view.get("codes"),
        "tuya_cmd": (view.get("tuya_frame") or {}).get("cmd"),
        "tuya_cmd_name": (view.get("tuya_frame") or {}).get("cmd_name"),
        "samples": 1,
        "record_index": index,
        "capture": source,
        "first_seen": rec.get("ts"),
        "last_seen": rec.get("ts"),
        "labeled": False,
    }
    return entry


def entry_channel(entry: dict) -> str:
    """Wire channel an entry travels on: transport + topic or METHOD path."""
    transport = entry.get("transport") or entry.get("stream") or "http"
    if entry.get("topic"):
        return f"{transport}:{entry['topic']}"
    if entry.get("path"):
        return f"{transport}:{(entry.get('method') or 'GET').upper()} {entry['path']}"
    return f"{transport}:{entry.get('host') or '-'}"


def build_catalog(records, source: str = "", overrides: dict | None = None,
                  include_server: bool = False) -> dict:
    """Group capture records into a catalog keyed by action name.

    *overrides* maps ``record_index`` (as string) or ``payload_hex`` to an
    action name, which wins over inference (that is what ``vansea label`` writes).

    Records answered *by* the vacuum (``dir == "s2c"``) are skipped: they are
    state, not commands. Samples are only merged when they share both the action
    name and the wire channel; the same action captured on two channels (say HTTP
    and MQTT) stays separately callable as ``name`` and ``name@<transport>``.
    """
    overrides = {str(k): v for k, v in (overrides or {}).items()}
    groups: dict[tuple[str, str], dict] = {}
    for idx, rec in enumerate(records):
        view = extract_view(rec)
        entry = build_entry(rec, idx, source, view)
        override = overrides.get(str(idx)) or overrides.get(entry["payload_hex"])
        if override:
            entry["action"] = override
            entry["name"] = override
            entry["confidence"] = 1.0
            entry["reasons"] = ["labeled"]
            entry["labeled"] = True
        elif rec.get("dir") == "s2c" and not include_server:
            continue
        channel = entry_channel(entry)
        entry["channel"] = channel
        key = (entry["name"], channel)
        prev = groups.get(key)
        if prev is None:
            groups[key] = entry
            continue
        prev["samples"] += 1
        prev["last_seen"] = entry["last_seen"]
        # keep the highest-confidence sample as the canonical template
        if entry["confidence"] > prev["confidence"]:
            samples, first_seen = prev["samples"], prev["first_seen"]
            groups[key] = entry
            groups[key]["samples"] = samples
            groups[key]["first_seen"] = first_seen

    by_name: dict[str, list[dict]] = {}
    for (name, _channel), entry in groups.items():
        by_name.setdefault(name, []).append(entry)

    entries: dict[str, dict] = {}
    for name, variants in by_name.items():
        variants.sort(key=lambda e: (-e["samples"], e["record_index"]))
        entries[name] = variants[0]
        seen: dict[str, int] = {}
        for variant in variants[1:]:
            transport = variant.get("transport") or variant.get("stream") or "http"
            seen[transport] = seen.get(transport, 1) + 1
            suffix = transport if seen[transport] == 2 else f"{transport}{seen[transport]}"
            entries[f"{name}@{suffix}"] = variant

    return {
        "version": 1,
        "generated_at": time.time(),
        "source": source,
        "entry_count": len(entries),
        "entries": entries,
    }


def save_catalog(catalog: dict, path) -> str:
    import pathlib

    p = pathlib.Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(catalog, indent=2, sort_keys=True) + "\n")
    return str(p)


def load_catalog(path) -> dict:
    import pathlib

    p = pathlib.Path(path)
    if not p.exists():
        return {"version": 1, "entries": {}, "entry_count": 0, "source": None}
    try:
        return json.loads(p.read_text())
    except ValueError as exc:
        raise SystemExit(f"catalog {p} is not valid JSON: {exc}")


def coerce(value: str):
    s = str(value).strip()
    low = s.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "none"):
        return None
    try:
        return int(s)
    except ValueError:
        pass
    try:
        return float(s)
    except ValueError:
        pass
    return value


def _set_path(cur, path: list[str], value) -> None:
    """Walk *path* through dicts/lists, creating containers as needed."""
    for i, node in enumerate(path[:-1]):
        nxt = path[i + 1]
        if isinstance(cur, list):
            cur = cur[int(node)]
        else:
            child = cur.get(node)
            if not isinstance(child, (dict, list)):
                child = [] if nxt.isdigit() else {}
                cur[node] = child
            cur = child
    last = path[-1]
    if isinstance(cur, list):
        cur[int(last)] = value
    else:
        cur[last] = value


def apply_args(entry: dict, args: dict | None) -> dict:
    """Return a copy of *entry* with ``--arg`` substitutions applied.

    Keys use dotted paths into the payload: ``dps.15=true``, ``value=2`` or the
    bare DP id ``15=true`` for binary Tuya payloads.
    """
    out = copy.deepcopy(entry)
    if not args:
        return out
    if out.get("payload_json") is not None:
        js = out["payload_json"]
        for dotted, raw in args.items():
            value = coerce(raw)
            path = [p for p in str(dotted).split(".") if p != ""]
            # bare key inside a dps object
            if isinstance(js, dict) and isinstance(js.get("dps"), dict) and path[0] not in js:
                path = ["dps", *path]
            cur = js
            _set_path(cur, path, value)
            if isinstance(js.get("dps"), dict):
                out["dps"] = {str(k): v for k, v in js["dps"].items()}
        payload = json.dumps(js, separators=(",", ":")).encode()
        out["payload_json"] = js
    elif out.get("dps") is not None:
        dps = {int(k): v for k, v in out["dps"].items()}
        for dotted, raw in args.items():
            key = str(dotted).split(".")[-1]
            try:
                dps[int(key)] = coerce(raw)
            except ValueError:
                continue
        payload = proto.build_tuya_dps(dps)
        out["dps"] = {str(k): v for k, v in dps.items()}
        out["kind"] = "tuya_dps"
    else:
        raise SystemExit(
            "entry has an opaque payload (encrypted or unknown): "
            "use `vansea replay` instead of `send --arg`"
        )
    hexstr, text = cap.describe_bytes(payload)
    out["payload_hex"] = hexstr
    out["payload_text"] = text
    return out


def render_table(catalog: dict) -> str:
    entries = catalog.get("entries", {})
    if not entries:
        return "(catalog is empty - run `vansea analyze` first)"
    rows = [("ACTION", "CONF", "KIND", "SAMPLES", "TOPIC / PATH")]
    for name in sorted(entries):
        e = entries[name]
        where = e.get("topic") or " ".join(
            x for x in (e.get("method"), e.get("path")) if x
        ) or e.get("host") or "-"
        kind = e.get("kind") or "-"
        if e.get("labeled"):
            conf = "label"
        else:
            conf = f"{e.get('confidence', 0):.2f}"
        rows.append((name[:38], conf, kind[:14], str(e.get("samples", 1)), where[:60]))
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    lines = ["  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)).rstrip() for row in rows]
    lines.insert(1, "  ".join("-" * widths[i] for i in range(len(widths))))
    return "\n".join(lines)


def load_overrides(path) -> dict:
    import pathlib

    p = pathlib.Path(path)
    if not p.exists():
        return {}
    try:
        return json.loads(p.read_text())
    except ValueError:
        return {}


def save_overrides(overrides: dict, path) -> str:
    import pathlib

    p = pathlib.Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(overrides, indent=2, sort_keys=True) + "\n")
    return str(p)
