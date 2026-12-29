"""Wire codecs.

Three layers are implemented, all with the standard library only:

* MQTT 3.1.1 packet framing (CONNECT/PUBLISH/SUBSCRIBE/...) - many robot
  vacuums talk MQTT to their cloud, and the interesting part is the topic plus
  the payload.
* Tuya-style binary framing (``00 00 55 aa`` header, zlib CRC32) and the
  data-point (DP) payload encoding used by Tuya-based vacuum firmwares.
* small helpers for JSON / hex payloads.

Nothing here attempts to *guess* encryption. If a payload is encrypted it stays
opaque bytes; use ``vansea replay`` for those (see README).
"""

from __future__ import annotations

import json
import struct
import zlib

# --------------------------------------------------------------------------
# MQTT 3.1.1
# --------------------------------------------------------------------------

MQTT_TYPES = {
    1: "CONNECT",
    2: "CONNACK",
    3: "PUBLISH",
    4: "PUBACK",
    5: "PUBREC",
    6: "PUBREL",
    7: "PUBCOMP",
    8: "SUBSCRIBE",
    9: "SUBACK",
    10: "UNSUBSCRIBE",
    11: "UNSUBACK",
    12: "PINGREQ",
    13: "PINGRESP",
    14: "DISCONNECT",
    15: "AUTH",
}


def encode_varint(n: int) -> bytes:
    if n < 0:
        raise ValueError("varint must be >= 0")
    out = bytearray()
    while True:
        b = n % 128
        n //= 128
        if n > 0:
            b |= 0x80
        out.append(b)
        if n == 0:
            return bytes(out)


def decode_varint(buf: bytes, offset: int = 0):
    """Return ``(value, next_offset)`` or ``(None, offset)`` if incomplete."""
    mult = 1
    val = 0
    i = offset
    while i < len(buf):
        b = buf[i]
        i += 1
        val += (b & 0x7F) * mult
        if not (b & 0x80):
            return val, i
        mult *= 128
        if mult > 128**3:
            raise ValueError("malformed MQTT varint")
    return None, offset


def _put_str(s: str | bytes) -> bytes:
    raw = s.encode("utf-8") if isinstance(s, str) else s
    return struct.pack("!H", len(raw)) + raw


def _read_str(buf: bytes, offset: int):
    if offset + 2 > len(buf):
        raise ValueError("truncated string")
    n = struct.unpack_from("!H", buf, offset)[0]
    offset += 2
    if offset + n > len(buf):
        raise ValueError("truncated string body")
    raw = buf[offset : offset + n]
    offset += n
    try:
        return raw.decode("utf-8"), offset
    except UnicodeDecodeError:
        return raw.decode("utf-8", "replace"), offset


def build_mqtt_connect(
    client_id: str = "",
    username: str | None = None,
    password: str | None = None,
    keepalive: int = 60,
    clean: bool = True,
) -> bytes:
    flags = 0
    if clean:
        flags |= 0x02
    if username is not None:
        flags |= 0x80
    if password is not None:
        flags |= 0x40
    body = _put_str("MQTT") + bytes([4, flags]) + struct.pack("!H", keepalive)
    body += _put_str(client_id)
    if username is not None:
        body += _put_str(username)
    if password is not None:
        body += _put_str(password)
    return bytes([0x10]) + encode_varint(len(body)) + body


def build_mqtt_publish(
    topic: str,
    payload: bytes | str,
    qos: int = 0,
    packet_id: int = 1,
    retain: bool = False,
    dup: bool = False,
) -> bytes:
    raw = payload.encode("utf-8") if isinstance(payload, str) else bytes(payload)
    body = _put_str(topic)
    if qos > 0:
        body += struct.pack("!H", packet_id & 0xFFFF)
    body += raw
    flags = (0x08 if dup else 0) | ((qos & 0x03) << 1) | (1 if retain else 0)
    return bytes([0x30 | flags]) + encode_varint(len(body)) + body


def build_mqtt_subscribe(topics, packet_id: int = 1) -> bytes:
    if isinstance(topics, str):
        topics = [topics]
    body = struct.pack("!H", packet_id & 0xFFFF)
    for t in topics:
        qos = 0
        if isinstance(t, (tuple, list)):
            t, qos = t[0], t[1]
        body += _put_str(t) + bytes([qos & 0x03])
    return bytes([0x82]) + encode_varint(len(body)) + body


def build_mqtt_puback(packet_id: int) -> bytes:
    return bytes([0x40, 0x02]) + struct.pack("!H", packet_id & 0xFFFF)


def build_mqtt_disconnect() -> bytes:
    return bytes([0xE0, 0x00])


def build_mqtt_pingreq() -> bytes:
    return bytes([0xC0, 0x00])


def decode_mqtt_packet(head: int, body: bytes) -> dict:
    """Decode one packet. *head* is the first byte, *body* the remaining bytes."""
    ptype = head >> 4
    flags = head & 0x0F
    pkt = {"type": ptype, "name": MQTT_TYPES.get(ptype, f"TYPE{ptype}"), "flags": flags}
    try:
        if ptype == 1:  # CONNECT
            proto, off = _read_str(body, 0)
            level = body[off] if off < len(body) else None
            cflags = body[off + 1] if off + 1 < len(body) else 0
            keepalive = struct.unpack_from("!H", body, off + 2)[0] if off + 4 <= len(body) else 0
            off += 4
            pkt.update(
                protocol=proto,
                level=level,
                connect_flags=cflags,
                clean=(cflags & 0x02) != 0,
                keepalive=keepalive,
            )
            cid, off = _read_str(body, off)
            pkt["client_id"] = cid
            if cflags & 0x04:  # will
                pkt["will_topic"], off = _read_str(body, off)
                pkt["will_payload"], off = _read_str(body, off)
            if cflags & 0x80:
                pkt["username"], off = _read_str(body, off)
            if cflags & 0x40:
                pw, off = _read_str(body, off)
                pkt["password_len"] = len(pw)
        elif ptype == 2:  # CONNACK
            pkt["session_present"] = bool(body[0] & 0x01) if body else None
            pkt["return_code"] = body[1] if len(body) > 1 else None
        elif ptype == 3:  # PUBLISH
            pkt["qos"] = (flags >> 1) & 0x03
            pkt["dup"] = bool(flags & 0x08)
            pkt["retain"] = bool(flags & 0x01)
            topic, off = _read_str(body, 0)
            pkt["topic"] = topic
            if pkt["qos"] > 0:
                pkt["packet_id"] = struct.unpack_from("!H", body, off)[0]
                off += 2
            pkt["payload"] = body[off:]
        elif ptype in (4, 5, 6, 7, 11):  # PUBACK/PUBREC/PUBREL/PUBCOMP/UNSUBACK
            pkt["packet_id"] = struct.unpack_from("!H", body, 0)[0] if len(body) >= 2 else None
        elif ptype == 8:  # SUBSCRIBE
            pkt["packet_id"] = struct.unpack_from("!H", body, 0)[0]
            off = 2
            topics = []
            while off < len(body):
                t, off = _read_str(body, off)
                if off < len(body):
                    topics.append((t, body[off]))
                    off += 1
            pkt["topics"] = topics
        elif ptype == 9:  # SUBACK
            pkt["packet_id"] = struct.unpack_from("!H", body, 0)[0]
            pkt["granted"] = list(body[2:])
        elif ptype == 10:  # UNSUBSCRIBE
            pkt["packet_id"] = struct.unpack_from("!H", body, 0)[0]
            off = 2
            topics = []
            while off < len(body):
                t, off = _read_str(body, off)
                topics.append(t)
            pkt["topics"] = topics
        else:
            pkt["payload"] = body
    except (ValueError, IndexError, struct.error) as exc:  # pragma: no cover - defensive
        pkt["error"] = str(exc)
        pkt["payload"] = body
    return pkt


def parse_mqtt_stream(buf: bytes):
    """Parse as many whole packets as possible.

    Returns ``(packets, rest)`` where *rest* is the incomplete tail.
    """
    packets = []
    i = 0
    while i < len(buf):
        head = buf[i]
        length, j = decode_varint(buf, i + 1)
        if length is None or j + length > len(buf):
            break
        packets.append(decode_mqtt_packet(head, buf[j : j + length]))
        i = j + length
    return packets, buf[i:]


# --------------------------------------------------------------------------
# Tuya-style framing + data points
# --------------------------------------------------------------------------

TUYA_PREFIX = b"\x00\x00\x55\xaa"
TUYA_SUFFIX = b"\x00\x00\xaa\x55"

# Names are best-effort labels from the widely documented Tuya LAN protocol.
TUYA_CMDS = {
    0x01: "AP_CONFIG",
    0x02: "AP_CONFIG_ACK",
    0x03: "TOKEN",
    0x04: "SESSION_KEY",
    0x05: "BIND",
    0x06: "RENAME_GW",
    0x07: "RENAME_DEVICE",
    0x08: "UNBIND",
    0x09: "CONTROL",
    0x0A: "STATUS",
    0x0B: "HEART_BEAT",
    0x0C: "CONTROL_NEW",
    0x0D: "DP_QUERY_NEW",
    0x10: "DP_REPORT",
    0x12: "DP_QUERY",
}

DP_TYPES = {
    0: "raw",
    1: "bool",
    2: "value",
    3: "string",
    4: "enum",
    5: "bitmap",
}


def build_tuya_frame(cmd: int, payload: bytes = b"", seq: int = 0) -> bytes:
    length = len(payload) + 8  # payload + crc + suffix
    header = TUYA_PREFIX + struct.pack("!III", seq, cmd, length)
    crc = zlib.crc32(header + payload) & 0xFFFFFFFF
    return header + payload + struct.pack("!I", crc) + TUYA_SUFFIX


def parse_tuya_frame(buf: bytes):
    """Find and decode the first Tuya frame in *buf*.

    Returns ``(frame_or_None, consumed)``. Synchronises on the 00 00 55 aa
    prefix, so it is safe to call on a byte stream.
    """
    idx = buf.find(TUYA_PREFIX)
    if idx < 0:
        return None, max(0, len(buf) - 3)
    if len(buf) - idx < 16:
        return None, idx
    seq, cmd, length = struct.unpack_from("!III", buf, idx + 4)
    if length < 8 or length > 1_000_000:
        return None, idx + 4
    # ``length`` already counts payload + crc + suffix
    total = 16 + length
    if len(buf) - idx < total:
        return None, idx
    payload = buf[idx + 16 : idx + 16 + length - 8]
    crc = struct.unpack_from("!I", buf, idx + 16 + length - 8)[0]
    calc = zlib.crc32(buf[idx : idx + 16 + length - 8]) & 0xFFFFFFFF
    frame = {
        "seq": seq,
        "cmd": cmd,
        "cmd_name": TUYA_CMDS.get(cmd, f"CMD_0x{cmd:02x}"),
        "payload": payload,
        "crc_ok": crc == calc,
        "length": length,
    }
    return frame, idx + total


def _dp_value_from_raw(dtype: int, raw: bytes):
    if dtype == 1:
        return bool(raw[0]) if raw else None
    if dtype == 2:
        if len(raw) >= 4:
            return struct.unpack("!i", raw[:4])[0]
        return int.from_bytes(raw, "big") if raw else None
    if dtype in (3,):
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return raw.hex()
    if dtype == 4:
        return int.from_bytes(raw, "big") if raw else None
    return raw.hex()


def parse_tuya_dps(payload: bytes, _offset: int = 0) -> dict | None:
    """Decode a DP list into ``{id: value}``.

    Handles the binary layout ``id(1) type(1) len(2, BE) value`` and returns
    ``None`` when the payload is not DP data (e.g. encrypted or JSON).
    """
    if not payload:
        return None
    dps: dict[int, object] = {}
    off = _offset
    while off < len(payload):
        if off + 4 > len(payload):
            return None
        dp_id = payload[off]
        dtype = payload[off + 1]
        length = struct.unpack_from("!H", payload, off + 2)[0]
        off += 4
        if dtype not in (0, 1, 2, 3, 4, 5):
            return None
        if length > len(payload) - off:
            return None
        raw = payload[off : off + length]
        off += length
        dps[dp_id] = _dp_value_from_raw(dtype, raw)
    return dps if dps else None


def decode_maybe_tuya_payload(payload: bytes) -> dict | None:
    """Best-effort: strip an optional 4-byte return code, then decode DPs."""
    for skipped in (0, 4):
        if len(payload) > skipped:
            dps = parse_tuya_dps(payload, skipped)
            if dps:
                return dps
    return None


def build_tuya_dps(dps: dict) -> bytes:
    """Encode ``{id: value}`` into the binary DP layout."""
    out = bytearray()
    for key, value in dps.items():
        dp_id = int(key)
        if isinstance(value, bool):
            out += bytes([dp_id, 1]) + struct.pack("!H", 1) + bytes([1 if value else 0])
        elif isinstance(value, int):
            out += bytes([dp_id, 2]) + struct.pack("!H", 4) + struct.pack("!i", value)
        elif isinstance(value, float):
            out += bytes([dp_id, 2]) + struct.pack("!H", 4) + struct.pack("!i", int(value))
        elif isinstance(value, str):
            raw = value.encode("utf-8")
            out += bytes([dp_id, 3]) + struct.pack("!H", len(raw)) + raw
        elif isinstance(value, (bytes, bytearray)):
            raw = bytes(value)
            out += bytes([dp_id, 0]) + struct.pack("!H", len(raw)) + raw
        else:
            raise TypeError(f"unsupported DP value for {key!r}: {type(value).__name__}")
    return bytes(out)


# --------------------------------------------------------------------------
# Generic payload helpers
# --------------------------------------------------------------------------


def try_json(data) -> object | None:
    if isinstance(data, (bytes, bytearray)):
        try:
            data = bytes(data).decode("utf-8")
        except UnicodeDecodeError:
            return None
    if not isinstance(data, str):
        return None
    s = data.strip()
    if not s or s[0] not in "{[":
        return None
    try:
        return json.loads(s)
    except ValueError:
        return None


def json_dumps(obj) -> str:
    return json.dumps(obj, indent=2, sort_keys=True)


def looks_like_http(data: bytes) -> bool:
    if not data:
        return False
    head = data[:8].upper()
    return any(
        head.startswith(m)
        for m in (b"GET ", b"POST ", b"PUT ", b"HEAD", b"DELE", b"PATC", b"OPTI", b"CONN")
    )


def looks_like_tls(data: bytes) -> bool:
    return len(data) >= 3 and data[0] == 0x16 and data[1] in (0x03,)
