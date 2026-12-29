"""Append-only JSONL capture store.

One record per direction of one message::

    {"ts": 1700000000.123, "stream": "mqtt", "dir": "c2s",
     "src": "192.168.1.50:51234", "dst": "api.example.com:8883",
     "host": "api.example.com", "port": 8883, "proto": "mqtt",
     "topic": "cloud/token/abc/device/cmd",
     "payload_hex": "7b22647073223a...", "payload_text": "{...}",
     "size": 42}
"""

from __future__ import annotations

import json
import os
import pathlib
import threading
import time

PRINTABLE_EXTRA = "\r\n\t"


def describe_bytes(data: bytes) -> tuple[str, str | None]:
    """Return ``(hex, text_or_None)``; text is only set when it is valid UTF-8."""
    h = data.hex()
    if not data:
        return h, ""
    try:
        t = data.decode("utf-8")
    except UnicodeDecodeError:
        return h, None
    good = sum(1 for c in t if c.isprintable() or c in PRINTABLE_EXTRA)
    if good >= len(t) * 0.95:
        return h, t
    return h, None


def make_record(
    stream: str,
    direction: str,
    src: str,
    dst: str,
    payload: bytes = b"",
    **extra,
) -> dict:
    """Build a capture record with the common fields filled in."""
    hexstr, text = describe_bytes(payload)
    rec = {
        "ts": time.time(),
        "stream": stream,
        "dir": direction,
        "src": src,
        "dst": dst,
        "payload_hex": hexstr,
        "payload_text": text,
        "size": len(payload),
    }
    if "host" not in extra or "port" not in extra:
        host, _, port = dst.rpartition(":")
        if host and not extra.get("host"):
            extra["host"] = host.strip("[]")
        if port and not extra.get("port"):
            try:
                extra["port"] = int(port)
            except ValueError:
                pass
    rec.update({k: v for k, v in extra.items() if v is not None})
    return rec


class CaptureWriter:
    """Thread-safe JSONL append writer."""

    def __init__(self, path: str | os.PathLike):
        self.path = pathlib.Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._fh = None
        self.count = 0

    def _open(self):
        if self._fh is None:
            self._fh = open(self.path, "a", encoding="utf-8")
        return self._fh

    def add(self, record: dict) -> dict:
        line = json.dumps(record, ensure_ascii=False)
        with self._lock:
            fh = self._open()
            fh.write(line + "\n")
            fh.flush()
            self.count += 1
        return record

    def close(self) -> None:
        with self._lock:
            if self._fh is not None:
                self._fh.close()
                self._fh = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def __len__(self) -> int:
        return self.count


def iter_records(path: str | os.PathLike):
    """Yield capture records, skipping blank/corrupt lines."""
    p = pathlib.Path(path)
    with open(p, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except ValueError:
                continue


def payload_bytes(rec: dict) -> bytes:
    try:
        return bytes.fromhex(rec.get("payload_hex") or "")
    except ValueError:
        return b""


def latest_capture(explicit: str | None = None) -> pathlib.Path:
    """Return *explicit* or the most recently modified capture file."""
    if explicit:
        return pathlib.Path(explicit)
    from . import config

    d = config.captures_dir()
    files = sorted(d.glob("*.jsonl"), key=lambda p: p.stat().st_mtime, reverse=True)
    if not files:
        raise FileNotFoundError(f"no captures found in {d}; run `vansea proxy` or `vansea relay` first")
    return files[0]


def summarize(records) -> dict:
    """Aggregate a capture into counts per stream/host/topic."""
    out = {
        "records": 0,
        "streams": {},
        "hosts": {},
        "topics": {},
        "paths": {},
        "bytes": 0,
        "first_ts": None,
        "last_ts": None,
    }
    for rec in records:
        out["records"] += 1
        out["bytes"] += int(rec.get("size") or 0)
        for field, bucket in (("stream", "streams"), ("host", "hosts"), ("topic", "topics"), ("path", "paths")):
            val = rec.get(field)
            if val:
                out[bucket][val] = out[bucket].get(val, 0) + 1
        ts = rec.get("ts")
        if isinstance(ts, (int, float)):
            out["first_ts"] = ts if out["first_ts"] is None else min(out["first_ts"], ts)
            out["last_ts"] = ts if out["last_ts"] is None else max(out["last_ts"], ts)
    return out
