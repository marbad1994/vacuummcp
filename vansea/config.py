"""Configuration and path handling.

Config lives in ``$VANSEA_HOME/config.json`` (default ``~/.vansea/config.json``).
Secrets can be kept out of the file by exporting ``VANSEA_HOST``, ``VANSEA_PORT``,
``VANSEA_TOPIC``, ``VANSEA_USERNAME``, ``VANSEA_PASSWORD``, ``VANSEA_CLIENT_ID``
or ``VANSEA_HTTP_BASE`` - those override the file.
"""

from __future__ import annotations

import copy
import json
import os
import pathlib

ENV_KEYS = {
    "VANSEA_HOST": "host",
    "VANSEA_PORT": "port",
    "VANSEA_TOPIC": "topic",
    "VANSEA_USERNAME": "username",
    "VANSEA_PASSWORD": "password",
    "VANSEA_CLIENT_ID": "client_id",
    "VANSEA_HTTP_BASE": "http_base",
    "VANSEA_CATALOG": "catalog",
}

DEFAULT_CONFIG = {
    "device": {
        "name": "VANSEA Home C2",
        "transport": "mqtt",  # mqtt | http | tcp
        "host": "",
        "port": 8883,
        "tls": True,
        "insecure": False,  # skip TLS verification (captured/self-signed endpoints)
        "topic": "",  # default publish topic for commands
        "username": "",
        "password": "",
        "client_id": "",
        "http_base": "",
        "headers": {},
        "query_topic": "",  # optional subscribe topic for status replies
        "catalog": "",  # filled in by default_config()
    },
    "proxy": {
        "port": 8080,
        "transparent_port": None,
    },
    "relay": {
        "listen": 8883,
        "upstream": "",
    },
}


def home() -> pathlib.Path:
    p = os.environ.get("VANSEA_HOME") or os.path.join(os.path.expanduser("~"), ".vansea")
    return pathlib.Path(p)


def captures_dir() -> pathlib.Path:
    return home() / "captures"


def certs_dir() -> pathlib.Path:
    return home() / "certs"


def default_capture(name: str = "capture.jsonl") -> pathlib.Path:
    return captures_dir() / name


def default_catalog() -> pathlib.Path:
    return home() / "catalog.json"


def ensure_dirs() -> None:
    for d in (home(), captures_dir(), certs_dir()):
        d.mkdir(parents=True, exist_ok=True)


def default_config() -> dict:
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    cfg["device"]["catalog"] = str(default_catalog())
    return cfg


def config_path() -> pathlib.Path:
    return home() / "config.json"


def _merge(base: dict, other: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (other or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def apply_env(cfg: dict) -> dict:
    dev = cfg.setdefault("device", {})
    for env, key in ENV_KEYS.items():
        val = os.environ.get(env)
        if not val:
            continue
        if key == "port":
            try:
                val = int(val)
            except ValueError:
                continue
        dev[key] = val
    return cfg


def load(path: str | os.PathLike | None = None) -> dict:
    """Load config, filling in defaults. Never fails on a missing file."""
    p = pathlib.Path(path) if path else config_path()
    cfg = default_config()
    if p.exists():
        try:
            cfg = _merge(cfg, json.loads(p.read_text()))
        except (OSError, ValueError):
            pass
    if not cfg["device"].get("catalog"):
        cfg["device"]["catalog"] = str(default_catalog())
    apply_env(cfg)
    return cfg


def save(cfg: dict, path: str | os.PathLike | None = None) -> pathlib.Path:
    p = pathlib.Path(path) if path else config_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(cfg, indent=2, sort_keys=True) + "\n")
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass
    return p


def init(force: bool = False) -> pathlib.Path:
    ensure_dirs()
    p = config_path()
    if p.exists() and not force:
        return p
    return save(default_config(), p)


def set_values(pairs: list[str], path: str | os.PathLike | None = None) -> dict:
    """Apply ``section.key=value`` / ``key=value`` assignments (device is default)."""
    p = pathlib.Path(path) if path else config_path()
    cfg = load(p)
    for pair in pairs:
        if "=" not in pair:
            raise ValueError(f"expected key=value, got {pair!r}")
        key, _, raw = pair.partition("=")
        key = key.strip()
        val: object = raw.strip()
        if key.startswith(("device.", "proxy.", "relay.")):
            section, _, key = key.partition(".")
        else:
            section = "device"
        cur = cfg.setdefault(section, {})
        # coerce to the type of the existing default when possible
        old = cur.get(key)
        if isinstance(old, bool):
            val = str(val).lower() in ("1", "true", "yes", "on")
        elif isinstance(old, int):
            try:
                val = int(val)
            except ValueError:
                pass
        elif key in ("port", "listen", "transparent_port"):
            try:
                val = int(val)
            except ValueError:
                pass
        cur[key] = val
    save(cfg, p)
    return cfg
