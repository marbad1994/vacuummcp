"""Certificate authority + per-host leaf certificates, built with the openssl CLI.

The phone has to trust ``~/.vansea/certs/ca.pem`` for TLS interception to work.
Leaf certificates are cached per host in ``~/.vansea/certs/leaves/``.
"""

from __future__ import annotations

import hashlib
import ipaddress
import pathlib
import subprocess

from .. import config


def _openssl(*args: str) -> None:
    cmd = ["openssl", *args]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if proc.returncode != 0:
        raise RuntimeError(
            "openssl failed: " + " ".join(cmd) + "\n" + (proc.stderr or proc.stdout).strip()
        )


def ca_paths() -> tuple[pathlib.Path, pathlib.Path]:
    d = config.certs_dir()
    d.mkdir(parents=True, exist_ok=True)
    return d / "ca.pem", d / "ca.key"


def ensure_ca(days: int = 3650) -> tuple[pathlib.Path, pathlib.Path]:
    """Create the CA if it does not exist yet and return ``(cert, key)``."""
    cert, key = ca_paths()
    if cert.exists() and key.exists():
        return cert, key
    d = cert.parent
    _openssl(
        "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(key), "-out", str(cert), "-days", str(days),
        "-subj", "/CN=VANSEA MITM CA/O=vansea",
        "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-addext", "subjectKeyIdentifier=hash",
    )
    # filename must match the hash openssl expects for -CA... it does by path,
    # but some clients want the hash-named copy on disk.
    try:
        h = subprocess.run(["openssl", "x509", "-noout", "-subject_hash", "-in", str(cert)],
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True).stdout.strip()
        if h:
            (d / f"{h}.0").write_text(cert.read_text())
    except OSError:
        pass
    for p in (cert, key):
        try:
            p.chmod(0o600 if p == key else 0o644)
        except OSError:
            pass
    return cert, key


def _leaf_meta(host: str) -> pathlib.Path:
    return config.certs_dir() / "leaves" / (hashlib.sha1(host.lower().encode()).hexdigest()[:16] + ".meta")


def leaf_paths(host: str) -> tuple[pathlib.Path, pathlib.Path]:
    d = config.certs_dir() / "leaves"
    d.mkdir(parents=True, exist_ok=True)
    base = hashlib.sha1(host.lower().encode()).hexdigest()[:16]
    return d / f"{base}.crt", d / f"{base}.key"


def gen_leaf(host: str, days: int = 365, reuse: bool = True) -> tuple[pathlib.Path, pathlib.Path]:
    """Return a cached ``(cert_chain_pem, key_pem)`` for *host*."""
    host = (host or "localhost").strip()
    ca_cert, ca_key = ensure_ca()
    crt, key = leaf_paths(host)
    meta = _leaf_meta(host)
    if reuse and crt.exists() and key.exists() and meta.exists():
        if meta.read_text().strip() == host:
            return crt, key

    d = crt.parent
    csr = d / f"{crt.stem}.csr"
    ext = d / f"{crt.stem}.ext"
    try:
        ipaddress.ip_address(host)
        san = f"IP:{host},IP:0.0.0.0,DNS:localhost"
    except ValueError:
        san = f"DNS:{host},DNS:*.{host},DNS:localhost,IP:127.0.0.1"

    ext.write_text(
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        f"subjectAltName={san}\n"
        "subjectKeyIdentifier=hash\n"
    )
    _openssl(
        "req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(csr),
        "-subj", f"/CN={host}/O=vansea",
    )
    _openssl(
        "x509", "-req", "-in", str(csr), "-CA", str(ca_cert), "-CAkey", str(ca_key),
        "-CAcreateserial", "-out", str(d / f"{crt.stem}.leaf"),
        "-days", str(days), "-sha256", "-extfile", str(ext),
    )
    leaf = d / f"{crt.stem}.leaf"
    crt.write_text(leaf.read_text() + ca_cert.read_text())
    meta.write_text(host + "\n")
    for tmp in (csr, ext, leaf):
        try:
            tmp.unlink()
        except OSError:
            pass
    try:
        key.chmod(0o600)
    except OSError:
        pass
    return crt, key


def info() -> dict:
    cert, key = ca_paths()
    return {
        "exists": cert.exists() and key.exists(),
        "ca_cert": str(cert),
        "ca_key": str(key),
        "certs_dir": str(config.certs_dir()),
    }
