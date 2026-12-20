#!/usr/bin/env python3
"""TLS certificate of Central and its planned replacement.

Clients and agents accept only certificates whose SHA-256 fingerprint they
know. A new certificate is therefore announced first, over connections that
are still verified with the old one:

    cd /opt/serverguard/installer/fastapi
    sudo .venv/bin/python certificate.py status
    sudo .venv/bin/python certificate.py prepare    # create and announce
    # wait until every client has signed in and every agent has been online
    sudo .venv/bin/python certificate.py activate   # switch nginx over
    sudo .venv/bin/python certificate.py cancel     # drop a prepared one

Nobody has to accept an unknown certificate at any point. Clients that missed
the announcement need the new fingerprint from an administrator.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import ssl
import subprocess
import sys
import time
from pathlib import Path

ENV_FILE = Path("/etc/serverguard/database.env")
NEXT_SUFFIX = ".next"


def fingerprint_of(path: Path) -> str:
    """SHA-256 fingerprint in lowercase hexadecimal."""
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(path.read_text(encoding="ascii"))).hexdigest()


def certificate_pins(config: dict[str, str]) -> dict[str, str | None]:
    """Fingerprints to give to clients: the current one and an announced one."""
    configured = config.get("SERVERGUARD_TLS_CERT_FILE", "").strip()
    if not configured:
        return {"current": None, "next": None}
    current = Path(configured)
    following = Path(configured + NEXT_SUFFIX)
    return {"current": fingerprint_of(current), "next": fingerprint_of(following) if following.is_file() else None}


def _load_config() -> dict[str, str]:
    config = {}
    for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
        key, separator, value = line.strip().partition("=")
        if separator and not key.startswith("#"):
            config[key.strip()] = value.strip()
    return config


def _paths(config: dict[str, str]) -> tuple[Path, Path]:
    certificate = Path(config["SERVERGUARD_TLS_CERT_FILE"])
    return certificate, certificate.with_suffix(".key")


def _next(path: Path) -> Path:
    return Path(str(path) + NEXT_SUFFIX)


def _openssl(*arguments: str) -> str:
    return subprocess.run(["openssl", *arguments], check=True, capture_output=True, text=True).stdout.strip()


def prepare(certificate: Path, key: Path, days: int) -> None:
    if _next(certificate).exists():
        raise RuntimeError("A certificate is already prepared. Use activate or cancel.")
    names = _openssl("x509", "-in", str(certificate), "-noout", "-ext", "subjectAltName").splitlines()
    # "IP Address:192.0.2.1, DNS:localhost" -> "IP:192.0.2.1,DNS:localhost"
    addresses = names[-1].replace("IP Address:", "IP:").replace(" ", "")
    if not addresses.startswith(("IP:", "DNS:")):
        raise RuntimeError("The addresses of the current certificate could not be read.")
    new_key, new_certificate = _next(key), _next(certificate)
    os.close(os.open(new_key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    try:
        _openssl(
            "req",
            "-x509",
            "-nodes",
            "-newkey",
            "rsa:2048",
            "-days",
            str(days),
            "-keyout",
            str(new_key),
            "-out",
            str(new_certificate),
            "-subj",
            "/CN=ServerGuard Central API",
            "-addext",
            f"subjectAltName={addresses}",
            "-addext",
            "keyUsage=critical,digitalSignature,keyEncipherment",
            "-addext",
            "extendedKeyUsage=serverAuth",
        )
    except Exception:
        new_key.unlink(missing_ok=True)
        new_certificate.unlink(missing_ok=True)
        raise
    os.chmod(new_key, 0o600)
    os.chmod(new_certificate, 0o644)


def activate(certificate: Path, key: Path, reload=None) -> None:
    """Switch to the prepared certificate; put the old one back if nginx refuses it."""
    if not _next(certificate).is_file() or not _next(key).is_file():
        raise RuntimeError("No certificate is prepared.")
    reload = reload or _reload_nginx
    stamp = time.strftime("%Y%m%d-%H%M%S")
    backups = {path: Path(f"{path}.{stamp}.old") for path in (certificate, key)}
    for path, backup in backups.items():
        shutil.copy2(path, backup)
    prepared = {path: _next(path).read_bytes() for path in (certificate, key)}
    try:
        for path, content in prepared.items():
            path.write_bytes(content)  # keeps owner and permissions
        reload()
    except Exception:
        for path, backup in backups.items():
            shutil.copy2(backup, path)
        raise
    for path in (certificate, key):
        _next(path).unlink()


def _reload_nginx() -> None:
    subprocess.run(["nginx", "-t"], check=True)
    subprocess.run(["systemctl", "reload", "nginx"], check=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Planned replacement of the Central TLS certificate.")
    parser.add_argument("action", choices=("status", "prepare", "activate", "cancel"))
    parser.add_argument("--days", type=int, default=3650, help="lifetime of a new certificate")
    arguments = parser.parse_args()
    config = _load_config()
    certificate, key = _paths(config)

    if arguments.action == "prepare":
        prepare(certificate, key, arguments.days)
        print("Prepared. Clients learn the new fingerprint when they sign in, agents within a minute.")
    elif arguments.action == "activate":
        activate(certificate, key)
        print("Activated. The old certificate was kept next to it (*.old).")
    elif arguments.action == "cancel":
        for path in (certificate, key):
            _next(path).unlink(missing_ok=True)
        print("The prepared certificate was removed.")

    pins = certificate_pins(config)
    print("Current:", pins["current"], "until", _openssl("x509", "-in", str(certificate), "-noout", "-enddate"))
    print("Next:   ", pins["next"] or "-")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:  # noqa: BLE001 - last resort of a command line program: report and exit
        print(f"FAILED: {type(error).__name__}: {error}", file=sys.stderr)
        raise SystemExit(1) from None
