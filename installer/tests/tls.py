"""Throwaway certificates for tests. Needs the openssl command."""

import hashlib
import ssl
import subprocess
from pathlib import Path


def _openssl(*arguments) -> None:
    subprocess.run(["openssl", *map(str, arguments)], check=True, capture_output=True)


def create(directory: Path, name: str = "server", days: int = 2) -> tuple[Path, Path, str]:
    """Self-signed like the one of Central. Returns certificate, key, fingerprint.

    A negative number of days gives a certificate that has already expired.
    """
    directory.mkdir(parents=True, exist_ok=True)
    certificate, key = directory / f"{name}.crt", directory / f"{name}.key"
    _openssl(
        "req",
        "-x509",
        "-nodes",
        "-newkey",
        "rsa:2048",
        "-days",
        str(max(days, 1)),
        "-keyout",
        key,
        "-out",
        certificate,
        "-subj",
        "/CN=ServerGuard Central API",
        "-addext",
        "subjectAltName=IP:127.0.0.1,DNS:localhost",
        "-addext",
        "keyUsage=critical,digitalSignature,keyEncipherment",
        "-addext",
        "extendedKeyUsage=serverAuth",
    )
    if days < 0:  # "req" cannot make expired ones, "ca" can
        (directory / "index.txt").write_text("")
        (directory / "ca.cnf").write_text(
            f"[ca]\ndefault_ca=c\n[c]\ndatabase={directory}/index.txt\nnew_certs_dir={directory}\n"
            "rand_serial=yes\ndefault_md=sha256\npolicy=p\n[p]\ncommonName=supplied\n"
        )
        _openssl("req", "-new", "-key", key, "-out", directory / "request", "-subj", "/CN=ServerGuard Central API")
        _openssl(
            "ca",
            "-batch",
            "-notext",
            "-selfsign",
            "-config",
            directory / "ca.cnf",
            "-keyfile",
            key,
            "-in",
            directory / "request",
            "-out",
            certificate,
            "-startdate",
            "20200101000000Z",
            "-enddate",
            "20200102000000Z",
        )
    der = ssl.PEM_cert_to_DER_cert(certificate.read_text(encoding="ascii"))
    return certificate, key, hashlib.sha256(der).hexdigest()


def secure(server, directory: Path, name: str = "server", days: int = 2) -> str:
    """Put TLS on an http.server. Can be called again to change the certificate."""
    certificate, key, fingerprint = create(directory, name, days)
    if getattr(server, "tls", None) is None:
        server.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.tls.load_cert_chain(certificate, key)
        server.socket = server.tls.wrap_socket(server.socket, server_side=True)
    else:
        server.tls.load_cert_chain(certificate, key)
    return fingerprint
