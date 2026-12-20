#!/usr/bin/env python3
"""ServerGuard initial Super Administrator bootstrap (stdin mode).
Creates SSL certificate automatically if missing."""

import sys, json, re, logging, argparse, os, tempfile, ssl, hashlib, subprocess, ipaddress
from pathlib import Path
from urllib.parse import urlsplit
import psycopg
from pydantic import BaseModel, Field, field_validator
from argon2 import PasswordHasher
from argon2.exceptions import HashingError

CONFIG_FILE = Path("/etc/serverguard/database.env")
CENTRAL_CONFIG_FILE = Path("/opt/serverguard/central_config.dat")
CERTIFICATE_FILE = Path("/etc/serverguard/ssl/serverguard.crt")
CERTIFICATE_KEY = Path("/etc/serverguard/ssl/serverguard.key")
logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)s | %(message)s")
logger = logging.getLogger("serverguard.bootstrap")
password_hasher = PasswordHasher()


class AdministratorRegistration(BaseModel):
    first_name: str = Field(min_length=1, max_length=100)
    last_name: str = Field(min_length=1, max_length=100)
    email: str = Field(min_length=3, max_length=254)
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=12, max_length=256)

    @field_validator("first_name", "last_name", "email", "username")
    @classmethod
    def trim(cls, v):
        return v.strip()

    @field_validator("email")
    @classmethod
    def normalize_email(cls, v):
        return v.strip().lower()


def load_database_config():
    if not CONFIG_FILE.is_file():
        raise RuntimeError("Database configuration file not found.")
    c = {}
    for line in CONFIG_FILE.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            c[k.strip()] = v.strip()
    required = (
        "SERVERGUARD_DB_HOST",
        "SERVERGUARD_DB_PORT",
        "SERVERGUARD_DB_NAME",
        "SERVERGUARD_DB_USER",
        "SERVERGUARD_DB_PASSWORD",
    )
    for k in required:
        if not c.get(k):
            raise RuntimeError(f"Missing database configuration: {k}")
    return c


def db():
    c = load_database_config()
    return psycopg.connect(
        host=c["SERVERGUARD_DB_HOST"],
        port=int(c["SERVERGUARD_DB_PORT"]),
        dbname=c["SERVERGUARD_DB_NAME"],
        user=c["SERVERGUARD_DB_USER"],
        password=c["SERVERGUARD_DB_PASSWORD"],
        sslmode=c.get("SERVERGUARD_DB_SSLMODE", "disable"),
        connect_timeout=5,
    )


def ensure_certificate(host: str):
    """Create self-signed certificate if missing. Returns fingerprint."""
    SSL_DIR = CERTIFICATE_FILE.parent
    if not SSL_DIR.exists():  # setup_https.py has already chosen who may read it
        SSL_DIR.mkdir(parents=True, mode=0o700)

    if CERTIFICATE_FILE.exists() and CERTIFICATE_KEY.exists():
        logger.info("Using existing certificate.")
    else:
        logger.info("Generating new self-signed certificate...")
        # SAN: host IP + localhost
        san_list = ["IP.1 = 127.0.0.1", "DNS.1 = localhost"]
        try:
            ipaddress.ip_address(host)
            san_list.append(f"IP.2 = {host}")
        except ValueError:
            san_list.append(f"DNS.2 = {host}")

        cnf = SSL_DIR / "openssl.cnf"
        alt = "\n".join(f"{san}" for san in san_list)
        cnf.write_text(f"""[req]
default_bits=2048
prompt=no
default_md=sha256
distinguished_name=dn
x509_extensions=v3_req
[dn]
C=UA
O=ServerGuard
CN=ServerGuard Central API
[v3_req]
subjectAltName=@alt_names
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
[alt_names]
{alt}
""")
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-nodes",
                "-days",
                "3650",
                "-newkey",
                "rsa:2048",
                "-keyout",
                str(CERTIFICATE_KEY),
                "-out",
                str(CERTIFICATE_FILE),
                "-config",
                str(cnf),
                "-extensions",
                "v3_req",
            ],
            check=True,
            capture_output=True,
        )
        os.chmod(CERTIFICATE_KEY, 0o600)
        os.chmod(CERTIFICATE_FILE, 0o644)
        logger.info("Certificate generated.")

    # Fingerprint
    pem = CERTIFICATE_FILE.read_bytes()
    der = ssl.PEM_cert_to_DER_cert(pem.decode("ascii"))
    fp = hashlib.sha256(der).hexdigest().upper()
    return ":".join(fp[i : i + 2] for i in range(0, len(fp), 2))


def validate_address(host, port):
    host = host.strip()
    if not host or any(ch in host for ch in ("/", "\\", "@", " ", "\n", "\r")):
        raise ValueError("Invalid API host.")
    if not 1 <= port <= 65535:
        raise ValueError("Invalid API port.")
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    parsed = urlsplit(f"https://{host}:{port}")
    if parsed.scheme != "https" or not parsed.hostname or parsed.port != port:
        raise ValueError("Invalid HTTPS address.")
    return f"https://{host}:{port}"


def write_config(host, port):
    url = validate_address(host, port)
    fp = ensure_certificate(host)  # ← СОЗДАЁТ СЕРТИФИКАТ ЕСЛИ НЕТ
    data = {"config_version": 1, "api_base_url": url, "certificate_sha256": fp}
    CENTRAL_CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix="central_config_", suffix=".tmp", dir=str(CENTRAL_CONFIG_FILE.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=4)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, CENTRAL_CONFIG_FILE)
        os.chmod(CENTRAL_CONFIG_FILE, 0o600)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    logger.info("Central client config created. API URL: %s", url)


def register(data):
    first, last, email, username = (
        data.first_name.strip(),
        data.last_name.strip(),
        data.email.strip().lower(),
        data.username.strip(),
    )
    if not first or not last:
        return {"success": False, "message": "First and last name required."}, 400
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,64}", username):
        return {"success": False, "message": "Invalid username format."}, 400
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return {"success": False, "message": "Invalid email address."}, 400
    try:
        hashed = password_hasher.hash(data.password)
    except HashingError:
        return {"success": False, "message": "Password hashing failed."}, 500
    with db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(%s)", (748291635,))
            cur.execute("SELECT id FROM users WHERE is_super_admin=TRUE AND deleted_at IS NULL LIMIT 1")
            if cur.fetchone():
                return {"success": False, "message": "Super Administrator already exists. Registration closed."}, 403
            cur.execute(
                "SELECT id FROM users WHERE deleted_at IS NULL AND LOWER(username)=LOWER(%s) LIMIT 1", (username,)
            )
            if cur.fetchone():
                return {"success": False, "message": "Username already exists."}, 409
            cur.execute("SELECT id FROM users WHERE deleted_at IS NULL AND LOWER(email)=LOWER(%s) LIMIT 1", (email,))
            if cur.fetchone():
                return {"success": False, "message": "Email already exists."}, 409
            # Works only while there has never been a Super Administrator.
            cur.execute(
                "SELECT id, public_id FROM sg_bootstrap_super_admin(%s,%s,%s,%s,%s)",
                (username, email, first, last, hashed),
            )
            uid, pub = cur.fetchone()
    return {
        "success": True,
        "message": "Super Administrator registered successfully.",
        "administrator": {"id": uid, "public_id": str(pub), "username": username},
    }, 200


def cli(host, port):
    try:
        payload = json.loads(sys.stdin.read())
        data = AdministratorRegistration(**payload)
        result, status = register(data)
        if status != 200:
            print(json.dumps(result, ensure_ascii=False))
            return 1
        try:
            write_config(host, port)
        except Exception:
            logger.exception("Admin created, but config generation failed.")
            print(
                json.dumps(
                    {
                        "success": False,
                        "administrator_created": True,
                        "config_created": False,
                        "message": "Administrator exists. Do not repeat registration; resolve configuration failure.",
                    },
                    ensure_ascii=False,
                )
            )
            return 2
        result["config_created"] = True
        print(json.dumps(result, ensure_ascii=False))
        return 0
    except Exception:
        logger.exception("Bootstrap failed")
        print(json.dumps({"success": False, "message": "Bootstrap failed. Check server logs."}, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--register-stdin", action="store_true")
    p.add_argument("--api-host", required=True)
    p.add_argument("--api-port", type=int, default=8000)
    a = p.parse_args()
    if a.register_stdin:
        sys.exit(cli(a.api_host, a.api_port))
    p.print_help()
