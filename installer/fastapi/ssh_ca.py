#!/usr/bin/env python3
"""SSH user certificate authority of Central (stage 7, decision В5).

With it a server decides itself who may sign in, without any key of a person
in authorized_keys: sshd trusts the public key of this CA (TrustedUserCAKeys)
and accepts only the principals listed for the login user
(AuthorizedPrincipalsFile). Central signs a certificate for minutes, for one
server and one login, only when access_model.decide allows ssh.connect there.
The private key of the administrator never leaves the Desktop: Central gets
and signs the public key.

    /etc/serverguard/ssh-ca/ca.key   Ed25519, root:serverguard 0640 (the API reads it)
    /etc/serverguard/ssh-ca/ca.pub   the line for TrustedUserCAKeys

    .venv/bin/python ssh_ca.py --init   make the key if it is missing, never replace it

Principals (what the server lists for a login user):
    sg-<server public id>-<login>        a session on this server as this user
    sg-bastion-<bastion public id>-<login>  a jump through this bastion
"""

from __future__ import annotations

import argparse
import datetime as _dt
import grp
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import SSHCertificateBuilder, SSHCertificateType

DEFAULT_DIRECTORY = Path("/etc/serverguard/ssh-ca")
CONFIG_KEY = "SERVERGUARD_SSH_CA_DIR"
SERVICE_GROUP = "serverguard"
# A certificate is needed only for signing in; the session goes on after it ends.
LIFETIME = _dt.timedelta(minutes=5)
CLOCK_SKEW = _dt.timedelta(minutes=1)
# The Desktop makes a new ECDSA key in memory for every hop of every session
# (libssh 0.11 cannot attach a certificate to an Ed25519 key); Ed25519 keys of
# other clients are signed as well.
ALLOWED_KEY_TYPES = (Ed25519PublicKey, ec.EllipticCurvePublicKey)
ALLOWED_CURVES = (ec.SECP256R1, ec.SECP384R1, ec.SECP521R1)


class CertificateError(ValueError):
    """The request cannot be signed: the message says why, never a secret."""


def principal_for_server(server_public_id: str, login: str) -> str:
    return f"sg-{server_public_id}-{login}"


def principal_for_bastion(bastion_public_id: str, login: str) -> str:
    return f"sg-bastion-{bastion_public_id}-{login}"


def _group() -> int | None:
    try:
        return grp.getgrnam(SERVICE_GROUP).gr_gid
    except KeyError:
        return None


def init(directory: Path = DEFAULT_DIRECTORY) -> list[str]:
    """Make the CA key if it is missing. Returns what was made."""
    directory.mkdir(mode=0o750, parents=True, exist_ok=True)
    group = _group()
    if group is not None and os.geteuid() == 0:
        os.chown(directory, 0, group)
    key_file, pub_file = directory / "ca.key", directory / "ca.pub"
    made = []
    if not key_file.exists():
        key = Ed25519PrivateKey.generate()
        data = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption())
        temporary = key_file.with_name("ca.key.tmp")
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
        if group is not None and os.geteuid() == 0:
            os.chown(temporary, 0, group)
        os.chmod(temporary, 0o640)
        os.replace(temporary, key_file)
        made.append(str(key_file))
    if not pub_file.exists() or made:
        pub_file.write_text(public_line(load_key(directory)) + "\n", encoding="ascii")
        os.chmod(pub_file, 0o644)
        made.append(str(pub_file))
    return made


def load_key(directory: Path) -> Ed25519PrivateKey:
    try:
        key = serialization.load_pem_private_key((directory / "ca.key").read_bytes(), password=None)
    except FileNotFoundError as error:
        raise CertificateError("The SSH certificate authority of Central is not set up (ssh_ca.py --init).") from error
    if not isinstance(key, Ed25519PrivateKey):
        raise CertificateError("The key of the SSH certificate authority is not Ed25519.")
    return key


def public_line(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                         serialization.PublicFormat.OpenSSH).decode("ascii") + " serverguard-user-ca"


def fingerprint(public_key) -> str:
    import base64
    import hashlib

    blob = base64.b64decode(public_key.public_bytes(serialization.Encoding.OpenSSH,
                                                    serialization.PublicFormat.OpenSSH).split()[1])
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")


def parse_user_key(line: str):
    """The public key of the administrator: "ssh-ed25519 AAAA..." or "ecdsa-sha2-nistp256 AAAA..."."""
    try:
        key = serialization.load_ssh_public_key(line.strip().encode("ascii"))
    except (ValueError, UnicodeEncodeError) as error:
        raise CertificateError("This is not an OpenSSH public key.") from error
    if not isinstance(key, ALLOWED_KEY_TYPES) or (
            isinstance(key, ec.EllipticCurvePublicKey) and not isinstance(key.curve, ALLOWED_CURVES)):
        raise CertificateError("Only Ed25519 and ECDSA (P-256, P-384, P-521) keys are signed.")
    return key


def sign(directory: Path, user_key, serial: int, key_id: str, principals: list[str],
         valid_before: _dt.datetime, *, port_forwarding: bool = False, pty: bool = True,
         force_command: str | None = None,
         now: _dt.datetime | None = None) -> tuple[str, _dt.datetime, _dt.datetime]:
    """An OpenSSH user certificate: (the line, valid after, valid before)."""
    if not principals:
        raise CertificateError("A certificate needs a principal.")
    now = now or _dt.datetime.now(_dt.UTC)
    after = now - CLOCK_SKEW
    before = min(valid_before, now + LIFETIME)
    if before <= now:
        raise CertificateError("The access has already ended.")
    builder = (SSHCertificateBuilder()
               .public_key(user_key)
               .serial(serial)
               .type(SSHCertificateType.USER)
               .key_id(key_id.encode("utf-8"))
               .valid_principals([p.encode("ascii") for p in principals])
               .valid_after(int(after.timestamp()))
               .valid_before(int(before.timestamp())))
    # Only what the hop needs: a terminal on the server, the jump on a bastion.
    if pty:
        builder = builder.add_extension(b"permit-pty", b"")
    if port_forwarding:
        builder = builder.add_extension(b"permit-port-forwarding", b"")
    if force_command is not None:
        # sshd runs this command and nothing else, whatever the client asks for
        # (stage 9: one administrative operation per certificate).
        builder = builder.add_critical_option(b"force-command", force_command.encode("utf-8"))
    certificate = builder.sign(load_key(directory))
    line = certificate.public_bytes().decode("ascii")
    return line, after, before


def server_setup_script(ca_line: str, principals_by_user: dict[str, list[str]]) -> str:
    """Shell commands, run as root on a server, that make sshd trust the CA for these users.

    sshd -t checks the configuration before sshd is reloaded: a broken file
    would lock everybody out."""
    import shlex

    lines = [
        "set -eu",
        "install -d -m 0755 /etc/ssh/serverguard_principals",
        f"printf '%s\\n' {shlex.quote(ca_line)} > /etc/ssh/serverguard_user_ca.pub",
        "chmod 0644 /etc/ssh/serverguard_user_ca.pub",
    ]
    for user, principals in sorted(principals_by_user.items()):
        if not user.replace("_", "").replace("-", "").replace(".", "").isalnum():
            raise CertificateError(f"Not a user name: {user!r}")
        body = "\\n".join(principals)
        lines.append(f"printf '{body}\\n' > /etc/ssh/serverguard_principals/{user}")
        lines.append(f"chmod 0644 /etc/ssh/serverguard_principals/{user}")
    lines += [
        "install -d -m 0755 /etc/ssh/sshd_config.d",
        "cat > /etc/ssh/sshd_config.d/50-serverguard-ca.conf <<'SGEOF'",
        "# ServerGuard: SSH user certificates signed by Central",
        "TrustedUserCAKeys /etc/ssh/serverguard_user_ca.pub",
        "AuthorizedPrincipalsFile /etc/ssh/serverguard_principals/%u",
        "SGEOF",
        "sshd -t",
        "(systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true)",
        "echo SERVERGUARD_CA_INSTALLED",
    ]
    return "\n".join(lines) + "\n"


def configured_directory(load_config) -> Path:
    try:
        value = load_config().get(CONFIG_KEY)
    except (OSError, RuntimeError):
        value = None
    return Path(value or os.environ.get(CONFIG_KEY) or DEFAULT_DIRECTORY)


def main(arguments: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--init", action="store_true", help="make the CA key if it is missing")
    parser.add_argument("--directory", type=Path, default=Path(os.environ.get(CONFIG_KEY) or DEFAULT_DIRECTORY))
    options = parser.parse_args(arguments)
    if not options.init:
        parser.print_help()
        return 2
    made = init(options.directory)
    print("SSH user CA: " + (", ".join(made) if made else "already there"))  # noqa: T201
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
