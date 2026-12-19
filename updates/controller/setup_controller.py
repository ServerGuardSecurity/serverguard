#!/usr/bin/env python3
"""Installs or updates the Update Controller. Root, Ubuntu 24.04 or newer, safe to repeat.

    sudo python3 updates/controller/setup_controller.py --server updates.serverguard.site

Asks for the GitHub token. Creates the SSH key for the update server and the
online key with a random passphrase, if they do not exist yet. Afterwards:

    sudo sg-controller status
"""

import argparse
import getpass
import os
import pwd
import re
import secrets
import shutil
import subprocess
import sys
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[2]
PROGRAM, SETTINGS = Path("/opt/sg-controller"), Path("/etc/sg-controller")
WRAPPER = Path("/usr/local/bin/sg-controller")
UNIT = Path("/etc/systemd/system/sg-controller.service")
USER = "sg-controller"


def run(*command, **options):
    return subprocess.run([str(part) for part in command], check=True, **options)


def secret(name: str, text: str) -> None:
    """Readable for the service only."""
    path = SETTINGS / name
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="ascii") as output:
        output.write(text)
    own(path)


def own(path: Path, mode: int = 0o600) -> None:
    user = pwd.getpwnam(USER)
    os.chown(path, user.pw_uid, user.pw_gid)
    os.chmod(path, mode)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--server", required=True, help="name of the update server")
    parser.add_argument("--repository", default="ServerGuardSecurity/serverguard", help="owner/name at GitHub")
    parser.add_argument("--wheels", type=Path, help="directory with Python packages, for a computer without internet")
    options = parser.parse_args()
    if os.geteuid() != 0:
        sys.exit("Run this program with sudo.")
    if not re.fullmatch(r"[a-z0-9.-]+", options.server) or not re.fullmatch(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+", options.repository):
        sys.exit("--server or --repository is not valid.")

    if not options.wheels:
        run("apt-get", "update")
        run("apt-get", "install", "-y", "python3-venv", "openssh-client")
    try:
        pwd.getpwnam(USER)
    except KeyError:
        run("useradd", "--system", "--user-group", "--home-dir", "/var/lib/sg-controller", "--shell", "/usr/sbin/nologin", USER)

    # The program: only what it needs, owned by root.
    for name in ("updates/controller", "updates/server", "updates/signing", "installer/sg_trust"):
        target = PROGRAM / name
        shutil.rmtree(target, ignore_errors=True)
        shutil.copytree(PROJECT / name, target, ignore=shutil.ignore_patterns("__pycache__"))
    if not (PROGRAM / "venv").is_dir():
        run(sys.executable, "-m", "venv", PROGRAM / "venv")
    source = ["--no-index", "--find-links", options.wheels] if options.wheels else []
    run(PROGRAM / "venv/bin/pip", "install", "-q", "--disable-pip-version-check", *source, "-r", PROJECT / "updates/requirements.txt")

    SETTINGS.mkdir(exist_ok=True)
    os.chmod(SETTINGS, 0o755)
    config = SETTINGS / "controller.toml"
    if not config.exists():
        text = (PROJECT / "updates/controller/controller.toml").read_text(encoding="utf-8").replace("\r\n", "\n")
        text = text.replace("ServerGuardSecurity/serverguard", options.repository).replace("sg-publish@updates.serverguard.site", f"sg-publish@{options.server}")
        config.write_text(text, encoding="utf-8")
    if not (SETTINGS / "github.token").exists():
        token = getpass.getpass("GitHub token (nothing is shown while you paste it), then Enter: ").strip()
        if not re.fullmatch(r"[A-Za-z0-9_]{20,255}", token):
            sys.exit("This does not look like a GitHub token.")
        secret("github.token", token + "\n")
    if not (SETTINGS / "publish.key").exists():
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "sg-controller", "-f", SETTINGS / "publish.key")
        own(SETTINGS / "publish.key")
    if not (SETTINGS / "online.key.pem").exists():
        phrase = secrets.token_urlsafe(32)
        secret("online.passphrase", phrase + "\n")
        code = ("import getpass, sys; sys.path.insert(0, sys.argv[1]); import sg_sign; "
                "getpass.getpass = lambda text: open(sys.argv[2]).read().strip(); sys.exit(sg_sign.main(['keygen', 'online', '--out', sys.argv[3]]))")
        run(PROGRAM / "venv/bin/python", "-c", code, PROGRAM / "updates/signing", SETTINGS / "online.passphrase", SETTINGS, stdout=subprocess.DEVNULL)
        own(SETTINGS / "online.key.pem")

    WRAPPER.write_text("#!/bin/sh\n# Runs the Update Controller with the rights of its service.\n"
                       f'cd {PROGRAM}/updates/controller && exec runuser -u {USER} -- {PROGRAM}/venv/bin/python -B -m sg_controller "$@"\n', encoding="ascii")
    os.chmod(WRAPPER, 0o755)
    state = Path("/var/lib/sg-controller")
    state.mkdir(exist_ok=True)
    own(state, 0o700)
    UNIT.write_bytes((PROJECT / "updates/controller/sg-controller.service").read_bytes().replace(b"\r\n", b"\n"))
    run("systemctl", "daemon-reload")
    run("systemctl", "enable", "sg-controller")
    if (state / "repository/metadata/timestamp.json").exists():
        run("systemctl", "restart", "sg-controller")

    print(f"""
Installed. Two files of this computer are needed elsewhere, both are public:

  {SETTINGS}/publish.key.pub   for setup_server.py on {options.server}
  {SETTINGS}/online.pub.json   for sg_sign.py init on the signing computer

The content of publish.key.pub:
{(SETTINGS / 'publish.key.pub').read_text().strip()}
""")
    return 0


if __name__ == "__main__":
    sys.exit(main())
